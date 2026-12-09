"""LiveInferenceWorker implementation.

Consumes immutable :class:`FlowSnapshot` instances from an :class:`InferenceQueue`,
performs inference via the singleton :class:`InferenceService`, filters out
``BENIGN`` predictions, and persists non‑benign detections into the
:class:`LiveDetection` model.

All database interactions are wrapped in a transaction; ``IntegrityError`` handling
distinguishes duplicate flow UUIDs from other persistence failures.

Metrics are lock‑protected and exposed via ``get_metrics()``.
"""

import collections
import logging
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

import numpy as np
from django.db import transaction, IntegrityError, DatabaseError
from django.db import close_old_connections

from network.capture.flow_snapshot import FlowSnapshot
from network.capture.inference_queue import InferenceQueue
from .inference_service import InferenceService, PINNED_MODEL_SHA256, PredictionResult
from detection.models import LiveDetection

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Metrics data class (immutable snapshot)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LiveWorkerMetrics:
    """Thread‑safe snapshot of LiveInferenceWorker operational metrics."""
    items_dequeued: int
    inference_success: int
    inference_failures: int
    benign_skipped: int
    missing_uuid_skipped: int
    detections_persisted: int
    duplicate_detections: int
    persistence_failures: int
    latency_total_ms: float
    latency_count: int
    latency_average_ms: float
    batches_processed: int = 0
    batch_size_last: int = 0
    p50_latency_ms: float = 0.0
    p95_latency_ms: float = 0.0
    p99_latency_ms: float = 0.0
    throughput_fps: float = 0.0
    last_processed_timestamp: Optional[float] = None
    last_processed_flow_uuid: Optional[str] = None
    last_heartbeat_timestamp: Optional[float] = None
    total_retried: int = 0
    is_degraded: bool = False

    @property
    def total_successful_inferences(self) -> int:
        """Total successful inferences across both threat detections and skipped BENIGN flows."""
        return self.inference_success + self.benign_skipped


class LiveInferenceWorker:
    """Background worker that consumes :class:`FlowSnapshot` objects,
    runs inference, and writes non‑benign detections to the database.

    Supports adaptive micro-batching when max_batch_size > 1 or adaptive_batching=True,
    while preserving strict single-item FIFO semantics when max_batch_size=1.
    """

    DEFAULT_POLL_TIMEOUT = 1.0  # seconds – bounded wait for each dequeue
    DEFAULT_MAX_BATCH_SIZE = 32
    DEFAULT_MAX_WAIT_SECONDS = 0.05  # 50 ms adaptive flush deadline

    def __init__(
        self,
        queue: InferenceQueue,
        max_batch_size: int = 1,
        max_wait_seconds: float = DEFAULT_MAX_WAIT_SECONDS,
        adaptive_batching: bool = False,
        max_persistence_retries: int = 2,
        retry_backoff_seconds: float = 0.01,
        inference_service: Optional[InferenceService] = None,
    ) -> None:
        self._queue: InferenceQueue = queue
        self._inference_service: Optional[InferenceService] = inference_service
        self._max_batch_size = max(1, int(max_batch_size))
        self._max_wait_seconds = max(0.001, float(max_wait_seconds))
        self._adaptive_batching = bool(adaptive_batching or (self._max_batch_size > 1))
        self._max_persistence_retries = max(0, int(max_persistence_retries))
        self._retry_backoff_seconds = max(0.0, float(retry_backoff_seconds))

        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()  # protects metric counters
        self._lifecycle_lock = threading.Lock()
        self._is_running = False
        self._start_monotonic: Optional[float] = None

        # Metric counters (mutable, protected by ``self._lock``)
        self._items_dequeued = 0
        self._inference_success = 0
        self._inference_failures = 0
        self._benign_skipped = 0
        self._missing_uuid_skipped = 0
        self._detections_persisted = 0
        self._duplicate_detections = 0
        self._persistence_failures = 0
        self._latency_total_ms = 0.0
        self._latency_count = 0

        # Phase 1.0.2 metrics
        self._batches_processed = 0
        self._batch_size_last = 0
        self._recent_latencies: collections.deque = collections.deque(maxlen=1000)
        self._last_processed_timestamp: Optional[float] = None
        self._last_processed_flow_uuid: Optional[str] = None
        self._last_heartbeat_timestamp: Optional[float] = None
        self._total_retried = 0

    # ---------------------------------------------------------------------
    # Public thread control API
    # ---------------------------------------------------------------------
    def start(self) -> None:
        """Start the background worker thread.

        Raises ``RuntimeError`` if the worker is already running.
        """
        with self._lifecycle_lock:
            if self._is_running or (self._thread and self._thread.is_alive()):
                raise RuntimeError("LiveInferenceWorker is already running.")
            self._is_running = True
            self._thread = threading.Thread(target=self._run, name="LiveInferenceWorker", daemon=False)
            self._thread.start()
            logger.info("LiveInferenceWorker thread started.")

    def join(self, timeout: Optional[float] = None) -> bool:
        """Wait for the worker thread to finish.

        Returns ``True`` if the thread terminated within *timeout*, ``False`` otherwise.
        """
        thread = self._thread
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def is_alive(self) -> bool:
        """Return ``True`` if the background thread is alive."""
        thread = self._thread
        return thread.is_alive() if thread else False

    def stop(self) -> None:
        """Signal the background worker thread to stop promptly."""
        with self._lifecycle_lock:
            self._is_running = False

    # ---------------------------------------------------------------------
    # Metric accessor
    # ---------------------------------------------------------------------
    def get_metrics(self) -> LiveWorkerMetrics:
        with self._lock:
            avg = (self._latency_total_ms / self._latency_count) if self._latency_count else 0.0
            latencies = list(self._recent_latencies)
            p50 = float(np.percentile(latencies, 50)) if latencies else 0.0
            p95 = float(np.percentile(latencies, 95)) if latencies else 0.0
            p99 = float(np.percentile(latencies, 99)) if latencies else 0.0
            elapsed = (time.monotonic() - self._start_monotonic) if self._start_monotonic else 0.0
            throughput = (self._items_dequeued / elapsed) if elapsed > 0 else 0.0

            return LiveWorkerMetrics(
                items_dequeued=self._items_dequeued,
                inference_success=self._inference_success,
                inference_failures=self._inference_failures,
                benign_skipped=self._benign_skipped,
                missing_uuid_skipped=self._missing_uuid_skipped,
                detections_persisted=self._detections_persisted,
                duplicate_detections=self._duplicate_detections,
                persistence_failures=self._persistence_failures,
                latency_total_ms=self._latency_total_ms,
                latency_count=self._latency_count,
                latency_average_ms=avg,
                batches_processed=self._batches_processed,
                batch_size_last=self._batch_size_last,
                p50_latency_ms=round(p50, 4),
                p95_latency_ms=round(p95, 4),
                p99_latency_ms=round(p99, 4),
                throughput_fps=round(throughput, 2),
                last_processed_timestamp=self._last_processed_timestamp,
                last_processed_flow_uuid=self._last_processed_flow_uuid,
                last_heartbeat_timestamp=self._last_heartbeat_timestamp,
                total_retried=self._total_retried,
            )

    # ---------------------------------------------------------------------
    # Internal worker loop
    # ---------------------------------------------------------------------
    def _run(self) -> None:
        self._start_monotonic = time.monotonic()
        with self._lock:
            self._last_heartbeat_timestamp = time.time()
        try:
            while self._is_running:
                with self._lock:
                    self._last_heartbeat_timestamp = time.time()
                if self._adaptive_batching and hasattr(self._queue, "dequeue_batch"):
                    batch = self._queue.dequeue_batch(
                        max_batch_size=self._max_batch_size,
                        max_wait_seconds=self._max_wait_seconds,
                    )
                    if not batch:
                        if self._queue.is_closed and self._queue.empty():
                            logger.info("LiveInferenceWorker exiting – queue closed and empty.")
                            break
                        continue
                    self._process_batch(batch)
                else:
                    snapshot = self._queue.dequeue(timeout=self.DEFAULT_POLL_TIMEOUT)
                    if snapshot is None:
                        if self._queue.is_closed and self._queue.empty():
                            logger.info("LiveInferenceWorker exiting – queue closed and empty.")
                            break
                        continue
                    self._process_snapshot(snapshot)
        finally:
            with self._lifecycle_lock:
                self._is_running = False
                self._thread = None

    def _persist_detection(self, snapshot: FlowSnapshot, result: PredictionResult, prob: float) -> None:
        """Persist non-benign detection with bounded retries on transient DB errors."""
        attempts = 0
        while True:
            try:
                with transaction.atomic():
                    LiveDetection.objects.create(
                        flow_uuid=snapshot.flow_uuid,
                        predicted_class=result.predicted_class,
                        predicted_class_probability=prob,
                        model_sha256=PINNED_MODEL_SHA256,
                        latency_ms=result.latency_ms,
                    )
                with self._lock:
                    self._detections_persisted += 1
                    self._latency_total_ms += result.latency_ms
                    self._latency_count += 1
                    self._inference_success += 1
                    self._recent_latencies.append(result.latency_ms)
                    self._last_processed_timestamp = time.time()
                    self._last_processed_flow_uuid = str(snapshot.flow_uuid)
                return
            except IntegrityError:
                duplicate = LiveDetection.objects.filter(flow_uuid=snapshot.flow_uuid).exists()
                if duplicate:
                    with self._lock:
                        self._duplicate_detections += 1
                    logger.info("Duplicate LiveDetection for flow %s – ignored.", snapshot.flow_uuid)
                else:
                    with self._lock:
                        self._persistence_failures += 1
                    logger.exception("Failed to persist LiveDetection for flow %s", snapshot.flow_uuid)
                return
            except DatabaseError as exc:
                if attempts < self._max_persistence_retries:
                    attempts += 1
                    with self._lock:
                        self._total_retried += 1
                    logger.warning(
                        "Transient DB error persisting flow %s (retry %d/%d): %s",
                        snapshot.flow_uuid,
                        attempts,
                        self._max_persistence_retries,
                        exc,
                    )
                    if self._retry_backoff_seconds > 0:
                        time.sleep(self._retry_backoff_seconds)
                    continue
                with self._lock:
                    self._persistence_failures += 1
                logger.exception("Permanent DB persistence failure for flow %s after retries", snapshot.flow_uuid)
                return
            except Exception:
                with self._lock:
                    self._persistence_failures += 1
                logger.exception("Unexpected error persisting LiveDetection for flow %s", snapshot.flow_uuid)
                return
            finally:
                close_old_connections()

    # ---------------------------------------------------------------------
    # Batch processing (Adaptive micro-batching)
    # ---------------------------------------------------------------------
    def _process_batch(self, batch: Sequence[Any]) -> None:
        if not batch:
            return

        with self._lock:
            self._items_dequeued += len(batch)
            self._batches_processed += 1
            self._batch_size_last = len(batch)

        valid_items: List[FlowSnapshot] = []
        for item in batch:
            if not isinstance(item, FlowSnapshot):
                with self._lock:
                    self._inference_failures += 1
                logger.warning("LiveInferenceWorker received non-FlowSnapshot item: %s", type(item))
                continue
            if item.flow_uuid is None:
                with self._lock:
                    self._missing_uuid_skipped += 1
                logger.debug("FlowSnapshot missing UUID in batch – skipping.")
                continue
            valid_items.append(item)

        if not valid_items:
            return

        service = self._inference_service or InferenceService.get_instance()
        results: List[Optional[PredictionResult]] = []

        try:
            if hasattr(service, "predict_batch"):
                results = service.predict_batch(valid_items)
            else:
                for item in valid_items:
                    df = item.to_dataframe()
                    results.append(service.predict(df))
        except Exception as exc:
            logger.warning("predict_batch failed (%s); falling back to item-by-item inference.", exc)
            for item in valid_items:
                try:
                    df = item.to_dataframe()
                    results.append(service.predict(df))
                except Exception as item_exc:
                    with self._lock:
                        self._inference_failures += 1
                    logger.exception("Inference failed for individual flow %s: %s", item.flow_uuid, item_exc)
                    results.append(None)

        allowed = {"BruteForce", "DDoS", "PortScan", "BENIGN"}
        for snapshot, result in zip(valid_items, results):
            if result is None:
                continue

            if result.predicted_class not in allowed:
                with self._lock:
                    self._inference_failures += 1
                logger.warning("Unsupported predicted class %s for flow %s", result.predicted_class, snapshot.flow_uuid)
                continue

            if result.predicted_class == "BENIGN":
                with self._lock:
                    self._benign_skipped += 1
                continue

            prob = result.raw_probabilities.get(result.predicted_class)
            if prob is None:
                with self._lock:
                    self._inference_failures += 1
                logger.error("Probability missing for class %s (flow %s)", result.predicted_class, snapshot.flow_uuid)
                continue

            self._persist_detection(snapshot, result, prob)

    # ---------------------------------------------------------------------
    # Snapshot processing – isolated for single-item processing
    # ---------------------------------------------------------------------
    def _process_snapshot(self, snapshot: Any) -> None:
        # Count dequeued items
        with self._lock:
            self._items_dequeued += 1

        # Validate type
        if not isinstance(snapshot, FlowSnapshot):
            with self._lock:
                self._inference_failures += 1
            logger.warning("LiveInferenceWorker received non‑FlowSnapshot item: %s", type(snapshot))
            return

        # UUID presence check
        if snapshot.flow_uuid is None:
            with self._lock:
                self._missing_uuid_skipped += 1
            logger.debug("FlowSnapshot missing UUID – skipping inference.")
            return

        # -----------------------------------------------------------------
        # Inference step
        # -----------------------------------------------------------------
        try:
            df = snapshot.to_dataframe()
            service = self._inference_service or InferenceService.get_instance()
            result: PredictionResult = service.predict(df)
        except Exception as exc:
            with self._lock:
                self._inference_failures += 1
            logger.exception("Inference failed for flow %s: %s", snapshot.flow_uuid, exc)
            return

        # Validate prediction class
        allowed = {"BruteForce", "DDoS", "PortScan", "BENIGN"}
        if result.predicted_class not in allowed:
            with self._lock:
                self._inference_failures += 1
            logger.warning("Unsupported predicted class %s for flow %s", result.predicted_class, snapshot.flow_uuid)
            return

        # Skip BENIGN predictions
        if result.predicted_class == "BENIGN":
            with self._lock:
                self._benign_skipped += 1
            logger.debug("BENIGN prediction for flow %s – not persisted.", snapshot.flow_uuid)
            return

        # -----------------------------------------------------------------
        # Persistence step – only for non‑benign classes
        # -----------------------------------------------------------------
        prob = result.raw_probabilities.get(result.predicted_class)
        if prob is None:
            with self._lock:
                self._inference_failures += 1
            logger.error(
                "Probability for predicted class %s missing in result for flow %s",
                result.predicted_class,
                snapshot.flow_uuid,
            )
            return

        self._persist_detection(snapshot, result, prob)


# Active worker registry for runtime operational observability
_active_live_workers: Dict[str, LiveInferenceWorker] = {}
_worker_registry_lock = threading.Lock()


def register_active_worker(name: str, worker: LiveInferenceWorker) -> None:
    with _worker_registry_lock:
        _active_live_workers[name] = worker


def get_active_worker(name: str = "default") -> Optional[LiveInferenceWorker]:
    with _worker_registry_lock:
        return _active_live_workers.get(name)


def unregister_active_worker(name: str) -> None:
    with _worker_registry_lock:
        _active_live_workers.pop(name, None)

