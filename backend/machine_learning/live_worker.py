"""LiveInferenceWorker implementation.

Consumes immutable :class:`FlowSnapshot` instances from an :class:`InferenceQueue`,
performs inference via the singleton :class:`InferenceService`, filters out
``BENIGN`` predictions, and persists non‑benign detections into the
:class:`LiveDetection` model.

All database interactions are wrapped in a transaction; ``IntegrityError`` handling
distinguishes duplicate flow UUIDs from other persistence failures.

Metrics are lock‑protected and exposed via ``get_metrics()``.
"""

import logging
import threading
from dataclasses import dataclass
from typing import Any, Optional

from django.db import transaction, IntegrityError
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


class LiveInferenceWorker:
    """Background worker that consumes :class:`FlowSnapshot` objects,
    runs inference, and writes non‑benign detections to the database.

    The worker is **not** a daemon – callers must explicitly ``join`` it.
    It does **not** close the supplied queue; the caller is responsible for
    calling ``queue.close(discard_remaining=False)`` when shutdown is desired.
    """

    DEFAULT_POLL_TIMEOUT = 1.0  # seconds – bounded wait for each dequeue

    def __init__(self, queue: InferenceQueue) -> None:
        self._queue: InferenceQueue = queue
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()  # protects metric counters
        self._lifecycle_lock = threading.Lock()
        self._is_running = False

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
            self._thread = threading.Thread(target=self._run, name="LiveInferenceWorker", daemon=False)
            self._thread.start()
            self._is_running = True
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

    # ---------------------------------------------------------------------
    # Metric accessor
    # ---------------------------------------------------------------------
    def get_metrics(self) -> LiveWorkerMetrics:
        with self._lock:
            avg = (self._latency_total_ms / self._latency_count) if self._latency_count else 0.0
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
            )

    # ---------------------------------------------------------------------
    # Internal worker loop
    # ---------------------------------------------------------------------
    def _run(self) -> None:
        try:
            while True:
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

    # ---------------------------------------------------------------------
    # Snapshot processing – isolated for testability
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
            service = InferenceService.get_instance()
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
        except IntegrityError:
            # Determine if this is a duplicate UUID error
            duplicate = LiveDetection.objects.filter(flow_uuid=snapshot.flow_uuid).exists()
            if duplicate:
                with self._lock:
                    self._duplicate_detections += 1
                logger.info("Duplicate LiveDetection for flow %s – ignored.", snapshot.flow_uuid)
            else:
                with self._lock:
                    self._persistence_failures += 1
                logger.exception(
                    "Failed to persist LiveDetection for flow %s", snapshot.flow_uuid
                )
        finally:
            # Ensure any stale DB connections are cleared – important for long‑running workers
            close_old_connections()
