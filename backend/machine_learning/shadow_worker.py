"""
Shadow Inference Worker for CyberKavach AI (Phase 5.3.4).

Manages an asynchronous, bounded background worker that consumes immutable FlowSnapshot
instances from the InferenceQueue and executes predictions using the validated InferenceService.

Guarantees:
- Strictly shadow mode: predictions do NOT write alerts, do NOT insert detection records into
  the database, do NOT enforce network rules, and do NOT alter packet capture behavior.
- Deterministic start/stop lifecycle with bounded poll slicing and safe shutdown.
- Exception isolation: inference validation or prediction errors increment failure counters
  and are logged, but never crash the background worker thread.
- Thread-safe operational metrics (processed_count, failed_count, last_latency_ms,
  last_predicted_class, current_state, is_running).
- Zero retention of packet payloads, raw FlowRecords, or unbounded prediction histories.
- Configuration gating: Startup is gated behind explicit configuration (ML_SHADOW_MODE_ENABLED).
  Importing this module or constructing default capture engines NEVER starts the worker.
"""

import logging
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

from django.conf import settings

from network.capture.flow_snapshot import FlowSnapshot
from network.capture.inference_queue import InferenceQueue
from .inference_service import InferenceService, InferenceServiceError, PredictionResult

logger = logging.getLogger(__name__)

# Worker state constants
STATE_STOPPED = "STOPPED"
STATE_STARTING = "STARTING"
STATE_RUNNING = "RUNNING"
STATE_STOPPING = "STOPPING"


@dataclass(frozen=True)
class ShadowWorkerMetrics:
    """Thread-safe snapshot of ShadowInferenceWorker operational metrics."""
    processed_count: int
    failed_count: int
    last_latency_ms: Optional[float]
    last_predicted_class: Optional[str]
    current_state: str
    is_running: bool


class ShadowInferenceWorker:
    """
    Background worker that consumes FlowSnapshot objects from an InferenceQueue
    and executes shadow predictions using the validated InferenceService.
    """

    DEFAULT_POLL_INTERVAL = 0.05  # 50ms wait slicing for responsive shutdown

    def __init__(
        self,
        queue: Optional[InferenceQueue] = None,
        inference_service: Optional[InferenceService] = None,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
        drain_on_shutdown: bool = True,
    ):
        """
        Initialize the shadow inference worker. Does NOT start the background thread.

        Parameters
        ----------
        queue : Optional[InferenceQueue]
            Bounded queue to consume FlowSnapshot instances from. If None, a new InferenceQueue is created.
        inference_service : Optional[InferenceService]
            Validated inference service. If None, uses the singleton InferenceService instance.
        poll_interval : float
            Maximum sleep slice in seconds when polling the queue.
        drain_on_shutdown : bool
            Whether to drain remaining queue items on graceful shutdown.
        """
        self._queue = queue if queue is not None else InferenceQueue()
        self._inference_service = inference_service if inference_service is not None else InferenceService()
        self._poll_interval = max(0.001, float(poll_interval))
        self._drain_on_shutdown = bool(drain_on_shutdown)

        # Thread & lifecycle control
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._drain_requested = self._drain_on_shutdown
        self._lifecycle_lock = threading.Lock()
        self._metrics_lock = threading.Lock()
        self._state = STATE_STOPPED
        self._is_running = False

        # Operational metrics (no unbounded history retained)
        self._processed_count = 0
        self._failed_count = 0
        self._last_latency_ms: Optional[float] = None
        self._last_predicted_class: Optional[str] = None

    @property
    def queue(self) -> InferenceQueue:
        """The underlying ingestion queue consumed by this worker."""
        return self._queue

    @property
    def inference_service(self) -> InferenceService:
        """The underlying InferenceService invoked by this worker."""
        return self._inference_service

    @property
    def is_running(self) -> bool:
        """Whether the background worker thread is currently running and alive."""
        with self._lifecycle_lock:
            return self._thread is not None and self._thread.is_alive()

    @property
    def current_state(self) -> str:
        """Current lifecycle state of the worker."""
        with self._lifecycle_lock:
            if self._thread is None or not self._thread.is_alive():
                return STATE_STOPPED
            return self._state

    def start(self) -> None:
        """
        Start the background inference worker thread.

        Raises
        ------
        RuntimeError
            If the worker is already running or stopping.
        """
        with self._lifecycle_lock:
            if self._is_running or (self._thread is not None and self._thread.is_alive()):
                raise RuntimeError("Shadow inference worker is already running.")

            self._state = STATE_STARTING
            self._stop_event.clear()
            self._drain_requested = self._drain_on_shutdown
            self._thread = threading.Thread(
                target=self._worker_loop,
                name="ShadowInferenceWorker",
                daemon=True,
            )
            self._thread.start()
            self._is_running = True
            self._state = STATE_RUNNING
            logger.info("ShadowInferenceWorker started.")

    def start_if_enabled(self) -> bool:
        """
        Start the worker only if both ML_INFERENCE_ENABLED and ML_SHADOW_MODE_ENABLED are True.

        Returns
        -------
        bool
            True if started, False if disabled by configuration.
        """
        inference_enabled = bool(getattr(settings, "ML_INFERENCE_ENABLED", False))
        shadow_enabled = bool(getattr(settings, "ML_SHADOW_MODE_ENABLED", False))

        if not (inference_enabled and shadow_enabled):
            logger.info(
                "ShadowInferenceWorker not started: ML_INFERENCE_ENABLED=%s, ML_SHADOW_MODE_ENABLED=%s.",
                inference_enabled,
                shadow_enabled,
            )
            return False
        self.start()
        return True

    def stop(self, timeout: float = 5.0, drain: Optional[bool] = None) -> bool:
        """Signal the background worker to stop and wait for thread termination.

        Parameters
        ----------
        timeout : float
            Maximum seconds to wait for the worker thread to exit.
        drain : Optional[bool]
            Overrides the instance's ``_drain_on_shutdown`` for this call.

        Returns
        -------
        bool
            ``True`` if the thread terminated cleanly within ``timeout``.
            ``False`` if the thread is still alive (including when ``stop`` is
            invoked from the worker thread itself). Subsequent calls may retry.
        """
        with self._lifecycle_lock:
            # No thread – nothing to stop
            if self._thread is None or not self._thread.is_alive():
                self._state = STATE_STOPPED
                self._is_running = False
                self._thread = None
                return True

            # If stop is called from the worker thread, avoid joining self.
            if threading.current_thread() is self._thread:
                self._state = STATE_STOPPING
                self._drain_requested = self._drain_on_shutdown if drain is None else bool(drain)
                self._stop_event.set()
                logger.warning("stop() called from worker thread; not joining to avoid deadlock.")
                # Keep is_running True so caller can retry later.
                self._is_running = True
                return False

            # Normal stop path – request shutdown and join.
            self._state = STATE_STOPPING
            self._drain_requested = self._drain_on_shutdown if drain is None else bool(drain)
            self._stop_event.set()
            target_thread = self._thread

        # Join outside lock – may be called multiple times safely.
        target_thread.join(timeout=timeout)

        with self._lifecycle_lock:
            if target_thread.is_alive():
                logger.warning(
                    "ShadowInferenceWorker thread did not terminate within %.1f seconds; remaining in STOPPING state.",
                    timeout,
                )
                self._state = STATE_STOPPING
                self._is_running = True
                return False

            logger.info("ShadowInferenceWorker thread terminated cleanly.")
            self._thread = None
            self._is_running = False
            self._state = STATE_STOPPED
            return True

    def _worker_loop(self) -> None:
        """Main execution loop running inside the background worker thread."""
        logger.debug("ShadowInferenceWorker main loop entered.")

        try:
            while not self._stop_event.is_set():
                try:
                    # Bounded wait dequeue
                    snapshot = self._queue.dequeue(timeout=self._poll_interval)
                    if snapshot is None:
                        continue

                    self._process_snapshot(snapshot)

                except Exception as loop_exc:
                    # Top-level safeguard: loop should never crash on unexpected exception
                    logger.error("Unexpected exception in ShadowInferenceWorker loop: %s", loop_exc)
                    with self._metrics_lock:
                        self._failed_count += 1

            # Post-loop drain handling if configured
            if self._drain_requested:
                logger.debug("ShadowInferenceWorker draining remaining queued items.")
                # Drain buffered items with a strict deadline of at most 2.0 seconds
                drain_deadline = time.monotonic() + 2.0
                while True:
                    if time.monotonic() >= drain_deadline:
                        logger.warning("ShadowInferenceWorker drain deadline (2.0s) reached; stopping drain.")
                        break
                    try:
                        snapshot = self._queue.dequeue(timeout=0)
                        if snapshot is None:
                            break
                        self._process_snapshot(snapshot)
                    except Exception as drain_exc:
                        logger.error("Error draining snapshot during shutdown: %s", drain_exc)
                        with self._metrics_lock:
                            self._failed_count += 1
        finally:
            # Mark the worker as no longer running. Do NOT modify _state or clear _thread here –
            # those responsibilities belong to the external stop() method after it has successfully joined.
            with self._lifecycle_lock:
                self._is_running = False
            logger.debug("ShadowInferenceWorker main loop exited.")

    def _process_snapshot(self, snapshot: FlowSnapshot) -> None:
        """
        Process a single FlowSnapshot through InferenceService in shadow mode.
        Isolated: failure does NOT crash the worker.
        """
        t0 = time.perf_counter()
        try:
            if not isinstance(snapshot, FlowSnapshot):
                raise TypeError(f"Expected FlowSnapshot instance, got {type(snapshot).__name__}")

            # Convert snapshot to 1-row DataFrame matching the 8 benchmark features
            df = snapshot.to_dataframe()

            # Execute model prediction via validated InferenceService
            pred_result: PredictionResult = self._inference_service.predict(df)

            latency_ms = (time.perf_counter() - t0) * 1000.0

            # Record metrics thread-safely without storing payload or growing unbounded lists
            with self._metrics_lock:
                self._processed_count += 1
                self._last_latency_ms = (
                    pred_result.latency_ms if pred_result.latency_ms is not None else round(latency_ms, 4)
                )
                self._last_predicted_class = pred_result.predicted_class

            logger.debug(
                "Shadow prediction: class=%s, latency=%.2fms",
                pred_result.predicted_class,
                self._last_latency_ms,
            )

        except Exception as exc:
            logger.warning("Shadow worker prediction failed for snapshot: %s", exc)
            with self._metrics_lock:
                self._failed_count += 1

    def get_metrics(self) -> ShadowWorkerMetrics:
        """Return a thread-safe snapshot of worker operational metrics."""
        with self._metrics_lock:
            processed = self._processed_count
            failed = self._failed_count
            last_latency = self._last_latency_ms
            last_class = self._last_predicted_class

        with self._lifecycle_lock:
            thread_alive = self._thread is not None and self._thread.is_alive()
            state = self._state if thread_alive else STATE_STOPPED

        return ShadowWorkerMetrics(
            processed_count=processed,
            failed_count=failed,
            last_latency_ms=last_latency,
            last_predicted_class=last_class,
            current_state=state,
            is_running=thread_alive,
        )

    def as_dict(self) -> Dict[str, Any]:
        """Return metrics as a standard dictionary."""
        m = self.get_metrics()
        return {
            "processed_count": m.processed_count,
            "failed_count": m.failed_count,
            "last_latency_ms": m.last_latency_ms,
            "last_predicted_class": m.last_predicted_class,
            "current_state": m.current_state,
            "is_running": m.is_running,
        }

    def reset_metrics(self) -> None:
        """Reset operational metrics (useful for isolated unit testing)."""
        with self._metrics_lock:
            self._processed_count = 0
            self._failed_count = 0
            self._last_latency_ms = None
            self._last_predicted_class = None

    def __enter__(self) -> "ShadowInferenceWorker":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


# Alias for general inference worker
InferenceWorker = ShadowInferenceWorker
