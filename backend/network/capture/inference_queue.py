"""
Thread-safe Bounded Ingestion Queue for CyberKavach AI (Phase 5.3.3.2).

Buffers validated immutable FlowSnapshot instances produced by FlowTable finalization
for asynchronous consumption by the InferenceWorker.

Guarantees:
- Strictly bounded memory usage (default maxsize=5000).
- Non-blocking enqueue (put_nowait): capture and housekeeping threads are never blocked.
- Explicit backpressure overflow policy: drops incoming snapshots on saturation and tracks counters.
- Thread-safe operational metrics (enqueued, dequeued, dropped, current_depth, max_depth).
- Synchronized enqueue and close: no snapshot can be enqueued once close() has acquired the lock.
- Clean, sentinel-free, shutdown-safe dequeue: blocking consumers exit promptly without hanging indefinitely.
- Explicit shutdown semantics supporting drain (default) or discard.
- Zero network capture, database, or ML inference side effects.
"""

import collections
import logging
import queue
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .flow_snapshot import FlowSnapshot

logger = logging.getLogger(__name__)

DEFAULT_QUEUE_CAPACITY = 5000


class QueueClosedError(Exception):
    """Raised when attempting to enqueue into a closed InferenceQueue."""
    pass


class QueueItemTypeError(TypeError):
    """Raised when attempting to enqueue an item that is not a FlowSnapshot."""
    pass


@dataclass(frozen=True)
class QueueMetrics:
    """Thread-safe snapshot of InferenceQueue operational metrics."""
    enqueued_count: int
    dequeued_count: int
    dropped_count: int
    current_depth: int
    max_depth: int
    is_closed: bool
    oldest_event_age_seconds: float = 0.0
    is_degraded: bool = False
    total_rejected: int = 0
    last_dropped_event: Optional[Dict[str, Any]] = None


class InferenceQueue:
    """
    Thread-safe bounded queue for buffering FlowSnapshot objects between
    flow aggregation and asynchronous inference processing.
    """

    POLL_INTERVAL: float = 0.05  # 50ms wait slice for prompt shutdown detection

    def __init__(self, maxsize: int = DEFAULT_QUEUE_CAPACITY):
        if maxsize <= 0:
            raise ValueError("Queue capacity must be a positive integer.")
        self._maxsize = int(maxsize)
        # Store tuples of (monotonic_enqueue_time, FlowSnapshot) for precise lag and age tracking
        self._queue: queue.Queue[Tuple[float, FlowSnapshot]] = queue.Queue(maxsize=self._maxsize)
        self._lock = threading.Lock()

        # Operational counters
        self._enqueued_count = 0
        self._dequeued_count = 0
        self._dropped_count = 0
        self._max_depth = 0

        # Overload and event loss audit log (bounded circular buffer)
        self._dropped_events: collections.deque = collections.deque(maxlen=1000)

        # Lifecycle control
        self._closed_event = threading.Event()

    @property
    def maxsize(self) -> int:
        return self._maxsize

    @property
    def is_closed(self) -> bool:
        return self._closed_event.is_set()

    @property
    def is_degraded(self) -> bool:
        """Indicates whether the queue has dropped events due to overload."""
        with self._lock:
            return self._dropped_count > 0

    def enqueue(self, snapshot: FlowSnapshot) -> bool:
        """
        Attempt to enqueue an immutable FlowSnapshot without blocking.

        Returns True if enqueued successfully, or False if dropped due to queue saturation.
        Raises QueueClosedError if the queue has been closed.
        Raises QueueItemTypeError if snapshot is not a FlowSnapshot.
        """
        if not isinstance(snapshot, FlowSnapshot):
            raise QueueItemTypeError(f"Expected FlowSnapshot instance, got {type(snapshot).__name__}.")

        t_now = time.monotonic()
        with self._lock:
            if self._closed_event.is_set():
                raise QueueClosedError("Cannot enqueue to a closed InferenceQueue.")

            try:
                self._queue.put_nowait((t_now, snapshot))
                self._enqueued_count += 1
                current_len = self._queue.qsize()
                if current_len > self._max_depth:
                    self._max_depth = current_len
                return True
            except queue.Full:
                self._dropped_count += 1
                drop_record = {
                    "flow_uuid": str(snapshot.flow_uuid) if snapshot.flow_uuid else None,
                    "event_time": getattr(snapshot, "event_timestamp", None) or time.time(),
                    "dropped_at": time.time(),
                    "reason": "queue_capacity_saturated",
                    "queue_depth": self._queue.qsize(),
                    "queue_capacity": self._maxsize,
                    "sensor_id": getattr(snapshot, "sensor_id", None) or "sensor-default",
                    "tenant_id": getattr(snapshot, "tenant_id", None) or "tenant-default",
                    "session_id": getattr(snapshot, "session_id", None),
                    "detection_source": getattr(snapshot, "detection_source", "unknown"),
                    "overload_state": "DEGRADED_OVERLOAD",
                }
                self._dropped_events.append(drop_record)
                logger.warning(
                    "InferenceQueue capacity (%d) reached. Dropped incoming snapshot (total dropped: %d, flow_uuid: %s, reason: %s).",
                    self._maxsize,
                    self._dropped_count,
                    drop_record["flow_uuid"],
                    drop_record["reason"],
                )
                return False

    def _dequeue_with_timestamp(self, timeout: Optional[float] = None) -> Optional[Tuple[float, FlowSnapshot]]:
        """Internal shutdown-safe dequeue returning (enqueue_monotonic_time, FlowSnapshot)."""
        if timeout is not None and timeout <= 0:
            if self._closed_event.is_set() and self._queue.empty():
                return None
            try:
                t_enq, item = self._queue.get_nowait()
                with self._lock:
                    self._dequeued_count += 1
                self._queue.task_done()
                return (t_enq, item)
            except queue.Empty:
                return None

        deadline = (time.monotonic() + timeout) if timeout is not None else None
        while True:
            if self._closed_event.is_set() and self._queue.empty():
                return None

            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                slice_timeout = min(remaining, self.POLL_INTERVAL)
            else:
                slice_timeout = self.POLL_INTERVAL

            try:
                t_enq, item = self._queue.get(block=True, timeout=slice_timeout)
                with self._lock:
                    self._dequeued_count += 1
                self._queue.task_done()
                return (t_enq, item)
            except queue.Empty:
                continue

    def dequeue(self, timeout: Optional[float] = None) -> Optional[FlowSnapshot]:
        """
        Retrieve and remove a single FlowSnapshot from the queue in a shutdown-safe manner.

        Parameters
        ----------
        timeout : Optional[float]
            Maximum seconds to wait.

        Returns
        -------
        Optional[FlowSnapshot]
            The dequeued FlowSnapshot, or None if timeout expires or queue closed & empty.
        """
        pair = self._dequeue_with_timestamp(timeout=timeout)
        return pair[1] if pair is not None else None

    def dequeue_batch(
        self,
        max_batch_size: int = 32,
        max_wait_seconds: float = 0.05,
    ) -> List[FlowSnapshot]:
        """
        Retrieve a batch of FlowSnapshot objects adaptively.

        Blocks up to max_wait_seconds for the first item. If an item arrives, gathers
        additional buffered items up to max_batch_size without exceeding max_wait_seconds.
        Flushes immediately if max_batch_size is reached or if queue has no further
        immediate items after initial collection.

        Returns
        -------
        List[FlowSnapshot]
            The batch of snapshots preserving exact FIFO queue order.
        """
        pairs = self.dequeue_batch_with_metadata(
            max_batch_size=max_batch_size,
            max_wait_seconds=max_wait_seconds,
        )
        return [snapshot for _, snapshot in pairs]

    def dequeue_batch_with_metadata(
        self,
        max_batch_size: int = 32,
        max_wait_seconds: float = 0.05,
    ) -> List[Tuple[float, FlowSnapshot]]:
        """
        Retrieve a batch of (enqueue_monotonic_time, FlowSnapshot) pairs adaptively.

        Guarantees:
        - FIFO ordering preserved.
        - Flushes when max_batch_size is reached or oldest event exceeds max_wait_seconds.
        - Low-latency fallback for sparse traffic (flushes available items without hanging).
        """
        if max_batch_size <= 0:
            return []

        t_start = time.monotonic()
        first_pair = self._dequeue_with_timestamp(timeout=max_wait_seconds)
        if first_pair is None:
            return []

        batch: List[Tuple[float, FlowSnapshot]] = [first_pair]

        # Collect subsequent available items up to max_batch_size without exceeding wait deadline
        while len(batch) < max_batch_size:
            elapsed = time.monotonic() - t_start
            if elapsed >= max_wait_seconds:
                break

            try:
                t_enq, item = self._queue.get_nowait()
                with self._lock:
                    self._dequeued_count += 1
                self._queue.task_done()
                batch.append((t_enq, item))
            except queue.Empty:
                # Sparse traffic fallback: do not busy-wait if queue is currently empty
                break

        return batch

    def get_dropped_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Return a copy of recent dropped event records."""
        with self._lock:
            items = list(self._dropped_events)
            return items[-limit:] if limit > 0 else items

    def reset_dropped_counters(self) -> None:
        """Reset dropped event counters and clear overload log."""
        with self._lock:
            self._dropped_count = 0
            self._dropped_events.clear()

    def close(self, discard_remaining: bool = False) -> None:
        """
        Close the queue to new enqueues under lock synchronization.

        If discard_remaining=True, buffered items are immediately discarded.
        If discard_remaining=False (default), existing items remain available until drained.
        """
        with self._lock:
            self._closed_event.set()
            if discard_remaining:
                while not self._queue.empty():
                    try:
                        self._queue.get_nowait()
                        self._queue.task_done()
                    except queue.Empty:
                        break

    def get_metrics(self) -> QueueMetrics:
        """Return a thread-safe snapshot of queue metrics."""
        with self._lock:
            qsize = self._queue.qsize()
            oldest_age = 0.0
            if qsize > 0 and hasattr(self._queue, "queue") and len(self._queue.queue) > 0:
                try:
                    oldest_age = max(0.0, time.monotonic() - self._queue.queue[0][0])
                except Exception:
                    oldest_age = 0.0

            last_drop = self._dropped_events[-1] if self._dropped_events else None

            return QueueMetrics(
                enqueued_count=self._enqueued_count,
                dequeued_count=self._dequeued_count,
                dropped_count=self._dropped_count,
                current_depth=qsize,
                max_depth=self._max_depth,
                is_closed=self._closed_event.is_set(),
                oldest_event_age_seconds=round(oldest_age, 4),
                is_degraded=(self._dropped_count > 0),
                total_rejected=self._dropped_count,
                last_dropped_event=last_drop,
            )

    def qsize(self) -> int:
        """Return the current number of buffered snapshots."""
        return self._queue.qsize()

    def empty(self) -> bool:
        """Return True if the queue is empty, False otherwise."""
        return self._queue.empty()


# Active queue registry for runtime operational observability
_active_inference_queues: Dict[str, InferenceQueue] = {}
_queue_registry_lock = threading.Lock()


def register_active_queue(name: str, queue_instance: InferenceQueue) -> None:
    with _queue_registry_lock:
        _active_inference_queues[name] = queue_instance


def get_active_queue(name: str = "default") -> Optional[InferenceQueue]:
    with _queue_registry_lock:
        return _active_inference_queues.get(name)


def unregister_active_queue(name: str) -> None:
    with _queue_registry_lock:
        _active_inference_queues.pop(name, None)

