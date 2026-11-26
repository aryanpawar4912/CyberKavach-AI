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

import logging
import queue
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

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
        self._queue: queue.Queue[FlowSnapshot] = queue.Queue(maxsize=self._maxsize)
        self._lock = threading.Lock()

        # Operational counters
        self._enqueued_count = 0
        self._dequeued_count = 0
        self._dropped_count = 0
        self._max_depth = 0

        # Lifecycle control
        self._closed_event = threading.Event()

    @property
    def maxsize(self) -> int:
        return self._maxsize

    @property
    def is_closed(self) -> bool:
        return self._closed_event.is_set()

    def enqueue(self, snapshot: FlowSnapshot) -> bool:
        """
        Attempt to enqueue an immutable FlowSnapshot without blocking.

        Returns True if enqueued successfully, or False if dropped due to queue saturation.
        Raises QueueClosedError if the queue has been closed.
        Raises QueueItemTypeError if snapshot is not a FlowSnapshot.
        """
        if not isinstance(snapshot, FlowSnapshot):
            raise QueueItemTypeError(f"Expected FlowSnapshot instance, got {type(snapshot).__name__}.")

        with self._lock:
            if self._closed_event.is_set():
                raise QueueClosedError("Cannot enqueue to a closed InferenceQueue.")

            try:
                self._queue.put_nowait(snapshot)
                self._enqueued_count += 1
                current_len = self._queue.qsize()
                if current_len > self._max_depth:
                    self._max_depth = current_len
                return True
            except queue.Full:
                self._dropped_count += 1
                logger.warning(
                    "InferenceQueue capacity (%d) reached. Dropped incoming snapshot (total dropped: %d).",
                    self._maxsize,
                    self._dropped_count,
                )
                return False

    def dequeue(self, timeout: Optional[float] = None) -> Optional[FlowSnapshot]:
        """
        Retrieve and remove a FlowSnapshot from the queue in a shutdown-safe manner.

        Parameters
        ----------
        timeout : Optional[float]
            Maximum seconds to wait.
            - None: blocks until an item is available or the queue is closed and empty.
            - 0: non-blocking immediate check.
            - > 0: blocks up to `timeout` seconds using a monotonic deadline.

        Returns
        -------
        Optional[FlowSnapshot]
            The dequeued FlowSnapshot, or None if the timeout expires or the queue
            is closed and empty.
        """
        # Non-blocking immediate check
        if timeout is not None and timeout <= 0:
            if self._closed_event.is_set() and self._queue.empty():
                return None
            try:
                item = self._queue.get_nowait()
                with self._lock:
                    self._dequeued_count += 1
                self._queue.task_done()
                return item
            except queue.Empty:
                return None

        # Monotonic deadline calculation for finite timeouts
        deadline = (time.monotonic() + timeout) if timeout is not None else None

        while True:
            # Check shutdown condition
            if self._closed_event.is_set() and self._queue.empty():
                return None

            # Calculate slice timeout to ensure non-busy waiting and prompt shutdown exit
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                slice_timeout = min(remaining, self.POLL_INTERVAL)
            else:
                slice_timeout = self.POLL_INTERVAL

            try:
                item = self._queue.get(block=True, timeout=slice_timeout)
                with self._lock:
                    self._dequeued_count += 1
                self._queue.task_done()
                return item
            except queue.Empty:
                # Re-check shutdown condition and deadline at top of loop
                continue

    def close(self, discard_remaining: bool = False) -> None:
        """
        Close the queue to new enqueues under lock synchronization.

        If discard_remaining=True, any items currently buffered in the queue are
        immediately discarded (without incrementing dequeued_count).
        If discard_remaining=False (default), existing queued items remain available
        for dequeue until the queue is drained.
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
            return QueueMetrics(
                enqueued_count=self._enqueued_count,
                dequeued_count=self._dequeued_count,
                dropped_count=self._dropped_count,
                current_depth=self._queue.qsize(),
                max_depth=self._max_depth,
                is_closed=self._closed_event.is_set(),
            )

    def qsize(self) -> int:
        """Return the current number of buffered snapshots."""
        return self._queue.qsize()

    def empty(self) -> bool:
        """Return True if the queue is empty, False otherwise."""
        return self._queue.empty()
