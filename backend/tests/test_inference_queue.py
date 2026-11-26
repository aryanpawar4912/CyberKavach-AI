"""
Tests for the bounded InferenceQueue implementation (Phase 5.3.3.2).

Verifies:
1. Default capacity and configuration.
2. Type safety (only FlowSnapshot accepted).
3. Non-blocking enqueue and explicit drop on saturation.
4. Thread-safe operational metrics tracking.
5. Dequeue with timeout and non-blocking semantics.
6. Shutdown semantics (drain vs discard).
7. Concurrent multi-threaded producer-consumer safety.
8. Deterministic race test between close() and enqueue().
9. Blocking consumer prompt exit on shutdown without indefinite wait.
10. Repeated concurrent close/enqueue safety.
"""

import os
import threading
import time
import unittest
from dataclasses import FrozenInstanceError

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'backend.config.settings')

from backend.network.capture.flow_snapshot import FlowSnapshot
from backend.network.capture.inference_queue import (
    DEFAULT_QUEUE_CAPACITY,
    InferenceQueue,
    QueueClosedError,
    QueueItemTypeError,
    QueueMetrics,
)


def _make_dummy_snapshot(port: int = 80) -> FlowSnapshot:
    """Create a minimal valid FlowSnapshot for queue testing."""
    return FlowSnapshot(
        destination_port=port,
        flow_duration=1000.0,
        total_fwd_packets=2,
        total_bwd_packets=1,
        total_len_fwd_packets=1400.0,
        flow_iat_mean=500.0,
        init_win_bytes_fwd=65535,
        syn_flag_count=1,
    )


class TestInferenceQueue(unittest.TestCase):
    """Unit tests for the thread-safe bounded InferenceQueue."""

    def test_default_initialization(self):
        iq = InferenceQueue()
        self.assertEqual(iq.maxsize, DEFAULT_QUEUE_CAPACITY)
        self.assertEqual(iq.qsize(), 0)
        self.assertTrue(iq.empty())
        self.assertFalse(iq.is_closed)

        metrics = iq.get_metrics()
        self.assertIsInstance(metrics, QueueMetrics)
        self.assertEqual(metrics.enqueued_count, 0)
        self.assertEqual(metrics.dequeued_count, 0)
        self.assertEqual(metrics.dropped_count, 0)
        self.assertEqual(metrics.current_depth, 0)
        self.assertEqual(metrics.max_depth, 0)
        self.assertFalse(metrics.is_closed)

    def test_invalid_capacity_raises(self):
        with self.assertRaises(ValueError):
            InferenceQueue(maxsize=0)
        with self.assertRaises(ValueError):
            InferenceQueue(maxsize=-10)

    def test_type_safety_enforcement(self):
        iq = InferenceQueue(maxsize=10)
        invalid_items = [
            {"Destination Port": 80},
            "FlowSnapshotString",
            12345,
            None,
            [1, 2, 3],
        ]
        for item in invalid_items:
            with self.subTest(item=item):
                with self.assertRaises(QueueItemTypeError):
                    iq.enqueue(item)

    def test_enqueue_and_dequeue_single(self):
        iq = InferenceQueue(maxsize=10)
        snap = _make_dummy_snapshot(443)

        ok = iq.enqueue(snap)
        self.assertTrue(ok)
        self.assertEqual(iq.qsize(), 1)
        self.assertFalse(iq.empty())

        m1 = iq.get_metrics()
        self.assertEqual(m1.enqueued_count, 1)
        self.assertEqual(m1.dequeued_count, 0)
        self.assertEqual(m1.dropped_count, 0)
        self.assertEqual(m1.current_depth, 1)
        self.assertEqual(m1.max_depth, 1)

        dequeued = iq.dequeue(timeout=0.1)
        self.assertEqual(dequeued, snap)
        self.assertEqual(iq.qsize(), 0)
        self.assertTrue(iq.empty())

        m2 = iq.get_metrics()
        self.assertEqual(m2.enqueued_count, 1)
        self.assertEqual(m2.dequeued_count, 1)
        self.assertEqual(m2.dropped_count, 0)
        self.assertEqual(m2.current_depth, 0)
        self.assertEqual(m2.max_depth, 1)

    def test_bounded_capacity_overflow_policy(self):
        iq = InferenceQueue(maxsize=3)
        s1 = _make_dummy_snapshot(80)
        s2 = _make_dummy_snapshot(443)
        s3 = _make_dummy_snapshot(8080)
        s4 = _make_dummy_snapshot(9000)
        s5 = _make_dummy_snapshot(9999)

        # Fill to capacity
        self.assertTrue(iq.enqueue(s1))
        self.assertTrue(iq.enqueue(s2))
        self.assertTrue(iq.enqueue(s3))
        self.assertEqual(iq.qsize(), 3)

        # 4th and 5th should be non-blockingly dropped
        t0 = time.monotonic()
        self.assertFalse(iq.enqueue(s4))
        self.assertFalse(iq.enqueue(s5))
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.1)

        metrics = iq.get_metrics()
        self.assertEqual(metrics.enqueued_count, 3)
        self.assertEqual(metrics.dropped_count, 2)
        self.assertEqual(metrics.current_depth, 3)
        self.assertEqual(metrics.max_depth, 3)

        # Dequeue one item to make room
        item = iq.dequeue()
        self.assertEqual(item, s1)
        self.assertEqual(iq.qsize(), 2)

        # Now enqueueing should succeed again
        s6 = _make_dummy_snapshot(8888)
        self.assertTrue(iq.enqueue(s6))
        self.assertEqual(iq.qsize(), 3)

        m_after = iq.get_metrics()
        self.assertEqual(m_after.enqueued_count, 4)
        self.assertEqual(m_after.dequeued_count, 1)
        self.assertEqual(m_after.dropped_count, 2)

    def test_dequeue_timeout_on_empty(self):
        iq = InferenceQueue(maxsize=5)
        t0 = time.monotonic()
        res = iq.dequeue(timeout=0.05)
        elapsed = time.monotonic() - t0
        self.assertIsNone(res)
        self.assertGreaterEqual(elapsed, 0.04)

    def test_close_and_drain_behavior(self):
        iq = InferenceQueue(maxsize=5)
        s1 = _make_dummy_snapshot(80)
        s2 = _make_dummy_snapshot(443)
        iq.enqueue(s1)
        iq.enqueue(s2)

        # Close without discarding remaining items
        iq.close(discard_remaining=False)
        self.assertTrue(iq.is_closed)

        # Enqueue after close raises QueueClosedError
        with self.assertRaises(QueueClosedError):
            iq.enqueue(_make_dummy_snapshot(8080))

        # Remaining items can still be drained in FIFO order
        d1 = iq.dequeue()
        d2 = iq.dequeue()
        self.assertEqual(d1, s1)
        self.assertEqual(d2, s2)

        # Once drained and closed, dequeue returns None immediately
        t0 = time.monotonic()
        res = iq.dequeue(timeout=1.0)
        elapsed = time.monotonic() - t0
        self.assertIsNone(res)
        self.assertLess(elapsed, 0.1)

        m = iq.get_metrics()
        self.assertEqual(m.enqueued_count, 2)
        self.assertEqual(m.dequeued_count, 2)
        self.assertEqual(m.current_depth, 0)
        self.assertTrue(m.is_closed)

    def test_close_and_discard_behavior(self):
        iq = InferenceQueue(maxsize=5)
        iq.enqueue(_make_dummy_snapshot(80))
        iq.enqueue(_make_dummy_snapshot(443))
        self.assertEqual(iq.qsize(), 2)

        # Close with discard_remaining=True
        iq.close(discard_remaining=True)
        self.assertTrue(iq.is_closed)
        self.assertEqual(iq.qsize(), 0)
        self.assertTrue(iq.empty())

        # Dequeue returns None immediately
        self.assertIsNone(iq.dequeue(timeout=0.1))

        # Accounting is preserved
        m = iq.get_metrics()
        self.assertEqual(m.enqueued_count, 2)
        self.assertEqual(m.dequeued_count, 0)
        self.assertEqual(m.current_depth, 0)
        self.assertTrue(m.is_closed)

    def test_repeated_close_is_safe_and_idempotent(self):
        iq = InferenceQueue(maxsize=5)
        iq.close()
        iq.close()
        iq.close(discard_remaining=True)
        self.assertTrue(iq.is_closed)
        with self.assertRaises(QueueClosedError):
            iq.enqueue(_make_dummy_snapshot(80))

    def test_metrics_immutability(self):
        iq = InferenceQueue(maxsize=5)
        m = iq.get_metrics()
        with self.assertRaises(FrozenInstanceError):
            m.enqueued_count = 100

    def test_blocking_dequeue_exits_promptly_on_close(self):
        """A consumer waiting indefinitely (timeout=None) on an empty queue must exit promptly once closed."""
        iq = InferenceQueue(maxsize=5)
        consumer_started = threading.Event()
        result_holder = []

        def consumer_task():
            consumer_started.set()
            res = iq.dequeue(timeout=None)
            result_holder.append(res)

        consumer_thread = threading.Thread(target=consumer_task, daemon=True)
        consumer_thread.start()

        # Wait until consumer thread has actively started
        self.assertTrue(consumer_started.wait(timeout=2.0))
        # Brief pause to ensure consumer is inside dequeue loop
        time.sleep(0.02)

        t0 = time.monotonic()
        iq.close(discard_remaining=False)
        consumer_thread.join(timeout=2.0)
        elapsed = time.monotonic() - t0

        self.assertFalse(consumer_thread.is_alive(), "Consumer thread should have exited upon closure")
        self.assertLess(elapsed, 0.25, f"Consumer took too long to exit: {elapsed:.3f}s")
        self.assertEqual(result_holder, [None])

    def test_enqueue_close_race_synchronization(self):
        """No item may be accepted after close() has completed its lock acquisition."""
        iq = InferenceQueue(maxsize=100)
        barrier = threading.Barrier(2)
        close_completed = threading.Event()
        enqueued_after_close = []

        def producer_task():
            barrier.wait()
            for i in range(200):
                snap = _make_dummy_snapshot(1000 + i)
                try:
                    iq.enqueue(snap)
                    # If this succeeded after close finished, record violation
                    if close_completed.is_set():
                        enqueued_after_close.append(i)
                except QueueClosedError:
                    # Expected once closed
                    pass

        def closer_task():
            barrier.wait()
            # Brief yield to interleave with producer
            time.sleep(0.005)
            iq.close(discard_remaining=False)
            close_completed.set()

        p = threading.Thread(target=producer_task)
        c = threading.Thread(target=closer_task)

        p.start()
        c.start()
        p.join(timeout=5.0)
        c.join(timeout=5.0)

        self.assertEqual(
            enqueued_after_close,
            [],
            "No snapshot should have been enqueued after close() completed.",
        )
        self.assertTrue(iq.is_closed)

    def test_repeated_concurrent_enqueue_close_attempts(self):
        """Stress test concurrent producers against closer across multiple rounds."""
        for round_idx in range(5):
            iq = InferenceQueue(maxsize=20)
            barrier = threading.Barrier(4)
            accepted = []
            accepted_lock = threading.Lock()

            def producer(pid: int):
                barrier.wait()
                for i in range(30):
                    snap = _make_dummy_snapshot(2000 + pid * 50 + i)
                    try:
                        ok = iq.enqueue(snap)
                        if ok:
                            with accepted_lock:
                                accepted.append(snap)
                    except QueueClosedError:
                        break

            def closer():
                barrier.wait()
                time.sleep(0.002)
                iq.close(discard_remaining=False)

            producers = [threading.Thread(target=producer, args=(p,)) for p in range(3)]
            closer_thread = threading.Thread(target=closer)

            for t in producers + [closer_thread]:
                t.start()
            for t in producers + [closer_thread]:
                t.join(timeout=5.0)

            # Drain queue and check consistency
            drained = []
            while True:
                item = iq.dequeue(timeout=0.01)
                if item is None:
                    break
                drained.append(item)

            self.assertEqual(len(drained), len(accepted))
            m = iq.get_metrics()
            self.assertEqual(m.enqueued_count, len(accepted))
            self.assertEqual(m.dequeued_count, len(drained))
            self.assertEqual(m.current_depth, 0)
            self.assertTrue(m.is_closed)

    def test_concurrent_producers_and_consumers(self):
        iq = InferenceQueue(maxsize=50)
        n_producers = 4
        items_per_producer = 50
        consumed_items = []
        consumed_lock = threading.Lock()
        stop_consumers = threading.Event()

        def producer_worker(prod_id: int):
            for i in range(items_per_producer):
                snap = _make_dummy_snapshot(1000 + prod_id * 100 + i)
                iq.enqueue(snap)
                time.sleep(0.001)

        def consumer_worker():
            while not stop_consumers.is_set() or not iq.empty():
                item = iq.dequeue(timeout=0.01)
                if item is not None:
                    with consumed_lock:
                        consumed_items.append(item)

        producers = [threading.Thread(target=producer_worker, args=(p,)) for p in range(n_producers)]
        consumers = [threading.Thread(target=consumer_worker) for _ in range(2)]

        for c in consumers:
            c.start()
        for p in producers:
            p.start()

        for p in producers:
            p.join()

        time.sleep(0.1)
        stop_consumers.set()
        for c in consumers:
            c.join()

        metrics = iq.get_metrics()
        total_attempted = n_producers * items_per_producer
        self.assertEqual(metrics.enqueued_count + metrics.dropped_count, total_attempted)
        self.assertEqual(metrics.dequeued_count, len(consumed_items))
        self.assertEqual(metrics.current_depth, iq.qsize())
        self.assertGreaterEqual(metrics.max_depth, 1)


if __name__ == '__main__':
    unittest.main()
