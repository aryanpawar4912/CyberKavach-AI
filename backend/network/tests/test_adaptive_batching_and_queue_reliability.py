"""
Comprehensive Test Suite for Phase 1.0.2: Adaptive Micro-Batch Inference,
Queue Overload Accounting, Failure Handling, and Operational Observability.

Covers all 14 required failure and backpressure conditions:
1. Worker starts normally.
2. Worker shuts down cleanly.
3. Queue reaches capacity.
4. Queue temporarily overloads.
5. Worker processes batches.
6. Processing fails for one record.
7. Remaining batch records are handled correctly.
8. Database persistence temporarily fails.
9. Worker restarts.
10. Duplicate event arrives.
11. Out-of-order timestamp arrives.
12. Multiple threads submit simultaneously.
13. Capture ends while batches remain queued.
14. Queue drain during graceful shutdown.
"""

import threading
import time
import uuid
from typing import Dict, Any
from unittest import mock

from django.test import TransactionTestCase
from django.urls import reverse
from django.contrib.auth import get_user_model
from rest_framework import status
from rest_framework.test import APIClient

from network.capture.inference_queue import (
    InferenceQueue,
    QueueClosedError,
    QueueItemTypeError,
    register_active_queue,
    unregister_active_queue,
)
from network.capture.flow_snapshot import FlowSnapshot
from machine_learning.live_worker import (
    LiveInferenceWorker,
    register_active_worker,
    unregister_active_worker,
)
from machine_learning.inference_service import InferenceService, PredictionResult
from detection.models import LiveDetection
from accounts.models import UserRole

User = get_user_model()


def make_test_snapshot(
    port: int = 80,
    flow_uuid: Any = "AUTO",
    event_timestamp: float = None,
    source: str = "synthetic_lab_injection",
) -> FlowSnapshot:
    raw = {
        "Destination Port": port,
        "Flow Duration": 20000.0,
        "Total Fwd Packets": 3,
        "Total Backward Packets": 2,
        "Total Length of Fwd Packets": 36.0,
        "Flow IAT Mean": 2000.0,
        "Init Win Bytes Fwd": 29200,
        "SYN Flag Count": 2,
    }
    actual_uuid = uuid.uuid4() if flow_uuid == "AUTO" else flow_uuid
    return FlowSnapshot.from_copy(
        raw,
        flow_uuid=actual_uuid,
        detection_source=source,
        event_timestamp=event_timestamp or time.time(),
        sensor_id="sensor-test-01",
        tenant_id="tenant-test-01",
    )


class AdaptiveBatchingAndQueueReliabilityTests(TransactionTestCase):
    def setUp(self):
        self.client = APIClient()
        self.investigator = User.objects.create_user(
            username="inv_obs", email="inv_obs@cyberkavach.ai", password="Password123!"
        )
        self.investigator.profile.role = UserRole.INVESTIGATOR
        self.investigator.profile.save()

        # Mock inference service to return non-benign predictions for persistence verification
        self.mock_service = mock.MagicMock()
        self.mock_service.predict_batch.side_effect = lambda batch: [
            PredictionResult(
                predicted_class="BruteForce",
                raw_probabilities={"BruteForce": 0.88, "BENIGN": 0.12},
                latency_ms=1.5,
                model_name="random_forest",
                model_version="v2_validated",
            )
            for _ in batch
        ]
        self.mock_service.predict.return_value = PredictionResult(
            predicted_class="BruteForce",
            raw_probabilities={"BruteForce": 0.88, "BENIGN": 0.12},
            latency_ms=1.5,
            model_name="random_forest",
            model_version="v2_validated",
        )
        self.patcher = mock.patch(
            "machine_learning.inference_service.InferenceService.get_instance",
            return_value=self.mock_service,
        )
        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()
        unregister_active_queue("default")
        unregister_active_worker("default")

    # 1. Worker starts normally
    def test_01_worker_starts_normally(self):
        queue = InferenceQueue(maxsize=10)
        worker = LiveInferenceWorker(queue, max_batch_size=8, adaptive_batching=True)
        self.assertFalse(worker.is_alive())
        worker.start()
        self.assertTrue(worker.is_alive())
        queue.close()
        worker.join(timeout=2.0)
        self.assertFalse(worker.is_alive())

    # 2. Worker shuts down cleanly
    def test_02_worker_shuts_down_cleanly(self):
        queue = InferenceQueue(maxsize=10)
        worker = LiveInferenceWorker(queue, max_batch_size=4, adaptive_batching=True)
        worker.start()
        queue.close(discard_remaining=False)
        clean_exit = worker.join(timeout=2.0)
        self.assertTrue(clean_exit)
        self.assertFalse(worker.is_alive())

    # 3. Queue reaches capacity
    def test_03_queue_reaches_capacity(self):
        queue = InferenceQueue(maxsize=3)
        s1 = make_test_snapshot(80)
        s2 = make_test_snapshot(443)
        s3 = make_test_snapshot(8080)
        s4 = make_test_snapshot(22)

        self.assertTrue(queue.enqueue(s1))
        self.assertTrue(queue.enqueue(s2))
        self.assertTrue(queue.enqueue(s3))
        self.assertEqual(queue.qsize(), 3)

        # 4th overflows non-blockingly
        self.assertFalse(queue.enqueue(s4))
        m = queue.get_metrics()
        self.assertEqual(m.enqueued_count, 3)
        self.assertEqual(m.dropped_count, 1)

    # 4. Queue temporarily overloads and recovers
    def test_04_queue_temporarily_overloads(self):
        queue = InferenceQueue(maxsize=2)
        s1 = make_test_snapshot(80)
        s2 = make_test_snapshot(443)
        s3 = make_test_snapshot(8080)

        self.assertTrue(queue.enqueue(s1))
        self.assertTrue(queue.enqueue(s2))
        self.assertFalse(queue.enqueue(s3))  # dropped

        m = queue.get_metrics()
        self.assertTrue(m.is_degraded)
        self.assertEqual(m.dropped_count, 1)
        self.assertIsNotNone(m.last_dropped_event)
        self.assertEqual(m.last_dropped_event["reason"], "queue_capacity_saturated")
        self.assertEqual(m.last_dropped_event["overload_state"], "DEGRADED_OVERLOAD")

        # Drain one item, queue recovers capacity
        item = queue.dequeue(timeout=0.1)
        self.assertEqual(item, s1)
        self.assertEqual(queue.qsize(), 1)

        # Now an item can be enqueued again
        s4 = make_test_snapshot(9000)
        self.assertTrue(queue.enqueue(s4))
        self.assertEqual(queue.qsize(), 2)

    # 5. Worker processes batches
    def test_05_worker_processes_batches(self):
        queue = InferenceQueue(maxsize=20)
        worker = LiveInferenceWorker(queue, max_batch_size=4, max_wait_seconds=0.02, adaptive_batching=True)
        worker.start()

        for _ in range(8):
            queue.enqueue(make_test_snapshot(80))

        # Give worker time to process batches
        time.sleep(0.3)
        queue.close()
        worker.join(timeout=2.0)

        m = worker.get_metrics()
        self.assertEqual(m.items_dequeued, 8)
        self.assertGreaterEqual(m.batches_processed, 1)
        self.assertEqual(m.detections_persisted, 8)

    # 6 & 7. Processing fails for one record, remaining batch records handled correctly
    def test_06_and_07_processing_fails_one_record_remaining_handled(self):
        queue = InferenceQueue(maxsize=10)
        worker = LiveInferenceWorker(queue, max_batch_size=4, max_wait_seconds=0.02, adaptive_batching=True)
        worker.start()

        s1 = make_test_snapshot(80)
        s_bad = make_test_snapshot(80, flow_uuid=None)  # missing UUID
        s3 = make_test_snapshot(80)

        queue.enqueue(s1)
        queue.enqueue(s_bad)
        queue.enqueue(s3)

        time.sleep(0.3)
        queue.close()
        worker.join(timeout=2.0)

        m = worker.get_metrics()
        self.assertEqual(m.items_dequeued, 3)
        self.assertEqual(m.missing_uuid_skipped, 1)
        self.assertEqual(m.detections_persisted, 2)

    # 8. Database persistence temporarily fails -> retried without duplicates
    def test_08_database_persistence_temporarily_fails(self):
        queue = InferenceQueue(maxsize=10)
        worker = LiveInferenceWorker(
            queue,
            max_batch_size=2,
            max_wait_seconds=0.02,
            adaptive_batching=True,
            max_persistence_retries=2,
            retry_backoff_seconds=0.005,
        )

        original_create = LiveDetection.objects.create
        call_count = 0

        def flaky_create(**kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                from django.db import DatabaseError
                raise DatabaseError("Transient DB connection glitch")
            return original_create(**kwargs)

        with mock.patch("detection.models.LiveDetection.objects.create", side_effect=flaky_create):
            worker.start()
            s1 = make_test_snapshot(80)
            s2 = make_test_snapshot(80)
            queue.enqueue(s1)
            queue.enqueue(s2)

            time.sleep(0.3)
            queue.close()
            worker.join(timeout=2.0)

        m = worker.get_metrics()
        self.assertEqual(m.total_retried, 1)
        self.assertEqual(m.persistence_failures, 0)
        self.assertEqual(m.detections_persisted, 2)
        self.assertEqual(m.items_dequeued, 2)
        self.assertEqual(LiveDetection.objects.filter(flow_uuid=s1.flow_uuid).count(), 1)
        self.assertEqual(LiveDetection.objects.filter(flow_uuid=s2.flow_uuid).count(), 1)

    # 8b. Permanent DB persistence failure after exhausting retries
    def test_08b_database_persistence_permanent_failure(self):
        queue = InferenceQueue(maxsize=10)
        worker = LiveInferenceWorker(
            queue,
            max_batch_size=2,
            max_wait_seconds=0.02,
            adaptive_batching=True,
            max_persistence_retries=2,
            retry_backoff_seconds=0.001,
        )

        from django.db import DatabaseError
        with mock.patch("detection.models.LiveDetection.objects.create", side_effect=DatabaseError("Permanent disk error")):
            worker.start()
            queue.enqueue(make_test_snapshot(80))
            time.sleep(0.3)
            queue.close()
            worker.join(timeout=2.0)

        m = worker.get_metrics()
        self.assertEqual(m.total_retried, 2)
        self.assertEqual(m.persistence_failures, 1)
        self.assertEqual(m.detections_persisted, 0)

    # 9. Worker restarts
    def test_09_worker_restarts(self):
        queue = InferenceQueue(maxsize=10)

        # Worker 1
        w1 = LiveInferenceWorker(queue, max_batch_size=2, adaptive_batching=True)
        w1.start()
        queue.enqueue(make_test_snapshot(80))
        time.sleep(0.2)
        # Stop worker 1 cleanly without closing queue
        w1.stop()
        w1.join(timeout=1.0)
        self.assertFalse(w1.is_alive())

        # Worker 2 resumes from same queue
        w2 = LiveInferenceWorker(queue, max_batch_size=2, adaptive_batching=True)
        w2.start()
        queue.enqueue(make_test_snapshot(80))
        time.sleep(0.3)
        queue.close()
        w2.join(timeout=2.0)

        m2 = w2.get_metrics()
        self.assertGreaterEqual(m2.items_dequeued, 1)

        m2 = w2.get_metrics()
        self.assertGreaterEqual(m2.items_dequeued, 1)

    # 10. Duplicate event arrives
    def test_10_duplicate_event_arrives(self):
        queue = InferenceQueue(maxsize=10)
        worker = LiveInferenceWorker(queue, max_batch_size=2, max_wait_seconds=0.02, adaptive_batching=True)
        worker.start()

        shared_uuid = uuid.uuid4()
        s1 = make_test_snapshot(80, flow_uuid=shared_uuid)
        s2 = make_test_snapshot(80, flow_uuid=shared_uuid)

        queue.enqueue(s1)
        queue.enqueue(s2)

        time.sleep(0.3)
        queue.close()
        worker.join(timeout=2.0)

        m = worker.get_metrics()
        self.assertEqual(m.items_dequeued, 2)
        self.assertEqual(m.detections_persisted, 1)
        self.assertEqual(m.duplicate_detections, 1)
        self.assertEqual(LiveDetection.objects.filter(flow_uuid=shared_uuid).count(), 1)

    # 11. Out-of-order timestamp arrives
    def test_11_out_of_order_timestamp_arrives(self):
        queue = InferenceQueue(maxsize=10)
        t_now = time.time()
        # Item 1 has newer timestamp, item 2 has older timestamp
        s1 = make_test_snapshot(80, event_timestamp=t_now + 10.0)
        s2 = make_test_snapshot(80, event_timestamp=t_now - 50.0)

        queue.enqueue(s1)
        queue.enqueue(s2)

        # Dequeue preserves exact FIFO queue arrival order
        d1 = queue.dequeue()
        d2 = queue.dequeue()

        self.assertEqual(d1.event_timestamp, t_now + 10.0)
        self.assertEqual(d2.event_timestamp, t_now - 50.0)
        self.assertEqual(d1, s1)
        self.assertEqual(d2, s2)

    # 12. Multiple threads submit simultaneously
    def test_12_multiple_threads_submit_simultaneously(self):
        queue = InferenceQueue(maxsize=200)
        num_threads = 5
        items_per_thread = 20

        def producer_task(t_idx):
            for i in range(items_per_thread):
                s = make_test_snapshot(80)
                queue.enqueue(s)

        threads = [threading.Thread(target=producer_task, args=(i,)) for i in range(num_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        m = queue.get_metrics()
        self.assertEqual(m.enqueued_count, num_threads * items_per_thread)
        self.assertEqual(m.dropped_count, 0)
        self.assertEqual(queue.qsize(), num_threads * items_per_thread)

    # 13. Capture ends while batches remain queued
    def test_13_capture_ends_while_batches_remain_queued(self):
        queue = InferenceQueue(maxsize=20)
        for _ in range(6):
            queue.enqueue(make_test_snapshot(80))

        # Close queue (capture ends)
        queue.close(discard_remaining=False)
        self.assertTrue(queue.is_closed)
        self.assertEqual(queue.qsize(), 6)

        worker = LiveInferenceWorker(queue, max_batch_size=4, max_wait_seconds=0.02, adaptive_batching=True)
        worker.start()
        worker.join(timeout=2.0)

        m = worker.get_metrics()
        self.assertEqual(m.items_dequeued, 6)
        self.assertEqual(queue.qsize(), 0)

    # 14. Queue drain during graceful shutdown
    def test_14_queue_drain_during_graceful_shutdown(self):
        queue = InferenceQueue(maxsize=20)
        for _ in range(5):
            queue.enqueue(make_test_snapshot(80))

        queue.close(discard_remaining=False)
        worker = LiveInferenceWorker(queue, max_batch_size=2, adaptive_batching=True)
        worker.start()
        clean = worker.join(timeout=2.0)

        self.assertTrue(clean)
        self.assertEqual(queue.qsize(), 0)
        self.assertEqual(worker.get_metrics().items_dequeued, 5)

    # 15. Operational Observability API endpoint
    def test_15_observability_api_endpoint(self):
        queue = InferenceQueue(maxsize=25)
        register_active_queue("default", queue)

        worker = LiveInferenceWorker(queue, max_batch_size=4, adaptive_batching=True)
        register_active_worker("default", worker)
        worker.start()

        # Enqueue some items
        queue.enqueue(make_test_snapshot(80))
        queue.enqueue(make_test_snapshot(80))

        self.client.force_authenticate(user=self.investigator)
        url = reverse("monitor-queue-metrics")
        res = self.client.get(url)

        self.assertEqual(res.status_code, status.HTTP_200_OK)
        data = res.json()

        self.assertTrue(data["queue_configured"])
        self.assertEqual(data["queue_capacity"], 25)
        self.assertIn(data["worker_health"], ["running", "idle", "stopped"])
        self.assertIn("status", data)
        self.assertIn("recent_p95_latency_ms", data)
        self.assertIn("current_inference_throughput_fps", data)
        self.assertIn("total_retried", data)
        self.assertIn("last_successfully_processed_event", data)

        queue.close()
        worker.join(timeout=2.0)

    # 16. Degraded state visibility when queue drops events
    def test_16_degraded_state_observability_on_drop(self):
        queue = InferenceQueue(maxsize=1)
        register_active_queue("default", queue)
        self.assertTrue(queue.enqueue(make_test_snapshot(80)))
        self.assertFalse(queue.enqueue(make_test_snapshot(443)))  # dropped

        self.client.force_authenticate(user=self.investigator)
        res = self.client.get(reverse("monitor-queue-metrics"))
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        data = res.json()
        self.assertEqual(data["status"], "degraded")
        self.assertTrue(data["is_degraded"])
        self.assertEqual(data["total_rejected"], 1)
        self.assertEqual(len(data["recent_dropped_events"]), 1)

    # 17. Unavailable metrics distinguished from zero when idle
    def test_17_idle_observability_unavailable_metrics_are_none(self):
        unregister_active_queue("default")
        unregister_active_worker("default")
        self.client.force_authenticate(user=self.investigator)
        res = self.client.get(reverse("monitor-queue-metrics"))
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        data = res.json()
        self.assertFalse(data["queue_configured"])
        self.assertIsNone(data["queue_capacity"])
        self.assertIsNone(data["total_processed"])
        self.assertIsNone(data["total_retried"])
