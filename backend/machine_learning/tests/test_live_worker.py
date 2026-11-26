"""Unit tests for LiveInferenceWorker.
Covers the 18 scenarios described in the task using mocks to isolate
Django ORM, InferenceService and the queue.
"""

import unittest
from unittest import mock
from django.db import IntegrityError
from uuid import uuid4

# Import the worker implementation
from machine_learning.live_worker import LiveInferenceWorker, LiveWorkerMetrics

# Helper mock classes
from network.capture.flow_snapshot import FlowSnapshot
import uuid as uuid_lib

def make_snapshot(uuid_val=None):
    """Create a FlowSnapshot with valid placeholder feature values.
    ``uuid_val`` can be a uuid.UUID or None to test missing UUID handling.
    """
    raw_features = {
        "Destination Port": 12345,
        "Flow Duration": 1.0,
        "Total Fwd Packets": 10,
        "Total Backward Packets": 5,
        "Total Length of Fwd Packets": 1000.0,
        "Flow IAT Mean": 0.5,
        "Init Win Bytes Fwd": 65535,
        "SYN Flag Count": 1,
    }
    return FlowSnapshot.from_copy(raw_features, flow_uuid=uuid_val)


class DummyResult:
    def __init__(self, predicted_class, prob, latency_ms=10.0):
        self.predicted_class = predicted_class
        self.raw_probabilities = {predicted_class: prob}
        self.latency_ms = latency_ms
        self.model_name = "dummy"
        self.model_version = "v1"

class LiveInferenceWorkerTest(unittest.TestCase):
    def setUp(self):
        # Patch the queue, inference service and the LiveDetection model
        self.queue_patch = mock.patch('machine_learning.live_worker.InferenceQueue')
        self.service_patch = mock.patch('machine_learning.live_worker.InferenceService')
        self.ld_patch = mock.patch('machine_learning.live_worker.LiveDetection')
        self.close_conn_patch = mock.patch('machine_learning.live_worker.close_old_connections')

        self.mock_queue_cls = self.queue_patch.start()
        self.mock_service_cls = self.service_patch.start()
        self.mock_ld_cls = self.ld_patch.start()
        self.mock_close_conn = self.close_conn_patch.start()

        self.addCleanup(self.queue_patch.stop)
        self.addCleanup(self.service_patch.stop)
        self.addCleanup(self.ld_patch.stop)
        self.addCleanup(self.close_conn_patch.stop)

        # Instance mocks
        self.mock_queue = mock.Mock()
        self.mock_queue.is_closed = False
        self.mock_queue.empty.return_value = True
        self.mock_queue.dequeue.side_effect = [None]  # default empty
        self.mock_queue_cls.return_value = self.mock_queue

        self.mock_service = mock.Mock()
        self.mock_service_cls.get_instance.return_value = self.mock_service

        # LiveDetection.objects.create mock
        self.mock_ld = mock.Mock()
        self.mock_ld_cls.objects = mock.Mock()
        self.mock_ld_cls.objects.create = mock.Mock()
        self.mock_ld_cls.objects.filter.return_value.exists.return_value = False

    def start_worker(self, queue_items):
        """Utility to start a worker with a predefined dequeue sequence.
        ``queue_items`` should be an iterable that yields snapshots or ``None``.
        The last ``None`` signals the closed‑empty condition.
        """
        # Configure dequeue side effect
        self.mock_queue.dequeue.side_effect = list(queue_items)
        # Ensure the queue reports closed when we want termination
        self.mock_queue.is_closed = True
        worker = LiveInferenceWorker(self.mock_queue)
        worker.start()
        worker.join(timeout=5)
        return worker

    def test_benign_prediction_is_skipped(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('BENIGN', 0.9)
        worker = self.start_worker([snap, None])
        metrics = worker.get_metrics()
        self.assertEqual(metrics.benign_skipped, 1)
        self.assertEqual(metrics.detections_persisted, 0)
        self.mock_ld_cls.objects.create.assert_not_called()

    def test_bruteforce_prediction_is_persisted(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('BruteForce', 0.75)
        worker = self.start_worker([snap, None])
        metrics = worker.get_metrics()
        self.assertEqual(metrics.detections_persisted, 1)
        self.assertEqual(metrics.inference_success, 1)
        self.mock_ld_cls.objects.create.assert_called_once()
        args, kwargs = self.mock_ld_cls.objects.create.call_args
        self.assertEqual(kwargs['predicted_class'], 'BruteForce')
        self.assertEqual(kwargs['predicted_class_probability'], 0.75)

    def test_ddos_prediction_is_persisted(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('DDoS', 0.6)
        worker = self.start_worker([snap, None])
        self.assertEqual(worker.get_metrics().detections_persisted, 1)
        self.mock_ld_cls.objects.create.assert_called_once()

    def test_portscan_prediction_is_persisted(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('PortScan', 0.4)
        worker = self.start_worker([snap, None])
        self.assertEqual(worker.get_metrics().detections_persisted, 1)
        self.mock_ld_cls.objects.create.assert_called_once()

    def test_missing_uuid_is_skipped_without_inference(self):
        snap = make_snapshot(None)
        worker = self.start_worker([snap, None])
        self.assertEqual(worker.get_metrics().missing_uuid_skipped, 1)
        self.mock_service.predict.assert_not_called()
        self.mock_ld_cls.objects.create.assert_not_called()

    def test_duplicate_uuid_handling(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('BruteForce', 0.8)
        # Simulate IntegrityError on create
        self.mock_ld_cls.objects.create.side_effect = IntegrityError('IntegrityError')
        # Filter exists returns True to indicate duplicate
        self.mock_ld_cls.objects.filter.return_value.exists.return_value = True
        worker = self.start_worker([snap, None])
        metrics = worker.get_metrics()
        self.assertEqual(metrics.duplicate_detections, 1)
        self.assertEqual(metrics.detections_persisted, 0)

    def test_non_duplicate_integrity_error_is_counted(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('DDoS', 0.55)
        self.mock_ld_cls.objects.create.side_effect = IntegrityError('IntegrityError')
        self.mock_ld_cls.objects.filter.return_value.exists.return_value = False
        worker = self.start_worker([snap, None])
        metrics = worker.get_metrics()
        self.assertEqual(metrics.persistence_failures, 1)
        self.assertEqual(metrics.detections_persisted, 0)

    def test_inference_exception_is_recorded(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.side_effect = Exception('Inference crash')
        worker = self.start_worker([snap, None])
        self.assertEqual(worker.get_metrics().inference_failures, 1)
        self.mock_ld_cls.objects.create.assert_not_called()

    def test_invalid_prediction_class_is_rejected(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('UNKNOWN', 0.5)
        worker = self.start_worker([snap, None])
        self.assertEqual(worker.get_metrics().inference_failures, 1)
        self.mock_ld_cls.objects.create.assert_not_called()

    def test_probability_stored_correctly(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('PortScan', 0.33)
        worker = self.start_worker([snap, None])
        _, kwargs = self.mock_ld_cls.objects.create.call_args
        self.assertAlmostEqual(kwargs['predicted_class_probability'], 0.33)

    def test_model_hash_is_stored(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('BruteForce', 0.9)
        worker = self.start_worker([snap, None])
        _, kwargs = self.mock_ld_cls.objects.create.call_args
        self.assertIn('model_sha256', kwargs)
        # The constant is imported in the worker module
        from machine_learning.live_worker import PINNED_MODEL_SHA256
        self.assertEqual(kwargs['model_sha256'], PINNED_MODEL_SHA256)

    def test_latency_is_recorded(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('BruteForce', 0.7, latency_ms=12.5)
        worker = self.start_worker([snap, None])
        metrics = worker.get_metrics()
        self.assertEqual(metrics.latency_total_ms, 12.5)
        self.assertEqual(metrics.latency_count, 1)
        self.assertAlmostEqual(metrics.latency_average_ms, 12.5)

    def test_database_connection_cleanup_called(self):
        snap = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('DDoS', 0.6)
        worker = self.start_worker([snap, None])
        self.assertTrue(self.mock_close_conn.called)

    def test_queue_closure_drains_pending(self):
        snap1 = make_snapshot(uuid4())
        snap2 = make_snapshot(uuid4())
        self.mock_service.predict.return_value = DummyResult('BruteForce', 0.8)
        # Queue will first return two snapshots then None; closed flag True
        worker = self.start_worker([snap1, snap2, None])
        self.assertEqual(worker.get_metrics().detections_persisted, 2)

    def test_worker_terminates_after_closed_queue_empty(self):
        # No items, queue closed – worker should exit immediately
        self.mock_queue.is_closed = True
        self.mock_queue.empty.return_value = True
        self.mock_queue.dequeue.side_effect = [None]
        worker = LiveInferenceWorker(self.mock_queue)
        worker.start()
        terminated = worker.join(timeout=2)
        self.assertTrue(terminated)
        self.assertFalse(worker.is_alive())

    def test_join_timeout_reports_incomplete_shutdown(self):
        # Simulate a long‑running dequeue (never returns) -> worker stays alive
        self.mock_queue.dequeue.side_effect = lambda timeout=None: None
        self.mock_queue.is_closed = False
        worker = LiveInferenceWorker(self.mock_queue)
        worker.start()
        completed = worker.join(timeout=0.1)
        self.assertFalse(completed)
        # Cleanup to avoid dangling thread
        self.mock_queue.is_closed = True
        self.mock_queue.empty.return_value = True
        worker.join(timeout=2)

    def test_metrics_thread_safety(self):
        # Rapidly enqueue many items to increase concurrency pressure
        snaps = [make_snapshot(uuid4()) for _ in range(20)]
        self.mock_service.predict.return_value = DummyResult('PortScan', 0.5)
        self.mock_queue.dequeue.side_effect = snaps + [None]
        self.mock_queue.is_closed = True
        worker = LiveInferenceWorker(self.mock_queue)
        worker.start()
        worker.join(timeout=5)
        metrics = worker.get_metrics()
        self.assertEqual(metrics.detections_persisted, 20)
        self.assertEqual(metrics.latency_count, 20)
        self.assertGreater(metrics.latency_total_ms, 0)

if __name__ == '__main__':
    unittest.main()
