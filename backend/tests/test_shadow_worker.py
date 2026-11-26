"""
Focused unit and integration tests for CyberKavach AI Phase 5.3.4:
Shadow Inference Worker.

Verifies:
1. Default initialization and idle state.
2. Deterministic start/stop lifecycle and duplicate start refusal.
3. Queue consumption and valid model prediction execution.
4. Exception isolation: malformed snapshot/prediction errors do not terminate worker.
5. Prompt shutdown while idle (no busy-waiting or timeout hangs).
6. Safe shutdown with queued items (drain vs discard).
7. Repeated start/stop cycles without thread leaks.
8. Strict shadow mode: zero alerts, zero detection records, zero database mutations.
9. Configuration gating: ML_SHADOW_MODE_ENABLED enforcement.
10. PacketCaptureEngine integration and status exposure.
"""

import os
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

backend_dir = str(Path(__file__).resolve().parent.parent)
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")

import django
django.setup()

from django.test import TestCase, override_settings

from alerts.models import SecurityAlert
from detection.models import DetectionRecord
from machine_learning.inference_service import InferenceService, InferenceValidationError, PredictionResult
from machine_learning.shadow_worker import (
    STATE_RUNNING,
    STATE_STOPPED,
    STATE_STOPPING,
    ShadowInferenceWorker,
    ShadowWorkerMetrics,
)
from network.capture.flow_snapshot import FlowSnapshot
from network.capture.inference_queue import InferenceQueue
from network.capture.packet_capture import PacketCaptureEngine


class TestShadowInferenceWorker(TestCase):
    """Test suite for ShadowInferenceWorker."""

    def setUp(self):
        self.queue = InferenceQueue(maxsize=100)
        self.worker = ShadowInferenceWorker(
            queue=self.queue,
            poll_interval=0.02,  # fast slicing for tests
            drain_on_shutdown=True,
        )

    def tearDown(self):
        if self.worker.is_running:
            self.worker.stop(timeout=2.0)
        if not self.queue.is_closed:
            self.queue.close(discard_remaining=True)

    def _create_sample_snapshot(
        self,
        dst_port: int = 80,
        flow_duration: float = 100000.0,
        total_fwd_packets: int = 2,
        total_bwd_packets: int = 2,
        total_len_fwd_packets: float = 120.0,
        flow_iat_mean: float = 50000.0,
        init_win_bytes_fwd: int = 65535,
        syn_flag_count: int = 2,
    ) -> FlowSnapshot:
        return FlowSnapshot(
            destination_port=dst_port,
            flow_duration=flow_duration,
            total_fwd_packets=total_fwd_packets,
            total_bwd_packets=total_bwd_packets,
            total_len_fwd_packets=total_len_fwd_packets,
            flow_iat_mean=flow_iat_mean,
            init_win_bytes_fwd=init_win_bytes_fwd,
            syn_flag_count=syn_flag_count,
        )

    def test_default_state_and_initialization(self):
        """Worker must initialize in STOPPED state with zero counts and no background thread running."""
        self.assertFalse(self.worker.is_running)
        self.assertEqual(self.worker.current_state, STATE_STOPPED)
        metrics = self.worker.get_metrics()
        self.assertEqual(metrics.processed_count, 0)
        self.assertEqual(metrics.failed_count, 0)
        self.assertIsNone(metrics.last_latency_ms)
        self.assertIsNone(metrics.last_predicted_class)
        self.assertFalse(metrics.is_running)
        self.assertEqual(metrics.current_state, STATE_STOPPED)

    def test_start_and_stop_lifecycle(self):
        """Worker must start background thread and stop cleanly with correct state transitions."""
        self.worker.start()
        self.assertTrue(self.worker.is_running)
        self.assertEqual(self.worker.current_state, STATE_RUNNING)

        # Duplicate start must raise RuntimeError
        with self.assertRaises(RuntimeError) as ctx:
            self.worker.start()
        self.assertIn("already running", str(ctx.exception))

        # Stop worker
        self.worker.stop(timeout=2.0)
        self.assertFalse(self.worker.is_running)
        self.assertEqual(self.worker.current_state, STATE_STOPPED)

        # Calling stop again must be safe no-op
        self.worker.stop(timeout=1.0)
        self.assertFalse(self.worker.is_running)

    def test_queue_consumption_and_valid_predictions(self):
        """Worker must dequeue snapshots, invoke inference service, and update metrics without alerts."""
        mock_service = MagicMock(spec=InferenceService)
        mock_service.predict.return_value = PredictionResult(
            predicted_class="BENIGN",
            raw_probabilities={"BENIGN": 0.98, "DDoS": 0.01, "PortScan": 0.01, "BruteForce": 0.0},
            latency_ms=1.45,
            model_name="RandomForestClassifier",
            model_version="v2_validated",
        )

        worker = ShadowInferenceWorker(
            queue=self.queue,
            inference_service=mock_service,
            poll_interval=0.01,
        )

        # Enqueue 3 snapshots
        for i in range(3):
            snap = self._create_sample_snapshot(dst_port=80 + i)
            self.queue.enqueue(snap)

        worker.start()

        # Wait for queue to drain
        for _ in range(50):
            if worker.get_metrics().processed_count == 3:
                break
            time.sleep(0.02)

        worker.stop(timeout=2.0)

        metrics = worker.get_metrics()
        self.assertEqual(metrics.processed_count, 3)
        self.assertEqual(metrics.failed_count, 0)
        self.assertEqual(metrics.last_predicted_class, "BENIGN")
        self.assertEqual(metrics.last_latency_ms, 1.45)
        self.assertEqual(mock_service.predict.call_count, 3)

    def test_exception_isolation_on_malformed_snapshot(self):
        """Prediction or validation failures must increment failed count and NOT terminate worker."""
        mock_service = MagicMock(spec=InferenceService)
        # Alternate: first success, second raises, third success
        mock_service.predict.side_effect = [
            PredictionResult("BENIGN", {"BENIGN": 1.0}, 1.2, "RF", "v2"),
            InferenceValidationError("Corrupted feature vector"),
            PredictionResult("PortScan", {"PortScan": 0.95}, 1.8, "RF", "v2"),
        ]

        worker = ShadowInferenceWorker(
            queue=self.queue,
            inference_service=mock_service,
            poll_interval=0.01,
        )

        # Enqueue 3 snapshots
        for i in range(3):
            self.queue.enqueue(self._create_sample_snapshot(dst_port=443 + i))

        worker.start()

        for _ in range(50):
            m = worker.get_metrics()
            if m.processed_count == 2 and m.failed_count == 1:
                break
            time.sleep(0.02)

        # Worker thread must still be alive and running despite exception on item #2
        self.assertTrue(worker.is_running)

        worker.stop(timeout=2.0)
        final_metrics = worker.get_metrics()
        self.assertEqual(final_metrics.processed_count, 2)
        self.assertEqual(final_metrics.failed_count, 1)
        self.assertEqual(final_metrics.last_predicted_class, "PortScan")

    def test_shutdown_while_idle(self):
        """Stopping an idle worker must complete promptly without waiting for the full timeout."""
        self.worker.start()
        self.assertTrue(self.worker.is_running)

        t_start = time.monotonic()
        self.worker.stop(timeout=5.0)
        t_elapsed = time.monotonic() - t_start

        self.assertFalse(self.worker.is_running)
        # Sliced wait polling (0.02s) must allow stop to return in < 0.2s, not 5.0s
        self.assertLess(t_elapsed, 0.3)

    def test_shutdown_with_queued_items_drain(self):
        """Worker with drain_on_shutdown=True must process all buffered queue items before exiting."""
        mock_service = MagicMock(spec=InferenceService)
        mock_service.predict.return_value = PredictionResult("BENIGN", {"BENIGN": 1.0}, 1.0, "RF", "v2")

        worker = ShadowInferenceWorker(
            queue=self.queue,
            inference_service=mock_service,
            poll_interval=0.01,
            drain_on_shutdown=True,
        )

        # Enqueue 4 items before starting
        for i in range(4):
            self.queue.enqueue(self._create_sample_snapshot(dst_port=1000 + i))

        worker.start()
        # Immediately stop with drain=True
        worker.stop(timeout=2.0, drain=True)

        self.assertFalse(worker.is_running)
        self.assertEqual(worker.get_metrics().processed_count, 4)
        self.assertEqual(self.queue.qsize(), 0)

    def test_shutdown_with_queued_items_no_drain(self):
        """Worker stopped with drain=False must exit immediately without draining remaining items."""
        def slow_predict(df):
            time.sleep(0.05)
            return PredictionResult("BENIGN", {"BENIGN": 1.0}, 1.0, "RF", "v2")

        mock_service = MagicMock(spec=InferenceService)
        mock_service.predict.side_effect = slow_predict

        worker = ShadowInferenceWorker(
            queue=self.queue,
            inference_service=mock_service,
            poll_interval=0.01,
            drain_on_shutdown=False,
        )

        # Enqueue 10 items before starting
        for i in range(10):
            self.queue.enqueue(self._create_sample_snapshot(dst_port=2000 + i))

        # Start worker and stop with drain=False almost immediately
        worker.start()
        time.sleep(0.02)
        worker.stop(timeout=2.0, drain=False)

        self.assertFalse(worker.is_running)
        # With slow predictions (0.05s per item), only 1 or 2 items will have been processed
        self.assertLess(worker.get_metrics().processed_count, 10)
        self.assertGreater(self.queue.qsize(), 0)

    def test_anomalous_prediction_creates_no_alert_or_enforcement(self):
        """Predicting malicious classes (e.g. DDoS, PortScan) in shadow mode creates no alerts or records."""
        initial_alerts = SecurityAlert.objects.count()
        initial_detections = DetectionRecord.objects.count()

        mock_service = MagicMock(spec=InferenceService)
        mock_service.predict.return_value = PredictionResult(
            predicted_class="DDoS",
            raw_probabilities={"DDoS": 0.99, "BENIGN": 0.01, "PortScan": 0.0, "BruteForce": 0.0},
            latency_ms=2.1,
            model_name="RandomForestClassifier",
            model_version="v2_validated",
        )

        worker = ShadowInferenceWorker(
            queue=self.queue,
            inference_service=mock_service,
            poll_interval=0.01,
        )

        for i in range(3):
            self.queue.enqueue(self._create_sample_snapshot(dst_port=53 + i))

        worker.start()
        for _ in range(50):
            if worker.get_metrics().processed_count == 3:
                break
            time.sleep(0.02)

        worker.stop(timeout=2.0)

        metrics = worker.get_metrics()
        self.assertEqual(metrics.processed_count, 3)
        self.assertEqual(metrics.last_predicted_class, "DDoS")

        # Database tables must remain completely untouched
        self.assertEqual(SecurityAlert.objects.count(), initial_alerts)
        self.assertEqual(DetectionRecord.objects.count(), initial_detections)

    def test_repeated_start_stop_cycles(self):
        """Repeated start and stop cycles must maintain deterministic state and leave no orphan threads."""
        for cycle in range(5):
            self.worker.start()
            self.assertTrue(self.worker.is_running)
            self.assertEqual(self.worker.current_state, STATE_RUNNING)

            self.worker.stop(timeout=1.0)
            self.assertFalse(self.worker.is_running)
            self.assertEqual(self.worker.current_state, STATE_STOPPED)

        # Check thread enumeration for leaked workers
        leaked_workers = [
            t for t in threading.enumerate()
            if t.name == "ShadowInferenceWorker" and t.is_alive()
        ]
        self.assertEqual(leaked_workers, [])

    def test_shadow_mode_zero_side_effects(self):
        """Shadow inference must never create alerts, insert detection records, or alter database."""
        initial_alerts = SecurityAlert.objects.count()
        initial_detections = DetectionRecord.objects.count()

        # Enqueue snapshots (including an anomalous profile)
        for i in range(5):
            self.queue.enqueue(self._create_sample_snapshot(dst_port=8080 + i))

        self.worker.start()

        for _ in range(100):
            if self.worker.get_metrics().processed_count >= 5:
                break
            time.sleep(0.05)

        self.worker.stop(timeout=5.0)

        # Verify database counts are strictly unchanged
        self.assertEqual(SecurityAlert.objects.count(), initial_alerts)
        self.assertEqual(DetectionRecord.objects.count(), initial_detections)

    def test_configuration_gating(self):
        """start_if_enabled must start only when both ML_INFERENCE_ENABLED and ML_SHADOW_MODE_ENABLED are True."""
        # 1. Both flags False (default)
        with override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False):
            started = self.worker.start_if_enabled()
            self.assertFalse(started)
            self.assertFalse(self.worker.is_running)

        # 2. Only inference enabled
        with override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False):
            started = self.worker.start_if_enabled()
            self.assertFalse(started)
            self.assertFalse(self.worker.is_running)

        # 3. Only shadow enabled
        with override_settings(ML_INFERENCE_ENABLED=False, ML_SHADOW_MODE_ENABLED=True):
            started = self.worker.start_if_enabled()
            self.assertFalse(started)
            self.assertFalse(self.worker.is_running)

        # 4. Both enabled
        with override_settings(ML_INFERENCE_ENABLED=True, ML_SHADOW_MODE_ENABLED=True):
            started = self.worker.start_if_enabled()
            self.assertTrue(started)
            self.assertTrue(self.worker.is_running)
            self.worker.stop(timeout=1.0)

    def test_engine_integration_with_shadow_worker(self):
        """PacketCaptureEngine must cleanly integrate and control shadow worker lifecycle."""
        engine = PacketCaptureEngine(inference_queue=self.queue)
        self.assertIsNone(engine.shadow_worker)

        # Attach worker
        worker = engine.attach_shadow_worker(self.worker)
        self.assertIs(engine.shadow_worker, self.worker)

        # Under default settings (ML_SHADOW_MODE_ENABLED=False), start_shadow_worker returns False
        with override_settings(ML_SHADOW_MODE_ENABLED=False):
            self.assertFalse(engine.start_shadow_worker(force=False))
            self.assertFalse(worker.is_running)

        # Forcing worker start succeeds
        self.assertTrue(engine.start_shadow_worker(force=True))
        self.assertTrue(worker.is_running)

        # Status includes shadow_worker metrics
        status = engine.get_status()
        self.assertIn("shadow_worker", status)
        self.assertTrue(status["shadow_worker"]["is_running"])
        self.assertEqual(status["shadow_worker"]["current_state"], STATE_RUNNING)

        # Stopping engine stops shadow worker
        engine.stop_shadow_worker(timeout=1.0)
        self.assertFalse(worker.is_running)


    def test_thread_reference_and_state_consistency(self):
        """Ensure the worker thread reference is not cleared before termination and that
        STATE_STOPPED is never reported while the thread is alive."""
        def slow_predict(df):
            time.sleep(0.05)
            return PredictionResult(
                predicted_class="BENIGN",
                raw_probabilities={"BENIGN": 1.0},
                latency_ms=0.1,
                model_name="RF",
                model_version="v2",
            )
        mock_service = MagicMock(spec=InferenceService)
        mock_service.predict.side_effect = slow_predict

        worker = ShadowInferenceWorker(
            queue=self.queue,
            inference_service=mock_service,
            poll_interval=0.01,
        )
        for i in range(3):
            self.queue.enqueue(self._create_sample_snapshot(dst_port=9000 + i))

        worker.start()
        thread_ref = worker._thread
        self.assertIsNotNone(thread_ref)
        self.assertTrue(thread_ref.is_alive())
        self.assertNotEqual(worker.current_state, STATE_STOPPED)
        self.assertTrue(worker.is_running)

        stopped = worker.stop(timeout=2.0)
        self.assertTrue(stopped)
        self.assertIsNone(worker._thread)
        self.assertEqual(worker.current_state, STATE_STOPPED)
        self.assertFalse(worker.is_running)

    def test_timed_out_stop_can_retry(self):
        """A stop call that times out should allow a subsequent call to complete shutdown."""
        def slow_predict(df):
            time.sleep(0.2)
            return PredictionResult(
                predicted_class="BENIGN",
                raw_probabilities={"BENIGN": 1.0},
                latency_ms=0.2,
                model_name="RF",
                model_version="v2",
            )
        mock_service = MagicMock(spec=InferenceService)
        mock_service.predict.side_effect = slow_predict

        worker = ShadowInferenceWorker(
            queue=self.queue,
            inference_service=mock_service,
            poll_interval=0.01,
        )
        for i in range(2):
            self.queue.enqueue(self._create_sample_snapshot(dst_port=8000 + i))
        worker.start()
        first = worker.stop(timeout=0.05)
        self.assertFalse(first)
        self.assertTrue(worker.is_running)
        second = worker.stop(timeout=2.0)
        self.assertTrue(second)
        self.assertFalse(worker.is_running)
        self.assertEqual(worker.current_state, STATE_STOPPED)

    def test_concurrent_external_stop_calls(self):
        """Two external callers invoking stop() concurrently must not corrupt lifecycle state."""
        mock_service = MagicMock(spec=InferenceService)
        mock_service.predict.return_value = PredictionResult(
            predicted_class="BENIGN",
            raw_probabilities={"BENIGN": 1.0},
            latency_ms=0.01,
            model_name="RF",
            model_version="v2",
        )
        worker = ShadowInferenceWorker(
            queue=self.queue,
            inference_service=mock_service,
            poll_interval=0.01,
        )
        for i in range(5):
            self.queue.enqueue(self._create_sample_snapshot(dst_port=7000 + i))
        worker.start()

        results = []
        def stopper():
            results.append(worker.stop(timeout=2.0))
        t1 = threading.Thread(target=stopper, name="stopper-1")
        t2 = threading.Thread(target=stopper, name="stopper-2")
        t1.start(); t2.start()
        t1.join(); t2.join()
        self.assertIn(True, results)
        self.assertFalse(worker.is_running)
        self.assertEqual(worker.current_state, STATE_STOPPED)
        self.assertIsNone(worker._thread)

if __name__ == "__main__":
    unittest.main()
    unittest.main()
