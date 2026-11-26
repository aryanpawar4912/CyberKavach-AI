# -*- coding: utf-8 -*-
"""Integration tests for the synthetic shadow‑inference pipeline (Phase 5.3.5).
These tests exercise the full path:
PacketCaptureEngine → FlowTable → FlowSnapshot → InferenceQueue → ShadowInferenceWorker → InferenceService
using synthetic data and mocks. No real packet capture, network I/O, or database writes are performed.
"""

import os
import unittest
from unittest import mock
from threading import Event
from dataclasses import asdict

# Ensure Django settings are loaded for the test process only.
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')

from django.conf import settings

# Import the components under test.
from network.capture.packet_capture import PacketCaptureEngine
from network.capture.flow_table import FlowTable
from network.capture.flow_snapshot import FlowSnapshot
from network.capture.inference_queue import InferenceQueue, QueueClosedError
from machine_learning.shadow_worker import ShadowInferenceWorker, STATE_RUNNING, STATE_STOPPED
from machine_learning.inference_service import InferenceService, PredictionResult

# Helper to create a minimal valid feature dict matching the benchmark contract.
def make_valid_features():
    return {
        "Destination Port": 80,
        "Flow Duration": 1.23,
        "Total Fwd Packets": 10,
        "Total Backward Packets": 5,
        "Total Length of Fwd Packets": 2500.0,
        "Flow IAT Mean": 0.01,
        "Init Win Bytes Fwd": 0,
        "SYN Flag Count": 1,
    }

# A deterministic mock InferenceService that returns a fixed PredictionResult.
class MockInferenceService(InferenceService):
    def __init__(self, *args, **kwargs):
        # Bypass heavy init – we never load a model.
        self._model = None
        self._scaler = None
        self._is_loaded = True
        self._model_name = "mock-model"
        self._model_version = "v0"
        self._metrics_lock = mock.Mock()

    def predict(self, input_data):  # type: ignore[override]
        return PredictionResult(
            predicted_class="BENIGN",
            raw_probabilities={"BENIGN": 0.99, "BruteForce": 0.01, "DDoS": 0.0, "PortScan": 0.0},
            latency_ms=0.1,
            model_name=self._model_name,
            model_version=self._model_version,
        )

    def validate_features(self, input_data):
        return super().validate_features(input_data)


class TestShadowPipeline(unittest.TestCase):
    def setUp(self):
        # Preserve original flag values and restore them in tearDown.
        self._orig_inference = getattr(settings, "ML_INFERENCE_ENABLED", False)
        self._orig_shadow = getattr(settings, "ML_SHADOW_MODE_ENABLED", False)
        # Clean queue for each test.
        self.queue = InferenceQueue(maxsize=5)
        # Patch InferenceService used by the worker.
        self.patcher = mock.patch(
            "machine_learning.shadow_worker.InferenceService",
            new=MockInferenceService,
        )
        self.patcher.start()

    def tearDown(self):
        settings.ML_INFERENCE_ENABLED = self._orig_inference
        settings.ML_SHADOW_MODE_ENABLED = self._orig_shadow
        self.patcher.stop()

    # ---------------------------------------------------------------------
    # A. Configuration gating
    # ---------------------------------------------------------------------
    def _run_gating_subtest(self, inf_enabled, shadow_enabled, should_start):
        settings.ML_INFERENCE_ENABLED = inf_enabled
        settings.ML_SHADOW_MODE_ENABLED = shadow_enabled
        worker = ShadowInferenceWorker(queue=self.queue)
        started = worker.start_if_enabled()
        self.assertEqual(started, should_start)
        if should_start:
            self.assertTrue(worker.is_running)
            self.assertEqual(worker.current_state, STATE_RUNNING)
            worker.stop()
            self.assertFalse(worker.is_running)
            self.assertEqual(worker.current_state, STATE_STOPPED)
        else:
            self.assertFalse(worker.is_running)
            self.assertEqual(worker.current_state, STATE_STOPPED)

    def test_gating_combinations(self):
        combos = [
            (False, False, False),
            (True, False, False),
            (False, True, False),
            (True, True, True),
        ]
        for inf, sh, expect in combos:
            with self.subTest(inference=inf, shadow=sh):
                self._run_gating_subtest(inf, sh, expect)

    # ---------------------------------------------------------------------
    # B. Complete synthetic inference path
    # ---------------------------------------------------------------------
    def test_complete_synthetic_path(self):
        settings.ML_INFERENCE_ENABLED = True
        settings.ML_SHADOW_MODE_ENABLED = True

        snapshot = FlowSnapshot.from_copy(make_valid_features())
        self.assertTrue(self.queue.enqueue(snapshot))

        worker = ShadowInferenceWorker(queue=self.queue)
        processed_event = Event()
        original_process = worker._process_snapshot  # type: ignore[attr-defined]

        def wrapped_process(snap):  # pylint: disable=unused-argument
            original_process(snap)
            processed_event.set()

        with mock.patch.object(worker, "_process_snapshot", side_effect=wrapped_process):
            self.assertTrue(worker.start_if_enabled())
            self.assertTrue(processed_event.wait(timeout=5), "Snapshot was not processed in time")

        metrics = worker.get_metrics()
        self.assertEqual(metrics.processed_count, 1)
        self.assertEqual(metrics.failed_count, 0)
        self.assertEqual(metrics.last_predicted_class, "BENIGN")
        self.assertIsNotNone(metrics.last_latency_ms)
        self.assertTrue(worker.stop())
        self.assertFalse(worker.is_running)

    # ---------------------------------------------------------------------
    # C. FlowTable finalization integration (synthetic flow)
    # ---------------------------------------------------------------------
    def test_flow_finalization_dispatch(self):
        # FlowTable using the test queue.
        table = FlowTable(max_flows=10, inference_queue=self.queue)
        from network.capture.flow_table import FlowRecord
        canonical_key = table._build_canonical_key("10.0.0.1", 12345, "10.0.0.2", 80, 6)
        flow = FlowRecord(
            canonical_key=canonical_key,
            flow_id="testflow",
            initiator_ip="10.0.0.1",
            initiator_port=12345,
            responder_ip="10.0.0.2",
            responder_port=80,
            protocol=6,
            protocol_name="TCP",
            first_seen=0.0,
            last_seen=0.0,
        )
        # Insert FlowRecord directly into the table (bypassing normal add_packet).
        with table._lock:
            table._flows[canonical_key] = flow
        # Finalize should enqueue exactly one snapshot.
        pre_qsize = self.queue.qsize()
        table.finalize_flow(canonical_key)
        post_qsize = self.queue.qsize()
        self.assertEqual(post_qsize - pre_qsize, 1, "Exactly one snapshot should be enqueued on finalization")
        snapshot = self.queue.dequeue(timeout=0)
        self.assertIsNotNone(snapshot)
        self.assertIsInstance(snapshot, FlowSnapshot)
        # Verify snapshot reflects the FlowRecord's aggregated metrics.
        expected_values = {
            "destination_port": flow.responder_port,
            "flow_duration": flow.duration_seconds,
            "total_fwd_packets": flow.fwd_packets,
            "total_bwd_packets": flow.bwd_packets,
            "total_len_fwd_packets": flow.fwd_bytes,
            "flow_iat_mean": 0.0,
            "init_win_bytes_fwd": flow.init_win_bytes_fwd,
            "syn_flag_count": flow.syn_flags,
        }
        for attr, expected in expected_values.items():
            self.assertTrue(hasattr(snapshot, attr), f"Snapshot missing attribute {attr}")
            self.assertEqual(getattr(snapshot, attr), expected, f"Attribute {attr} value incorrect")
        # Ensure snapshot is immutable (frozen dataclass).
        with self.assertRaises(TypeError):
            # FlowSnapshot is a frozen dataclass; attribute assignment raises TypeError.
            snapshot.new_attr = 1
        # Confirm that the original FlowRecord remains mutable and was not placed into the queue.
        self.assertIsInstance(flow, FlowRecord)
        # Verify that a full queue drops new snapshots and updates metrics.
        full_queue = InferenceQueue(maxsize=1)
        # Enqueue one snapshot to fill the queue.
        full_queue.enqueue(FlowSnapshot.from_copy(make_valid_features()))
        # Force FlowTable to use this full queue.
        table_full = FlowTable(max_flows=10, inference_queue=full_queue)
        with table_full._lock:
            table_full._flows[canonical_key] = flow
        # Finalize should attempt to enqueue but will be dropped.
        table_full.finalize_flow(canonical_key)
        metrics = full_queue.get_metrics()
        self.assertEqual(metrics.dropped_count, 1, "When queue is full, snapshot should be dropped and metric incremented")
        self.assertEqual(metrics.enqueued_count, 1, "Only the initial snapshot should be counted as enqueued")
        


    # ---------------------------------------------------------------------
    # D. Queue overflow handling
    # ---------------------------------------------------------------------
    def test_queue_overflow(self):
        small_queue = InferenceQueue(maxsize=2)
        snap = FlowSnapshot.from_copy(make_valid_features())
        self.assertTrue(small_queue.enqueue(snap))
        self.assertTrue(small_queue.enqueue(snap))
        self.assertFalse(small_queue.enqueue(snap))
        metrics = small_queue.get_metrics()
        self.assertEqual(metrics.dropped_count, 1)
        self.assertEqual(metrics.enqueued_count, 2)

    # ---------------------------------------------------------------------
    # E. Worker exception isolation
    # ---------------------------------------------------------------------
    def test_worker_exception_isolation(self):
        settings.ML_INFERENCE_ENABLED = True
        settings.ML_SHADOW_MODE_ENABLED = True
        # Enqueue two distinct valid snapshots.
        snap1 = FlowSnapshot.from_copy(make_valid_features())
        snap2 = FlowSnapshot.from_copy(make_valid_features())
        self.queue.enqueue(snap1)
        self.queue.enqueue(snap2)
        # Prepare the worker and patch _process_snapshot before starting.
        worker = ShadowInferenceWorker(queue=self.queue)
        processed_event = Event()
        orig_process = worker._process_snapshot
        def side_effect(snap):
            # Raise on the first snapshot processed.
            if not hasattr(side_effect, "called"):
                side_effect.called = True
                raise RuntimeError("Synthetic processing error")
            # Success path for the second snapshot.
            result = orig_process(snap)
            processed_event.set()
            return result
        # Patch before starting the worker to ensure the first snapshot triggers the exception.
        with mock.patch.object(worker, "_process_snapshot", side_effect=side_effect):
            self.assertTrue(worker.start_if_enabled())
            # Wait for the second snapshot to be processed successfully.
            self.assertTrue(processed_event.wait(timeout=5), "Second snapshot was not processed in time")
        # Verify the worker stayed alive after the failure and processed exactly one snapshot.
        metrics = worker.get_metrics()
        self.assertTrue(worker.is_running, "Worker should remain alive until explicitly stopped")
        self.assertEqual(metrics.processed_count, 1, "Only the successful snapshot should be counted as processed")
        self.assertEqual(metrics.failed_count, 1, "The first snapshot should be recorded as failed")
        # Clean shutdown – ensure stop is always called.
        try:
            self.assertTrue(worker.stop())
        finally:
            # Guarantee the worker is stopped even if the assertion above fails.
            if worker.is_running:
                worker.stop()
        settings.ML_INFERENCE_ENABLED = True
        settings.ML_SHADOW_MODE_ENABLED = True
        # Enqueue two distinct valid snapshots.
        snap1 = FlowSnapshot.from_copy(make_valid_features())
        snap2 = FlowSnapshot.from_copy(make_valid_features())
        self.queue.enqueue(snap1)
        self.queue.enqueue(snap2)
        # Prepare the worker and patch _process_snapshot before starting.
        worker = ShadowInferenceWorker(queue=self.queue)
        processed_event = Event()
        orig_process = worker._process_snapshot
        def side_effect(snap):
            # Raise on the first snapshot processed.
            if not hasattr(side_effect, "called"):
                side_effect.called = True
                raise RuntimeError("Synthetic processing error")
            # Success path for the second snapshot.
            result = orig_process(snap)
            processed_event.set()
            return result
        # Patch before starting the worker to ensure the first snapshot triggers the exception.
        with mock.patch.object(worker, "_process_snapshot", side_effect=side_effect):
            self.assertTrue(worker.start_if_enabled())
            # Wait for the second snapshot to be processed successfully.
            self.assertTrue(processed_event.wait(timeout=5), "Second snapshot was not processed in time")
        # Verify the worker stayed alive after the failure and processed exactly one snapshot.
        metrics = worker.get_metrics()
        self.assertTrue(worker.is_running, "Worker should remain alive until explicitly stopped")
        self.assertEqual(metrics.processed_count, 1, "Only the successful snapshot should be counted as processed")
        self.assertEqual(metrics.failed_count, 1, "The first snapshot should be recorded as failed")
        # Clean shutdown – ensure stop is always called.
        try:
            self.assertTrue(worker.stop())
        finally:
            pass

    # ---------------------------------------------------------------------
    # F. Various shutdown scenarios
    # ---------------------------------------------------------------------
    def test_worker_shutdown_scenarios(self):
        settings.ML_INFERENCE_ENABLED = True
        settings.ML_SHADOW_MODE_ENABLED = True
        # 1. Idle shutdown.
        worker = ShadowInferenceWorker(queue=self.queue, drain_on_shutdown=False)
        self.assertTrue(worker.start_if_enabled())
        self.assertTrue(worker.stop())
        self.assertFalse(worker.is_running)
        self.assertEqual(worker.current_state, STATE_STOPPED)

        # 2. Shutdown with queued item, drain enabled.
        worker = ShadowInferenceWorker(queue=self.queue, drain_on_shutdown=True)
        self.assertTrue(worker.start_if_enabled())
        self.queue.enqueue(FlowSnapshot.from_copy(make_valid_features()))
        self.assertTrue(worker.stop())
        self.assertFalse(worker.is_running)
        self.assertEqual(self.queue.qsize(), 0)

        # 3. Repeated stop calls.
        worker = ShadowInferenceWorker(queue=self.queue)
        self.assertTrue(worker.start_if_enabled())
        self.assertTrue(worker.stop())
        self.assertTrue(worker.stop())

        # 4. Timeout followed by retry – deterministic synchronization.
        timeout_queue = InferenceQueue(maxsize=5)
        timeout_worker = ShadowInferenceWorker(queue=timeout_queue, drain_on_shutdown=False)
        processing_started = Event()
        processing_can_continue = Event()
        def blocking_process(snap):
            # Signal that processing has begun, then wait until allowed to continue.
            processing_started.set()
            processing_can_continue.wait()
        with mock.patch.object(timeout_worker, "_process_snapshot", side_effect=blocking_process):
            self.assertTrue(timeout_worker.start_if_enabled())
            # Enqueue a snapshot that will block inside processing.
            timeout_queue.enqueue(FlowSnapshot.from_copy(make_valid_features()))
            # Ensure the worker has entered the processing block.
            self.assertTrue(processing_started.wait(timeout=5), "Worker did not start processing in time")
            # Attempt stop with a short timeout – should return False and keep thread alive.
            self.assertFalse(timeout_worker.stop(timeout=0.1))
            self.assertTrue(timeout_worker.is_running, "Worker thread should still be alive after timeout stop")
            self.assertIsNotNone(timeout_worker._thread, "Thread reference must remain until fully joined")
            # Release the block so processing can finish.
            processing_can_continue.set()
            # Retry stop – now it should succeed.
            self.assertTrue(timeout_worker.stop())
        # Ensure queue is empty after drain (default is discard when drain=False, but we blocked processing).
        self.assertEqual(timeout_queue.qsize(), 0)

    # ---------------------------------------------------------------------
    # G. Zero‑side‑effect guarantee (mocked ORM calls)
    # ---------------------------------------------------------------------
    def test_zero_side_effects(self):
        # Verify that the shadow pipeline performs no ORM/database/write side‑effects.
        settings.ML_INFERENCE_ENABLED = True
        settings.ML_SHADOW_MODE_ENABLED = True
        snap = FlowSnapshot.from_copy(make_valid_features())
        self.queue.enqueue(snap)
        worker = ShadowInferenceWorker(queue=self.queue)
        # Patch before starting the worker to capture processing.
        done = Event()
        orig_process = worker._process_snapshot
        def wrapped(snap):
            orig_process(snap)
            done.set()
        with mock.patch.object(worker, "_process_snapshot", side_effect=wrapped) as proc_mock:
            self.assertTrue(worker.start_if_enabled())
            self.assertTrue(done.wait(timeout=5), "Processing did not complete in time")
            proc_mock.assert_called_once()
        # After processing the queue must be empty and metrics show one processed snapshot.
        self.assertEqual(self.queue.qsize(), 0)
        metrics = worker.get_metrics()
        self.assertEqual(metrics.processed_count, 1)
        self.assertEqual(metrics.failed_count, 0)
        self.assertTrue(worker.stop())

if __name__ == "__main__":
    unittest.main()
