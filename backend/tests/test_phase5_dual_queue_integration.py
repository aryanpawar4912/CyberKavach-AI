"""Controlled dual-queue end-to-end integration test (Phase 5.4.4.4).

Exercises both inference pipelines concurrently from a single FlowTable using
the genuine pinned Random Forest v2 model:

Synthetic Scapy packets -> FlowTable -> FeatureExtractor -> FlowSnapshot ->
Shadow InferenceQueue + Live InferenceQueue ->
ShadowInferenceWorker + LiveInferenceWorker ->
Genuine InferenceService -> Shadow metrics + LiveDetection persistence.
"""

import time
import uuid

from django.test import TransactionTestCase

from detection.models import LiveDetection, PredictedClass
from machine_learning.inference_service import (
    EXPECTED_CLASSES,
    InferenceService,
    PINNED_MODEL_SHA256,
)
from machine_learning.live_worker import LiveInferenceWorker
from machine_learning.shadow_worker import STATE_STOPPED, ShadowInferenceWorker
from network.capture.flow_table import FlowTable
from network.capture.inference_queue import InferenceQueue
from tests.test_phase5_live_pipeline_integration import _make_tcp_packet


class TestPhase5DualQueueIntegration(TransactionTestCase):
    """End-to-end integration test running Shadow and Live workers concurrently."""

    def setUp(self):
        super().setUp()
        InferenceService.reset_instance()
        self.shadow_queue = InferenceQueue(maxsize=16)
        self.live_queue = InferenceQueue(maxsize=16)
        self.flow_table = FlowTable(
            inference_queue=self.shadow_queue,
            live_queue=self.live_queue,
        )
        self.shadow_worker = None
        self.live_worker = None

    def tearDown(self):
        try:
            if self.shadow_queue is not None and not self.shadow_queue.is_closed:
                self.shadow_queue.close(discard_remaining=False)
            if self.live_queue is not None and not self.live_queue.is_closed:
                self.live_queue.close(discard_remaining=False)

            if self.shadow_worker is not None and self.shadow_worker.is_running:
                stopped = self.shadow_worker.stop(timeout=5.0, drain=True)
                self.assertTrue(stopped, "ShadowInferenceWorker did not terminate during cleanup.")
            if self.shadow_worker is not None:
                self.assertFalse(self.shadow_worker.is_running, "ShadowInferenceWorker thread leaked.")

            if self.live_worker is not None and self.live_worker.is_alive():
                joined = self.live_worker.join(timeout=5.0)
                self.assertTrue(joined, "LiveInferenceWorker did not terminate during cleanup.")
            if self.live_worker is not None:
                self.assertFalse(self.live_worker.is_alive(), "LiveInferenceWorker thread leaked.")
        finally:
            InferenceService.reset_instance()
            super().tearDown()

    def test_dual_queue_concurrent_real_model_pipeline(self):
        """Both Shadow and Live workers consume identical snapshots from one FlowTable
        and execute genuine InferenceService predictions concurrently."""
        flow_specs = [
            ("10.20.0.1", 51001, "192.168.20.10", 22, 3000.0),
            ("10.20.0.2", 51002, "192.168.20.10", 80, 3001.0),
            ("10.20.0.3", 51003, "192.168.20.10", 443, 3002.0),
            ("10.20.0.4", 51004, "192.168.20.10", 8080, 3003.0),
        ]

        recorded_uuids = []
        for src_ip, src_port, dst_ip, dst_port, base_t in flow_specs:
            p1 = _make_tcp_packet(src_ip, src_port, dst_ip, dst_port, "S", base_t, window=64240)
            p2 = _make_tcp_packet(dst_ip, dst_port, src_ip, src_port, "SA", base_t + 0.03, window=65535)
            p3 = _make_tcp_packet(src_ip, src_port, dst_ip, dst_port, "PA", base_t + 0.09, window=64240)

            flow_rec = self.flow_table.add_packet(p1)
            self.flow_table.add_packet(p2)
            self.flow_table.add_packet(p3)
            self.assertIsNotNone(flow_rec)
            self.assertIsInstance(flow_rec.flow_uuid, uuid.UUID)
            recorded_uuids.append(flow_rec.flow_uuid)

        self.assertEqual(len(set(recorded_uuids)), 4)
        self.assertEqual(self.flow_table.active_count(), 4)

        # Finalize all flows into both shadow_queue and live_queue
        report = self.flow_table.finalize_all_flows()
        self.assertEqual(report["flows_detached"], 4)
        self.assertEqual(report["snapshots_built"], 4)
        self.assertEqual(report["snapshot_construction_failures"], 0)
        self.assertEqual(report["dispatch_accounting_error"], 0)
        self.assertEqual(report["dispatch"]["shadow"]["success"], 4)
        self.assertEqual(report["dispatch"]["shadow"]["drop"], 0)
        self.assertEqual(report["dispatch"]["shadow"]["failure"], 0)
        self.assertEqual(report["dispatch"]["live"]["success"], 4)
        self.assertEqual(report["dispatch"]["live"]["drop"], 0)
        self.assertEqual(report["dispatch"]["live"]["failure"], 0)
        self.assertEqual(self.flow_table.active_count(), 0)

        pre_shadow_q = self.shadow_queue.get_metrics()
        pre_live_q = self.live_queue.get_metrics()
        self.assertEqual(pre_shadow_q.enqueued_count, 4)
        self.assertEqual(pre_shadow_q.current_depth, 4)
        self.assertEqual(pre_live_q.enqueued_count, 4)
        self.assertEqual(pre_live_q.current_depth, 4)

        # Start both workers concurrently using the genuine pinned InferenceService
        service = InferenceService.get_instance()
        self.shadow_worker = ShadowInferenceWorker(
            queue=self.shadow_queue,
            inference_service=service,
            drain_on_shutdown=True,
        )
        self.live_worker = LiveInferenceWorker(queue=self.live_queue)

        self.shadow_worker.start()
        self.live_worker.start()

        # Wait briefly for both queues to be consumed, then close and drain
        deadline = time.monotonic() + 10.0
        while (not self.shadow_queue.empty() or not self.live_queue.empty()) and time.monotonic() < deadline:
            time.sleep(0.02)

        self.shadow_queue.close(discard_remaining=False)
        self.live_queue.close(discard_remaining=False)

        shadow_stopped = self.shadow_worker.stop(timeout=10.0, drain=True)
        live_joined = self.live_worker.join(timeout=10.0)

        self.assertTrue(shadow_stopped)
        self.assertFalse(self.shadow_worker.is_running)
        self.assertEqual(self.shadow_worker.current_state, STATE_STOPPED)

        self.assertTrue(live_joined)
        self.assertFalse(self.live_worker.is_alive())

        self.assertTrue(self.shadow_queue.is_closed)
        self.assertTrue(self.shadow_queue.empty())
        self.assertTrue(self.live_queue.is_closed)
        self.assertTrue(self.live_queue.empty())
        self.assertTrue(service.is_loaded)

        post_shadow_q = self.shadow_queue.get_metrics()
        post_live_q = self.live_queue.get_metrics()
        self.assertEqual(post_shadow_q.dequeued_count, 4)
        self.assertEqual(post_shadow_q.dropped_count, 0)
        self.assertEqual(post_live_q.dequeued_count, 4)
        self.assertEqual(post_live_q.dropped_count, 0)

        # Verify Shadow worker metrics
        shadow_metrics = self.shadow_worker.get_metrics()
        self.assertEqual(shadow_metrics.processed_count, 4)
        self.assertEqual(shadow_metrics.failed_count, 0)
        self.assertIn(shadow_metrics.last_predicted_class, EXPECTED_CLASSES)
        self.assertIsNotNone(shadow_metrics.last_latency_ms)
        self.assertGreaterEqual(shadow_metrics.last_latency_ms, 0.0)

        # Verify Live worker metrics and LiveDetection persistence consistency
        live_metrics = self.live_worker.get_metrics()
        self.assertEqual(live_metrics.items_dequeued, 4)
        self.assertEqual(live_metrics.inference_failures, 0)
        self.assertEqual(live_metrics.persistence_failures, 0)
        self.assertEqual(live_metrics.duplicate_detections, 0)
        self.assertEqual(live_metrics.missing_uuid_skipped, 0)
        self.assertEqual(live_metrics.detections_persisted + live_metrics.benign_skipped, 4)

        allowed_attack_classes = {
            PredictedClass.BRUTE_FORCE,
            PredictedClass.DDOS,
            PredictedClass.PORT_SCAN,
        }
        persisted_rows = list(LiveDetection.objects.all())
        self.assertEqual(len(persisted_rows), live_metrics.detections_persisted)
        for row in persisted_rows:
            self.assertIn(row.flow_uuid, recorded_uuids)
            self.assertIn(row.predicted_class, allowed_attack_classes)
            self.assertGreaterEqual(row.predicted_class_probability, 0.0)
            self.assertLessEqual(row.predicted_class_probability, 1.0)
            self.assertEqual(row.model_sha256, PINNED_MODEL_SHA256)
            self.assertGreaterEqual(row.latency_ms, 0.0)
