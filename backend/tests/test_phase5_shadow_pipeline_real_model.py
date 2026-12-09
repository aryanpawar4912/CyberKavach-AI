"""Controlled end-to-end integration tests for the synthetic shadow-inference
pipeline using the actual pinned Random Forest v2 model artifact.

Pipeline exercised:
Synthetic Scapy Packets -> FlowTable -> FeatureExtractor -> FlowSnapshot ->
InferenceQueue -> ShadowInferenceWorker -> Real InferenceService -> ShadowWorkerMetrics

No PacketCaptureEngine, real network sniffing, database writes, or global
inference flags are used.
"""

import math
import time
import uuid

from django.test import SimpleTestCase
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from machine_learning.inference_service import (
    BENCHMARK_8_FEATURES,
    EXPECTED_CLASSES,
    InferenceService,
    PINNED_MODEL_SHA256,
    PredictionResult,
)
from machine_learning.shadow_worker import STATE_STOPPED, ShadowInferenceWorker
from network.capture.flow_snapshot import FlowSnapshot
from network.capture.flow_table import FlowTable
from network.capture.inference_queue import InferenceQueue


def _make_tcp_packet(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    flags: str,
    timestamp: float,
    window: int = 8192,
    payload: bytes = b"synthetic-shadow-payload",
):
    """Build a synthetic Scapy IP/TCP packet with an explicit timestamp."""
    pkt = IP(src=src_ip, dst=dst_ip) / TCP(
        sport=src_port,
        dport=dst_port,
        flags=flags,
        window=window,
    ) / Raw(load=payload)
    pkt.time = timestamp
    return pkt


class TestPhase5ShadowPipelineRealModel(SimpleTestCase):
    """Database-free integration tests exercising the genuine pinned model."""

    def setUp(self):
        super().setUp()
        InferenceService.reset_instance()
        self.shadow_queue = InferenceQueue(maxsize=16)
        self.flow_table = FlowTable(inference_queue=self.shadow_queue)
        self.worker = None

    def tearDown(self):
        try:
            if self.shadow_queue is not None and not self.shadow_queue.is_closed:
                self.shadow_queue.close(discard_remaining=False)
            if self.worker is not None and self.worker.is_running:
                stopped = self.worker.stop(timeout=5.0, drain=True)
                self.assertTrue(stopped, "ShadowInferenceWorker did not terminate during cleanup.")
            if self.worker is not None:
                self.assertFalse(self.worker.is_running, "ShadowInferenceWorker thread leaked after tearDown.")
        finally:
            InferenceService.reset_instance()
            super().tearDown()

    def test_real_model_artifact_contract_and_determinism(self):
        """Verify pinned artifact, SHA-256, schema, probability contract, and determinism."""
        service = InferenceService.get_instance()
        self.assertTrue(service.artifact_path.is_file(), f"Missing artifact: {service.artifact_path}")
        self.assertEqual(service._expected_sha256, PINNED_MODEL_SHA256)

        service.ensure_loaded()
        self.assertTrue(service.is_loaded)
        self.assertEqual(service._model.n_features_in_, 8)
        self.assertEqual(service._scaler.n_features_in_, 8)
        self.assertEqual(set(service._model.classes_), set(EXPECTED_CLASSES))

        snapshot = FlowSnapshot.from_copy(
            {
                "Destination Port": 80,
                "Flow Duration": 120000.0,
                "Total Fwd Packets": 4,
                "Total Backward Packets": 2,
                "Total Length of Fwd Packets": 512.0,
                "Flow IAT Mean": 24000.0,
                "Init Win Bytes Fwd": 64240,
                "SYN Flag Count": 1,
            },
            flow_uuid=uuid.uuid4(),
        )
        df = snapshot.to_dataframe()
        self.assertEqual(list(df.columns), BENCHMARK_8_FEATURES)

        result_1 = service.predict(df)
        result_2 = service.predict(df)

        for res in (result_1, result_2):
            self.assertIsInstance(res, PredictionResult)
            self.assertIn(res.predicted_class, EXPECTED_CLASSES)
            self.assertEqual(set(res.raw_probabilities.keys()), set(EXPECTED_CLASSES))
            probs = list(res.raw_probabilities.values())
            self.assertTrue(all(math.isfinite(p) and 0.0 <= p <= 1.0 for p in probs))
            self.assertTrue(math.isclose(sum(probs), 1.0, rel_tol=1e-6, abs_tol=1e-8))
            self.assertGreaterEqual(res.latency_ms, 0.0)

        # Repeated genuine inference on the same snapshot must be deterministic
        self.assertEqual(result_1.predicted_class, result_2.predicted_class)
        self.assertEqual(dict(result_1.raw_probabilities), dict(result_2.raw_probabilities))

    def test_synthetic_shadow_pipeline_with_real_model(self):
        """Synthetic Scapy packets -> FlowTable -> FlowSnapshot -> InferenceQueue ->
        ShadowInferenceWorker -> Real InferenceService -> ShadowWorkerMetrics."""
        flow_specs = [
            ("10.10.0.1", 50001, "192.168.10.20", 80, 2000.0),
            ("10.10.0.2", 50002, "192.168.10.20", 443, 2001.0),
            ("10.10.0.3", 50003, "192.168.10.20", 22, 2002.0),
        ]

        recorded_uuids = []
        for src_ip, src_port, dst_ip, dst_port, base_t in flow_specs:
            p1 = _make_tcp_packet(src_ip, src_port, dst_ip, dst_port, "S", base_t, window=64240)
            p2 = _make_tcp_packet(dst_ip, dst_port, src_ip, src_port, "SA", base_t + 0.04, window=65535)
            p3 = _make_tcp_packet(src_ip, src_port, dst_ip, dst_port, "PA", base_t + 0.10, window=64240)

            flow_rec = self.flow_table.add_packet(p1)
            self.flow_table.add_packet(p2)
            self.flow_table.add_packet(p3)
            self.assertIsNotNone(flow_rec)
            self.assertIsInstance(flow_rec.flow_uuid, uuid.UUID)
            recorded_uuids.append(flow_rec.flow_uuid)

        self.assertEqual(len(set(recorded_uuids)), 3)
        self.assertEqual(self.flow_table.active_count(), 3)

        report = self.flow_table.finalize_all_flows()
        self.assertEqual(report["flows_detached"], 3)
        self.assertEqual(report["snapshots_built"], 3)
        self.assertEqual(report["snapshot_construction_failures"], 0)
        self.assertEqual(report["dispatch"]["shadow"]["success"], 3)
        self.assertEqual(report["dispatch"]["shadow"]["drop"], 0)
        self.assertEqual(report["dispatch"]["shadow"]["failure"], 0)
        self.assertEqual(self.flow_table.active_count(), 0)

        q_metrics = self.shadow_queue.get_metrics()
        self.assertEqual(q_metrics.enqueued_count, 3)
        self.assertEqual(q_metrics.current_depth, 3)

        service = InferenceService.get_instance()
        self.worker = ShadowInferenceWorker(
            queue=self.shadow_queue,
            inference_service=service,
            drain_on_shutdown=True,
        )
        self.worker.start()

        # Wait briefly for worker consumption, then close and stop with drain
        deadline = time.monotonic() + 10.0
        while not self.shadow_queue.empty() and time.monotonic() < deadline:
            time.sleep(0.02)

        self.shadow_queue.close(discard_remaining=False)
        stopped = self.worker.stop(timeout=10.0, drain=True)

        self.assertTrue(stopped)
        self.assertFalse(self.worker.is_running)
        self.assertEqual(self.worker.current_state, STATE_STOPPED)
        self.assertTrue(self.shadow_queue.is_closed)
        self.assertTrue(self.shadow_queue.empty())
        self.assertTrue(service.is_loaded)

        metrics = self.worker.get_metrics()
        self.assertEqual(metrics.processed_count, 3)
        self.assertEqual(metrics.failed_count, 0)
        self.assertIn(metrics.last_predicted_class, EXPECTED_CLASSES)
        self.assertIsNotNone(metrics.last_latency_ms)
        self.assertGreaterEqual(metrics.last_latency_ms, 0.0)
