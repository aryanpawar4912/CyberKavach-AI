"""Controlled end-to-end integration tests for the synthetic live-detection pipeline.

Exercises the real pipeline components:
Synthetic Scapy Packets -> FlowTable -> FeatureExtractor -> FlowSnapshot ->
InferenceQueue -> LiveInferenceWorker -> LiveDetection (isolated test DB).

No PacketCaptureEngine, real network sniffing, or global inference flags are used.
"""

from types import MappingProxyType
from unittest import mock
import uuid

from django.test import TransactionTestCase
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from detection.models import LiveDetection
from machine_learning.inference_service import (
    BENCHMARK_8_FEATURES,
    InferenceService,
    PINNED_MODEL_SHA256,
    PredictionResult,
)
from machine_learning.live_worker import LiveInferenceWorker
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
    payload: bytes = b"synthetic-payload",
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


class _SequenceMockInferenceService:
    """Controlled mock returning deterministic PredictionResult objects in sequence."""

    def __init__(self, predictions):
        self._predictions = list(predictions)
        self._index = 0
        self.received_columns = []

    def predict(self, df):
        self.received_columns.append(list(df.columns))
        if len(df) != 1:
            raise AssertionError(f"Expected single-row DataFrame, got {len(df)} rows.")
        result = self._predictions[self._index]
        self._index += 1
        return result


def _make_prediction_result(predicted_class: str, confidence: float, latency_ms: float = 1.25) -> PredictionResult:
    """Construct a valid PredictionResult satisfying LiveInferenceWorker contracts."""
    remaining = round((1.0 - confidence) / 3.0, 6)
    probs = {
        "BENIGN": remaining,
        "BruteForce": remaining,
        "DDoS": remaining,
        "PortScan": remaining,
    }
    probs[predicted_class] = confidence
    return PredictionResult(
        predicted_class=predicted_class,
        raw_probabilities=MappingProxyType(probs),
        latency_ms=latency_ms,
        model_name="random_forest",
        model_version="v2_validated",
    )


class TestPhase5LivePipelineIntegration(TransactionTestCase):
    """Controlled end-to-end integration tests for the live detection pipeline."""

    def setUp(self):
        super().setUp()
        InferenceService.reset_instance()
        self.live_queue = InferenceQueue(maxsize=16)
        self.flow_table = FlowTable(live_queue=self.live_queue)
        self.worker = None

    def tearDown(self):
        try:
            if self.live_queue is not None and not self.live_queue.is_closed:
                self.live_queue.close(discard_remaining=False)
            if self.worker is not None and self.worker.is_alive():
                joined = self.worker.join(timeout=5.0)
                self.assertTrue(joined, "LiveInferenceWorker thread did not terminate during cleanup.")
            if self.worker is not None:
                self.assertFalse(self.worker.is_alive(), "LiveInferenceWorker thread leaked after tearDown.")
        finally:
            InferenceService.reset_instance()
            super().tearDown()

    def test_synthetic_flows_to_live_detection_persistence(self):
        """Synthetic TCP flows -> FlowTable -> FlowSnapshot -> InferenceQueue ->
        LiveInferenceWorker -> LiveDetection persistence (BENIGN skipped)."""
        flow_specs = [
            ("10.0.0.1", 40001, "192.168.1.10", 22, 1000.0),
            ("10.0.0.2", 40002, "192.168.1.10", 80, 1001.0),
            ("10.0.0.3", 40003, "192.168.1.10", 443, 1002.0),
            ("10.0.0.4", 40004, "192.168.1.10", 8080, 1003.0),
        ]
        expected_predictions = [
            _make_prediction_result("BruteForce", 0.91, latency_ms=1.10),
            _make_prediction_result("DDoS", 0.94, latency_ms=1.45),
            _make_prediction_result("PortScan", 0.88, latency_ms=0.95),
            _make_prediction_result("BENIGN", 0.97, latency_ms=0.80),
        ]

        recorded_uuids = []
        for src_ip, src_port, dst_ip, dst_port, base_t in flow_specs:
            fwd_syn = _make_tcp_packet(src_ip, src_port, dst_ip, dst_port, "S", base_t, window=64240)
            bwd_ack = _make_tcp_packet(dst_ip, dst_port, src_ip, src_port, "SA", base_t + 0.05, window=65535)
            fwd_data = _make_tcp_packet(src_ip, src_port, dst_ip, dst_port, "PA", base_t + 0.12, window=64240)

            flow_rec = self.flow_table.add_packet(fwd_syn)
            self.flow_table.add_packet(bwd_ack)
            self.flow_table.add_packet(fwd_data)
            self.assertIsNotNone(flow_rec)
            self.assertIsInstance(flow_rec.flow_uuid, uuid.UUID)
            recorded_uuids.append(flow_rec.flow_uuid)

        self.assertEqual(self.flow_table.active_count(), 4)

        # Finalize all flows into live_queue
        report = self.flow_table.finalize_all_flows()
        self.assertEqual(report["flows_detached"], 4)
        self.assertEqual(report["snapshots_built"], 4)
        self.assertEqual(report["snapshot_construction_failures"], 0)
        self.assertEqual(report["dispatch"]["live"]["success"], 4)
        self.assertEqual(report["dispatch"]["live"]["drop"], 0)
        self.assertEqual(report["dispatch"]["live"]["failure"], 0)
        self.assertEqual(self.flow_table.active_count(), 0)

        pre_metrics = self.live_queue.get_metrics()
        self.assertEqual(pre_metrics.enqueued_count, 4)
        self.assertEqual(pre_metrics.current_depth, 4)

        mock_service = _SequenceMockInferenceService(expected_predictions)
        self.worker = LiveInferenceWorker(queue=self.live_queue)

        with mock.patch(
            "machine_learning.live_worker.InferenceService.get_instance",
            return_value=mock_service,
        ):
            self.worker.start()
            self.live_queue.close(discard_remaining=False)
            terminated = self.worker.join(timeout=5.0)

        self.assertTrue(terminated)
        self.assertFalse(self.worker.is_alive())
        self.assertTrue(self.live_queue.is_closed)
        self.assertTrue(self.live_queue.empty())

        # Every DataFrame passed to InferenceService used exact BENCHMARK_8_FEATURES order
        self.assertEqual(len(mock_service.received_columns), 4)
        for cols in mock_service.received_columns:
            self.assertEqual(cols, BENCHMARK_8_FEATURES)

        # Only the 3 non-benign detections should be persisted; BENIGN must be skipped
        rows = list(LiveDetection.objects.all())
        self.assertEqual(len(rows), 3)

        by_uuid = {row.flow_uuid: row for row in rows}
        self.assertNotIn(recorded_uuids[3], by_uuid)

        for idx, expected_class, expected_prob, expected_lat in [
            (0, "BruteForce", 0.91, 1.10),
            (1, "DDoS", 0.94, 1.45),
            (2, "PortScan", 0.88, 0.95),
        ]:
            flow_uuid = recorded_uuids[idx]
            self.assertIn(flow_uuid, by_uuid)
            row = by_uuid[flow_uuid]
            self.assertEqual(row.predicted_class, expected_class)
            self.assertAlmostEqual(row.predicted_class_probability, expected_prob, places=6)
            self.assertEqual(row.model_sha256, PINNED_MODEL_SHA256)
            self.assertAlmostEqual(row.latency_ms, expected_lat, places=4)
            self.assertIsNotNone(row.detected_at)

        metrics = self.worker.get_metrics()
        self.assertEqual(metrics.items_dequeued, 4)
        self.assertEqual(metrics.inference_success, 3)
        self.assertEqual(metrics.detections_persisted, 3)
        self.assertEqual(metrics.benign_skipped, 1)
        self.assertEqual(metrics.inference_failures, 0)
        self.assertEqual(metrics.duplicate_detections, 0)
        self.assertEqual(metrics.persistence_failures, 0)

    def test_duplicate_flow_uuid_through_queue_and_worker(self):
        """Duplicate FlowSnapshots with the same flow_uuid dispatched through
        InferenceQueue and LiveInferenceWorker result in 1 DB row and
        duplicate_detections == 1 via DB uniqueness constraint."""
        shared_uuid = uuid.uuid4()
        snapshot = FlowSnapshot.from_copy(
            {
                "Destination Port": 22,
                "Flow Duration": 50000.0,
                "Total Fwd Packets": 4,
                "Total Backward Packets": 2,
                "Total Length of Fwd Packets": 256.0,
                "Flow IAT Mean": 10000.0,
                "Init Win Bytes Fwd": 64240,
                "SYN Flag Count": 1,
            },
            flow_uuid=shared_uuid,
        )

        self.assertTrue(self.live_queue.enqueue(snapshot))
        self.assertTrue(self.live_queue.enqueue(snapshot))

        mock_service = _SequenceMockInferenceService(
            [
                _make_prediction_result("BruteForce", 0.93, latency_ms=1.0),
                _make_prediction_result("BruteForce", 0.93, latency_ms=1.1),
            ]
        )
        self.worker = LiveInferenceWorker(queue=self.live_queue)

        with mock.patch(
            "machine_learning.live_worker.InferenceService.get_instance",
            return_value=mock_service,
        ):
            self.worker.start()
            self.live_queue.close(discard_remaining=False)
            terminated = self.worker.join(timeout=5.0)

        self.assertTrue(terminated)
        self.assertFalse(self.worker.is_alive())
        self.assertEqual(LiveDetection.objects.filter(flow_uuid=shared_uuid).count(), 1)
        self.assertEqual(LiveDetection.objects.count(), 1)

        metrics = self.worker.get_metrics()
        self.assertEqual(metrics.items_dequeued, 2)
        self.assertEqual(metrics.detections_persisted, 1)
        self.assertEqual(metrics.duplicate_detections, 1)
        self.assertEqual(metrics.persistence_failures, 0)
