"""Final end-to-end resilience and lifecycle integration tests (Phase 5.4.4.5).

Exercises failure conditions across the complete synthetic pipeline:
FlowTable -> FeatureExtractor -> FlowSnapshot -> ShadowQueue + LiveQueue ->
ShadowInferenceWorker + LiveInferenceWorker -> InferenceService ->
LiveDetection -> Graceful Shutdown.
"""

import threading
import time
from types import MappingProxyType
from unittest import mock
import uuid

from django.db import IntegrityError
from django.test import TransactionTestCase

from detection.models import LiveDetection
from machine_learning.inference_service import (
    InferenceService,
    PINNED_MODEL_SHA256,
    PredictionResult,
)
from machine_learning.live_worker import LiveInferenceWorker
from machine_learning.shadow_worker import STATE_STOPPED, ShadowInferenceWorker
from network.capture.flow_snapshot import FlowSnapshot
from network.capture.flow_table import FlowTable
from network.capture.inference_queue import InferenceQueue, QueueItemTypeError
from tests.test_phase5_live_pipeline_integration import (
    _make_prediction_result,
    _make_tcp_packet,
)


class _ScriptedInferenceService:
    """Thread-safe scripted service executing callables/exceptions/PredictionResults in order."""

    def __init__(self, outcomes):
        self._outcomes = list(outcomes)
        self._idx = 0
        self._lock = threading.Lock()

    def predict(self, df):
        with self._lock:
            outcome = self._outcomes[self._idx]
            self._idx += 1
        if isinstance(outcome, BaseException):
            raise outcome
        if callable(outcome):
            return outcome(df)
        return outcome


def _make_sample_snapshot(dst_port: int = 80, flow_uuid=None) -> FlowSnapshot:
    return FlowSnapshot.from_copy(
        {
            "Destination Port": dst_port,
            "Flow Duration": 50000.0,
            "Total Fwd Packets": 4,
            "Total Backward Packets": 2,
            "Total Length of Fwd Packets": 256.0,
            "Flow IAT Mean": 10000.0,
            "Init Win Bytes Fwd": 64240,
            "SYN Flag Count": 1,
        },
        flow_uuid=flow_uuid,
    )


class TestPhase5FullLifecycleIntegration(TransactionTestCase):
    """Resilience, exception recovery, DB integrity, and bounded shutdown E2E tests."""

    def setUp(self):
        super().setUp()
        InferenceService.reset_instance()
        self._queues = []
        self._shadow_workers = []
        self._live_workers = []
        self._events_to_release = []

    def tearDown(self):
        try:
            for ev in self._events_to_release:
                ev.set()
            for q in self._queues:
                if not q.is_closed:
                    q.close(discard_remaining=False)
            for sw in self._shadow_workers:
                if sw.is_running:
                    stopped = sw.stop(timeout=5.0, drain=True)
                    self.assertTrue(stopped, "ShadowInferenceWorker failed to terminate in tearDown.")
                self.assertFalse(sw.is_running, "ShadowInferenceWorker thread leaked.")
            for lw in self._live_workers:
                if lw.is_alive():
                    joined = lw.join(timeout=5.0)
                    self.assertTrue(joined, "LiveInferenceWorker failed to terminate in tearDown.")
                self.assertFalse(lw.is_alive(), "LiveInferenceWorker thread leaked.")
        finally:
            InferenceService.reset_instance()
            super().tearDown()

    def _register_queue(self, maxsize: int = 16) -> InferenceQueue:
        q = InferenceQueue(maxsize=maxsize)
        self._queues.append(q)
        return q

    def _add_synthetic_flows(self, flow_table: FlowTable, count: int, base_port: int = 52000):
        uuids = []
        for i in range(count):
            t0 = 4000.0 + i
            p1 = _make_tcp_packet("10.30.0.1", base_port + i, "192.168.30.10", 80 + i, "S", t0)
            p2 = _make_tcp_packet("192.168.30.10", 80 + i, "10.30.0.1", base_port + i, "SA", t0 + 0.02)
            rec = flow_table.add_packet(p1)
            flow_table.add_packet(p2)
            uuids.append(rec.flow_uuid)
        return uuids

    # ------------------------------------------------------------------
    # 1. Queue saturation and independent fan-out
    # ------------------------------------------------------------------
    def test_queue_saturation_and_independent_fanout(self):
        # Case A: Shadow full (maxsize=1 pre-filled), Live has capacity
        sq_a = self._register_queue(maxsize=1)
        lq_a = self._register_queue(maxsize=10)
        self.assertTrue(sq_a.enqueue(_make_sample_snapshot(80, uuid.uuid4())))
        ft_a = FlowTable(inference_queue=sq_a, live_queue=lq_a)
        self._add_synthetic_flows(ft_a, count=2, base_port=52100)

        rep_a = ft_a.finalize_all_flows()
        self.assertEqual(rep_a["flows_detached"], 2)
        self.assertEqual(rep_a["dispatch_accounting_error"], 0)
        self.assertEqual(rep_a["dispatch"]["shadow"], {"success": 0, "drop": 2, "failure": 0})
        self.assertEqual(rep_a["dispatch"]["live"], {"success": 2, "drop": 0, "failure": 0})
        self.assertEqual(sq_a.get_metrics().dropped_count, 2)
        self.assertEqual(lq_a.get_metrics().enqueued_count, 2)

        # Case B: Live full (maxsize=1 pre-filled), Shadow has capacity
        sq_b = self._register_queue(maxsize=10)
        lq_b = self._register_queue(maxsize=1)
        self.assertTrue(lq_b.enqueue(_make_sample_snapshot(443, uuid.uuid4())))
        ft_b = FlowTable(inference_queue=sq_b, live_queue=lq_b)
        self._add_synthetic_flows(ft_b, count=2, base_port=52200)

        rep_b = ft_b.finalize_all_flows()
        self.assertEqual(rep_b["flows_detached"], 2)
        self.assertEqual(rep_b["dispatch_accounting_error"], 0)
        self.assertEqual(rep_b["dispatch"]["shadow"], {"success": 2, "drop": 0, "failure": 0})
        self.assertEqual(rep_b["dispatch"]["live"], {"success": 0, "drop": 2, "failure": 0})
        self.assertEqual(sq_b.get_metrics().enqueued_count, 2)
        self.assertEqual(lq_b.get_metrics().dropped_count, 2)

        # Case C: Both queues full
        sq_c = self._register_queue(maxsize=1)
        lq_c = self._register_queue(maxsize=1)
        self.assertTrue(sq_c.enqueue(_make_sample_snapshot(22, uuid.uuid4())))
        self.assertTrue(lq_c.enqueue(_make_sample_snapshot(22, uuid.uuid4())))
        ft_c = FlowTable(inference_queue=sq_c, live_queue=lq_c)
        self._add_synthetic_flows(ft_c, count=2, base_port=52300)

        rep_c = ft_c.finalize_all_flows()
        self.assertEqual(rep_c["flows_detached"], 2)
        self.assertEqual(rep_c["dispatch_accounting_error"], 0)
        self.assertEqual(rep_c["dispatch"]["shadow"], {"success": 0, "drop": 2, "failure": 0})
        self.assertEqual(rep_c["dispatch"]["live"], {"success": 0, "drop": 2, "failure": 0})

    # ------------------------------------------------------------------
    # 2. Inference exception recovery & invalid data/prediction handling
    # ------------------------------------------------------------------
    def test_inference_exception_recovery_and_invalid_prediction_handling(self):
        sq = self._register_queue(maxsize=16)
        lq = self._register_queue(maxsize=16)

        # Queue rejects non-FlowSnapshot items
        with self.assertRaises(QueueItemTypeError):
            sq.enqueue({"not": "a-snapshot"})

        # Shadow: 1 exception + 2 valid
        for port in (80, 443, 8080):
            self.assertTrue(sq.enqueue(_make_sample_snapshot(port, uuid.uuid4())))

        # Live: 1 missing UUID + 1 exception + 1 invalid class + 1 missing prob + 1 valid attack
        valid_attack_uuid = uuid.uuid4()
        self.assertTrue(lq.enqueue(_make_sample_snapshot(80, None)))
        self.assertTrue(lq.enqueue(_make_sample_snapshot(80, uuid.uuid4())))
        self.assertTrue(lq.enqueue(_make_sample_snapshot(80, uuid.uuid4())))
        self.assertTrue(lq.enqueue(_make_sample_snapshot(80, uuid.uuid4())))
        self.assertTrue(lq.enqueue(_make_sample_snapshot(22, valid_attack_uuid)))

        shadow_service = _ScriptedInferenceService(
            [
                RuntimeError("shadow transient failure"),
                _make_prediction_result("BENIGN", 0.95),
                _make_prediction_result("DDoS", 0.91),
            ]
        )
        missing_prob_result = PredictionResult(
            predicted_class="PortScan",
            raw_probabilities=MappingProxyType({"BENIGN": 0.9}),
            latency_ms=1.0,
            model_name="mock",
            model_version="v0",
        )
        invalid_class_result = PredictionResult(
            predicted_class="UNKNOWN_ATTACK",
            raw_probabilities=MappingProxyType({"UNKNOWN_ATTACK": 0.99}),
            latency_ms=1.0,
            model_name="mock",
            model_version="v0",
        )
        live_service = _ScriptedInferenceService(
            [
                RuntimeError("live transient failure"),
                invalid_class_result,
                missing_prob_result,
                _make_prediction_result("BruteForce", 0.92, latency_ms=1.5),
            ]
        )

        sw = ShadowInferenceWorker(queue=sq, inference_service=shadow_service, drain_on_shutdown=True)
        lw = LiveInferenceWorker(queue=lq)
        self._shadow_workers.append(sw)
        self._live_workers.append(lw)

        with mock.patch("machine_learning.live_worker.InferenceService.get_instance", return_value=live_service):
            sw.start()
            lw.start()
            deadline = time.monotonic() + 5.0
            while (not sq.empty() or not lq.empty()) and time.monotonic() < deadline:
                time.sleep(0.02)
            sq.close(discard_remaining=False)
            lq.close(discard_remaining=False)
            self.assertTrue(sw.stop(timeout=5.0, drain=True))
            self.assertTrue(lw.join(timeout=5.0))

        sm = sw.get_metrics()
        self.assertEqual(sm.processed_count, 2)
        self.assertEqual(sm.failed_count, 1)

        lm = lw.get_metrics()
        self.assertEqual(lm.items_dequeued, 5)
        self.assertEqual(lm.missing_uuid_skipped, 1)
        self.assertEqual(lm.inference_failures, 3)
        self.assertEqual(lm.detections_persisted, 1)
        self.assertEqual(LiveDetection.objects.count(), 1)
        row = LiveDetection.objects.get()
        self.assertEqual(row.flow_uuid, valid_attack_uuid)
        self.assertEqual(row.predicted_class, "BruteForce")

    # ------------------------------------------------------------------
    # 3. Duplicate UUID & non-duplicate persistence error distinction
    # ------------------------------------------------------------------
    def test_duplicate_uuid_and_non_duplicate_persistence_error_distinction(self):
        lq = self._register_queue(maxsize=10)
        dup_uuid = uuid.uuid4()
        other_uuid = uuid.uuid4()

        self.assertTrue(lq.enqueue(_make_sample_snapshot(22, dup_uuid)))
        self.assertTrue(lq.enqueue(_make_sample_snapshot(22, dup_uuid)))
        self.assertTrue(lq.enqueue(_make_sample_snapshot(80, other_uuid)))

        live_service = _ScriptedInferenceService(
            [
                _make_prediction_result("BruteForce", 0.90),
                _make_prediction_result("BruteForce", 0.90),
                _make_prediction_result("DDoS", 0.93),
            ]
        )

        orig_create = LiveDetection.objects.create

        def _create_side_effect(*args, **kwargs):
            if kwargs.get("flow_uuid") == other_uuid:
                raise IntegrityError("simulated non-duplicate DB constraint failure")
            return orig_create(*args, **kwargs)

        lw = LiveInferenceWorker(queue=lq)
        self._live_workers.append(lw)

        with mock.patch("machine_learning.live_worker.InferenceService.get_instance", return_value=live_service), \
             mock.patch.object(LiveDetection.objects, "create", side_effect=_create_side_effect):
            lw.start()
            lq.close(discard_remaining=False)
            self.assertTrue(lw.join(timeout=5.0))

        lm = lw.get_metrics()
        self.assertEqual(lm.items_dequeued, 3)
        self.assertEqual(lm.detections_persisted, 1)
        self.assertEqual(lm.duplicate_detections, 1)
        self.assertEqual(lm.persistence_failures, 1)
        self.assertEqual(LiveDetection.objects.count(), 1)
        self.assertEqual(LiveDetection.objects.get().flow_uuid, dup_uuid)

    # ------------------------------------------------------------------
    # 4. Idle shutdown & blocked-inference bounded wait + retry
    # ------------------------------------------------------------------
    def test_idle_shutdown_and_blocked_inference_retry(self):
        # Idle shutdown
        sq_idle = self._register_queue(maxsize=4)
        lq_idle = self._register_queue(maxsize=4)
        sw_idle = ShadowInferenceWorker(queue=sq_idle, inference_service=_ScriptedInferenceService([]))
        lw_idle = LiveInferenceWorker(queue=lq_idle)
        self._shadow_workers.append(sw_idle)
        self._live_workers.append(lw_idle)

        sw_idle.start()
        lw_idle.start()
        sq_idle.close(discard_remaining=False)
        lq_idle.close(discard_remaining=False)
        self.assertTrue(sw_idle.stop(timeout=5.0, drain=True))
        self.assertTrue(lw_idle.join(timeout=5.0))
        self.assertFalse(sw_idle.is_running)
        self.assertFalse(lw_idle.is_alive())

        # Blocked inference -> incomplete bounded join -> release -> retry -> clean exit
        sq = self._register_queue(maxsize=4)
        lq = self._register_queue(maxsize=4)
        self.assertTrue(sq.enqueue(_make_sample_snapshot(80, uuid.uuid4())))
        self.assertTrue(lq.enqueue(_make_sample_snapshot(80, uuid.uuid4())))

        sw_entered = threading.Event()
        lw_entered = threading.Event()
        release = threading.Event()
        self._events_to_release.append(release)

        def _blocking_shadow(_df):
            sw_entered.set()
            release.wait(timeout=5.0)
            return _make_prediction_result("BENIGN", 0.99)

        def _blocking_live(_df):
            lw_entered.set()
            release.wait(timeout=5.0)
            return _make_prediction_result("PortScan", 0.91)

        sw = ShadowInferenceWorker(
            queue=sq,
            inference_service=_ScriptedInferenceService([_blocking_shadow]),
            drain_on_shutdown=True,
        )
        lw = LiveInferenceWorker(queue=lq)
        self._shadow_workers.append(sw)
        self._live_workers.append(lw)

        with mock.patch(
            "machine_learning.live_worker.InferenceService.get_instance",
            return_value=_ScriptedInferenceService([_blocking_live]),
        ):
            sw.start()
            lw.start()
            self.assertTrue(sw_entered.wait(timeout=3.0))
            self.assertTrue(lw_entered.wait(timeout=3.0))

            # Bounded wait while blocked must report incomplete termination
            self.assertFalse(sw.stop(timeout=0.05, drain=True))
            self.assertTrue(sw.is_running)
            self.assertFalse(lw.join(timeout=0.05))
            self.assertTrue(lw.is_alive())

            # Release block, close queues, and retry shutdown
            release.set()
            sq.close(discard_remaining=False)
            lq.close(discard_remaining=False)
            self.assertTrue(sw.stop(timeout=5.0, drain=True))
            self.assertTrue(lw.join(timeout=5.0))

        self.assertFalse(sw.is_running)
        self.assertEqual(sw.current_state, STATE_STOPPED)
        self.assertFalse(lw.is_alive())
        self.assertEqual(LiveDetection.objects.count(), 1)

    # ------------------------------------------------------------------
    # 5. Full synthetic lifecycle scenario
    # ------------------------------------------------------------------
    def test_full_synthetic_lifecycle_with_failure_recovery_and_cleanup(self):
        sq = self._register_queue(maxsize=16)
        lq = self._register_queue(maxsize=16)
        ft = FlowTable(inference_queue=sq, live_queue=lq)

        flow_uuids = self._add_synthetic_flows(ft, count=4, base_port=52500)
        report = ft.finalize_all_flows()
        self.assertEqual(report["flows_detached"], 4)
        self.assertEqual(report["snapshots_built"], 4)
        self.assertEqual(report["dispatch"]["shadow"]["success"], 4)
        self.assertEqual(report["dispatch"]["live"]["success"], 4)

        shadow_service = _ScriptedInferenceService(
            [
                RuntimeError("shadow error on flow 1"),
                _make_prediction_result("BruteForce", 0.90),
                _make_prediction_result("DDoS", 0.92),
                _make_prediction_result("BENIGN", 0.98),
            ]
        )
        live_service = _ScriptedInferenceService(
            [
                RuntimeError("live error on flow 1"),
                _make_prediction_result("BruteForce", 0.90),
                _make_prediction_result("DDoS", 0.92),
                _make_prediction_result("BENIGN", 0.98),
            ]
        )

        sw = ShadowInferenceWorker(queue=sq, inference_service=shadow_service, drain_on_shutdown=True)
        lw = LiveInferenceWorker(queue=lq)
        self._shadow_workers.append(sw)
        self._live_workers.append(lw)

        with mock.patch("machine_learning.live_worker.InferenceService.get_instance", return_value=live_service):
            sw.start()
            lw.start()

            deadline = time.monotonic() + 5.0
            while (not sq.empty() or not lq.empty()) and time.monotonic() < deadline:
                time.sleep(0.02)

            sq.close(discard_remaining=False)
            lq.close(discard_remaining=False)
            self.assertTrue(sw.stop(timeout=5.0, drain=True))
            self.assertTrue(lw.join(timeout=5.0))

        self.assertFalse(sw.is_running)
        self.assertFalse(lw.is_alive())
        self.assertTrue(sq.is_closed and sq.empty())
        self.assertTrue(lq.is_closed and lq.empty())

        sqm = sq.get_metrics()
        lqm = lq.get_metrics()
        self.assertEqual((sqm.enqueued_count, sqm.dequeued_count, sqm.dropped_count), (4, 4, 0))
        self.assertEqual((lqm.enqueued_count, lqm.dequeued_count, lqm.dropped_count), (4, 4, 0))

        sm = sw.get_metrics()
        self.assertEqual(sm.processed_count, 3)
        self.assertEqual(sm.failed_count, 1)

        lm = lw.get_metrics()
        self.assertEqual(lm.items_dequeued, 4)
        self.assertEqual(lm.inference_failures, 1)
        self.assertEqual(lm.detections_persisted, 2)
        self.assertEqual(lm.benign_skipped, 1)
        self.assertEqual(lm.persistence_failures, 0)

        rows = list(LiveDetection.objects.all())
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertIn(row.flow_uuid, flow_uuids)
            self.assertEqual(row.model_sha256, PINNED_MODEL_SHA256)
            self.assertIn(row.predicted_class, {"BruteForce", "DDoS"})
