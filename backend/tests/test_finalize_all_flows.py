import unittest
from typing import Any, Dict, List

from network.capture.flow_table import FlowTable, _DetachedFlowSource

# Simple mock queue that records enqueues and can be configured to raise or return False
class MockQueue:
    def __init__(self, succeed: bool = True, raise_exc: Exception = None):
        self.succeed = succeed
        self.raise_exc = raise_exc
        self.enqueued: List[Any] = []

    def enqueue(self, snapshot: Any) -> bool:
        if self.raise_exc:
            raise self.raise_exc
        self.enqueued.append(snapshot)
        return self.succeed

class FinalizeAllFlowsTest(unittest.TestCase):
    def setUp(self) -> None:
        # Create a FlowTable with a single simple flow
        self.ft = FlowTable()
        # Manually insert a dummy FlowRecord (minimal fields required for detachment)
        # We reuse the internal FlowRecord definition via a fabricated object
        class DummyFlow:
            def __init__(self):
                self.canonical_key = (("1.1.1.1", 1234), ("2.2.2.2", 80), 6)
                self.flow_uuid = __import__("uuid").uuid4()
                # required attributes for _DetachedFlowSource.from_flow
                self.fwd_packets = 1
                self.bwd_packets = 0
                self.responder_port = 80
                self.first_seen = 0.0
                self.last_seen = 0.0
                self.fwd_payload_bytes = 0
                self.fwd_bytes = 0
                self.protocol = 6
                self.init_win_bytes_fwd = 0
                self.syn_flags = 1
                self.flow_uuid = __import__("uuid").uuid4()
        dummy = DummyFlow()
        # Insert directly under lock for test setup
        with self.ft._lock:
            self.ft._flows[dummy.canonical_key] = dummy

    def test_successful_dispatch(self):
        # Both shadow and live queues succeed
        self.ft.inference_queue = MockQueue(succeed=True)
        self.ft.live_queue = MockQueue(succeed=True)
        report = self.ft.finalize_all_flows()
        self.assertEqual(report["flows_detached"], 1)
        self.assertEqual(report["snapshots_built"], 1)
        self.assertEqual(report["dispatch"]["shadow"]["success"], 1)
        self.assertEqual(report["dispatch"]["live"]["success"], 1)
        self.assertEqual(report["dispatch_method_exception"], 0)
        self.assertEqual(report["dispatch_accounting_error"], 0)

    def test_live_queue_failure(self):
        self.ft.inference_queue = MockQueue(succeed=True)
        self.ft.live_queue = MockQueue(raise_exc=RuntimeError("boom"))
        report = self.ft.finalize_all_flows()
        self.assertEqual(report["dispatch"]["shadow"]["success"], 1)
        self.assertEqual(report["dispatch"]["live"]["failure"], 1)
        self.assertEqual(report["dispatch_method_exception"], 0)

    def test_wrapper_exception(self):
        # Subclass FlowTable to raise after a successful enqueue
        class WrapperFlowTable(FlowTable):
            def _enqueue_snapshot(self, snapshot: Any) -> bool:
                result = super()._enqueue_snapshot(snapshot)
                raise RuntimeError("wrapper error")
        ft = WrapperFlowTable()
        # Insert the same dummy flow as in setUp
        with ft._lock:
            ft._flows[next(iter(self.ft._flows))] = next(iter(self.ft._flows.values()))
        ft.inference_queue = MockQueue(succeed=True)
        ft.live_queue = MockQueue(succeed=True)
        report = ft.finalize_all_flows()
        self.assertEqual(report["dispatch_method_exception"], 1)
        # Even though an exception was raised, the success counters should reflect the earlier enqueue
        self.assertEqual(report["dispatch"]["shadow"]["success"], 1)
        self.assertEqual(report["dispatch"]["live"]["success"], 1)
        self.assertEqual(report["dispatch_accounting_error"], 0)

    def test_restoration_collision(self):
        # Force snapshot construction to fail and pre‑insert a colliding flow
        class BadSnapshotFlowTable(FlowTable):
            def _build_snapshot(self, detached):  # type: ignore[override]
                raise ValueError("forced build failure")
        ft = BadSnapshotFlowTable()
        # Insert two flows with the same canonical key (collision)\n        class DummyFlow:\n            def __init__(self, key):\n                self.canonical_key = key\n                self.flow_uuid = __import__(\"uuid\").uuid4()\n                self.fwd_packets = 1\n                self.bwd_packets = 0\n                self.responder_port = 80\n                self.first_seen = 0.0\n                self.last_seen = 0.0\n                self.fwd_payload_bytes = 0\n                self.fwd_bytes = 0\n                self.protocol = 6\n                self.init_win_bytes_fwd = 0\n                self.syn_flags = 1\n        key = ((\"1.1.1.1\", 1234), (\"2.2.2.2\", 80), 6)\n        with ft._lock:\n            ft._flows[key] = DummyFlow(key)\n            # Insert a second flow with same key to cause collision on restoration\n            ft._flows[key] = DummyFlow(key)\n        ft.inference_queue = MockQueue()\n        ft.live_queue = MockQueue()\n        report = ft.finalize_all_flows()\n        self.assertEqual(report[\"snapshot_construction_failures\"], 1)\n        # Restoration should fail because the key already exists\n        self.assertEqual(report[\"restoration_failures\"], 1)\n
    def test_restoration_success(self):
        # Snapshot build fails but restoration succeeds (no collision)
        class BadSnapshotFlowTable(FlowTable):
            def _build_snapshot(self, detached):  # type: ignore[override]
                raise ValueError("forced build failure")
        ft = BadSnapshotFlowTable()
        # Insert a single dummy flow
        class DummyFlow:
            def __init__(self):
                self.canonical_key = (("1.1.1.1", 1234), ("2.2.2.2", 80), 6)
                self.flow_uuid = __import__("uuid").uuid4()
                self.fwd_packets = 1
                self.bwd_packets = 0
                self.responder_port = 80
                self.first_seen = 0.0
                self.last_seen = 0.0
                self.fwd_payload_bytes = 0
                self.fwd_bytes = 0
                self.protocol = 6
                self.init_win_bytes_fwd = 0
                self.syn_flags = 1
        dummy = DummyFlow()
        key = dummy.canonical_key
        with ft._lock:
            ft._flows[key] = dummy
        ft.inference_queue = MockQueue()
        ft.live_queue = MockQueue()
        report = ft.finalize_all_flows()
        self.assertEqual(report["flows_detached"], 1)
        self.assertEqual(report["snapshot_construction_failures"], 1)
        self.assertEqual(report["restoration_failures"], 0)
        self.assertIs(ft._flows[key], dummy)

    def test_unconfigured_only_shadow(self):
        # Only shadow queue configured
        self.ft.inference_queue = MockQueue(succeed=True)
        self.ft.live_queue = None
        report = self.ft.finalize_all_flows()
        self.assertEqual(report["dispatch"]["shadow"]["success"], 1)
        self.assertEqual(report["dispatch"]["live"]["success"], 0)
        self.assertEqual(report["dispatch"]["live"]["drop"], 0)
        self.assertEqual(report["dispatch"]["live"]["failure"], 0)
        self.assertEqual(report["dispatch"]["unconfigured"]["live"], 1)
        self.assertEqual(report["dispatch"]["unconfigured"]["shadow"], 0)

    def test_unconfigured_only_live(self):
        # Only live queue configured
        self.ft.inference_queue = None
        self.ft.live_queue = MockQueue(succeed=True)
        report = self.ft.finalize_all_flows()
        self.assertEqual(report["dispatch"]["live"]["success"], 1)
        self.assertEqual(report["dispatch"]["shadow"]["success"], 0)
        self.assertEqual(report["dispatch"]["shadow"]["drop"], 0)
        self.assertEqual(report["dispatch"]["shadow"]["failure"], 0)
        self.assertEqual(report["dispatch"]["unconfigured"]["shadow"], 1)
        self.assertEqual(report["dispatch"]["unconfigured"]["live"], 0)

    def test_unconfigured_both(self):
        # Both queues unconfigured
        self.ft.inference_queue = None
        self.ft.live_queue = None
        report = self.ft.finalize_all_flows()
        self.assertEqual(report["dispatch"]["unconfigured"]["shadow"], 1)
        self.assertEqual(report["dispatch"]["unconfigured"]["live"], 1)
        self.assertEqual(report["dispatch"]["shadow"]["success"], 0)
        self.assertEqual(report["dispatch"]["live"]["success"], 0)

    def test_detachment_failure(self):
        # Mock _DetachedFlowSource.from_flow to raise for one flow
        from unittest.mock import patch
        class BadDetachedFlowSource(_DetachedFlowSource):
            @classmethod
            def from_flow(cls, flow):
                raise RuntimeError("detachment error")
        ft = FlowTable()
        # Insert two dummy flows
        class DummyFlow:
            def __init__(self, key):
                self.canonical_key = key
                self.flow_uuid = __import__("uuid").uuid4()
                self.fwd_packets = 1
                self.bwd_packets = 0
                self.responder_port = 80
                self.first_seen = 0.0
                self.last_seen = 0.0
                self.fwd_payload_bytes = 0
                self.fwd_bytes = 0
                self.protocol = 6
                self.init_win_bytes_fwd = 0
                self.syn_flags = 1
        key1 = (("1.1.1.1", 1234), ("2.2.2.2", 80), 6)
        key2 = (("3.3.3.3", 1234), ("4.4.4.4", 80), 6)
        with ft._lock:
            ft._flows[key1] = DummyFlow(key1)
            ft._flows[key2] = DummyFlow(key2)
        ft.inference_queue = MockQueue()
        ft.live_queue = MockQueue()
        with patch.object(_DetachedFlowSource, "from_flow", side_effect=[RuntimeError("detachment error"), _DetachedFlowSource.from_flow]):
            report = ft.finalize_all_flows()
        self.assertEqual(report["detachment_failures"], 1)
        # The flow that failed detachment should still be present
        self.assertIn(key1, ft._flows)
        # The other flow should have been processed (detached and removed)
        self.assertNotIn(key2, ft._flows)

    def test_shadow_queue_full(self):
        """Shadow queue returns False, should count as drop."""
        self.ft.inference_queue = MockQueue(succeed=False)
        self.ft.live_queue = MockQueue(succeed=True)
        report = self.ft.finalize_all_flows()
        self.assertEqual(report["dispatch"]["shadow"]["drop"], 1)
        self.assertEqual(report["dispatch"]["shadow"]["success"], 0)
        self.assertEqual(report["dispatch_accounting_error"], 0)

    def test_live_queue_full(self):
        """Live queue returns False, should count as drop."""
        self.ft.inference_queue = MockQueue(succeed=True)
        self.ft.live_queue = MockQueue(succeed=False)
        report = self.ft.finalize_all_flows()
        self.assertEqual(report["dispatch"]["live"]["drop"], 1)
        self.assertEqual(report["dispatch"]["live"]["success"], 0)
        self.assertEqual(report["dispatch_accounting_error"], 0)

    def test_shadow_queue_exception(self):
        """Shadow queue raises exception, live queue still processes."""
        self.ft.inference_queue = MockQueue(raise_exc=RuntimeError("shadow boom"))
        self.ft.live_queue = MockQueue(succeed=True)
        report = self.ft.finalize_all_flows()
        # Shadow should be counted as failure, live success
        self.assertEqual(report["dispatch"]["shadow"]["failure"], 1)
        self.assertEqual(report["dispatch"]["live"]["success"], 1)
        self.assertEqual(report["dispatch_method_exception"], 0)

    def test_missing_metric_key_fails_fast(self):
        """Missing a required metric key must fail fast with RuntimeError."""
        original_get_metrics = FlowTable.get_metrics
        def broken_get_metrics(self):
            # Return dict missing an actual required key from get_metrics()
            metrics = original_get_metrics(self)
            metrics.pop('snapshots_dispatched', None)
            return metrics
        FlowTable.get_metrics = broken_get_metrics
        try:
            self.ft.inference_queue = MockQueue()
            self.ft.live_queue = MockQueue()
            with self.assertRaises(RuntimeError) as ctx:
                self.ft.finalize_all_flows()
            self.assertIn("Metric schema mismatch", str(ctx.exception))
            self.assertIn("snapshots_dispatched", str(ctx.exception))
        finally:
            FlowTable.get_metrics = original_get_metrics

    def test_zero_metric_delta(self):
        """Metrics unchanged after enqueue should trigger accounting error."""
        original_get_metrics = FlowTable.get_metrics
        call_count = {'c': 0}
        def static_metrics(self):
            # Return same metrics each call
            call_count['c'] += 1
            return {'snapshots_dispatched': 0, 'snapshots_dropped': 0, 'snapshots_failed': 0,
                    'live_snapshots_dispatched': 0, 'live_snapshots_dropped': 0, 'live_snapshots_failed': 0,
                    'active_flows': 0, 'total_flows_created': 0, 'total_flows_reaped': 0,
                    'total_flows_evicted': 0}
        FlowTable.get_metrics = static_metrics
        try:
            self.ft.inference_queue = MockQueue()
            self.ft.live_queue = MockQueue()
            report = self.ft.finalize_all_flows()
            # No success counters should be incremented; accounting error expected
            self.assertEqual(report["dispatch"]["shadow"]["success"], 0)
            self.assertEqual(report["dispatch"]["live"]["success"], 0)
            self.assertGreaterEqual(report["dispatch_accounting_error"], 1)
        finally:
            FlowTable.get_metrics = original_get_metrics

    def test_negative_metric_delta(self):
        """Negative delta should be treated as accounting error."""
        original_get_metrics = FlowTable.get_metrics
        seq = [
            {'snapshots_dispatched': 1, 'snapshots_dropped': 0, 'snapshots_failed': 0,
             'live_snapshots_dispatched': 1, 'live_snapshots_dropped': 0, 'live_snapshots_failed': 0,
             'active_flows': 1, 'total_flows_created': 1, 'total_flows_reaped': 0, 'total_flows_evicted': 0},
            {'snapshots_dispatched': 0, 'snapshots_dropped': 0, 'snapshots_failed': 0,
             'live_snapshots_dispatched': 0, 'live_snapshots_dropped': 0, 'live_snapshots_failed': 0,
             'active_flows': 0, 'total_flows_created': 0, 'total_flows_reaped': 0, 'total_flows_evicted': 0},
        ]
        idx = {'i': 0}
        def seq_metrics(self):
            res = seq[idx['i']]
            idx['i'] = min(idx['i']+1, 1)
            return res
        FlowTable.get_metrics = seq_metrics
        try:
            self.ft.inference_queue = MockQueue()
            self.ft.live_queue = MockQueue()
            report = self.ft.finalize_all_flows()
            self.assertGreaterEqual(report["dispatch_accounting_error"], 1)
        finally:
            FlowTable.get_metrics = original_get_metrics

    def test_multiple_enqueue_calls(self):
        """Mock queue records multiple enqueues; ensure counters reflect each call."""
        class MultiEnqueueQueue(MockQueue):
            def enqueue(self, snapshot):
                # Simulate enqueuing twice per call
                self.enqueued.append(snapshot)
                self.enqueued.append(snapshot)
                return True
        self.ft.inference_queue = MultiEnqueueQueue()
        self.ft.live_queue = MultiEnqueueQueue()
        report = self.ft.finalize_all_flows()
        # Each queue should have counted only one success per snapshot per design
        self.assertEqual(report["dispatch"]["shadow"]["success"], 1)
        self.assertEqual(report["dispatch"]["live"]["success"], 1)
        self.assertEqual(report["dispatch_method_exception"], 0)

    def test_repeated_finalization(self):
        """Calling finalize_all_flows twice should not process already finalized flows."""
        self.ft.inference_queue = MockQueue()
        self.ft.live_queue = MockQueue()
        first = self.ft.finalize_all_flows()
        second = self.ft.finalize_all_flows()
        # Second run should have zero new snapshots built
        self.assertEqual(second["snapshots_built"], 0)
        self.assertEqual(second["flows_detached"], 0)
        # Counters from first run remain unchanged
        self.assertEqual(first["snapshots_built"], 1)

    def test_single_build_snapshot_call(self):
        """Ensure _build_snapshot is called exactly once per detached flow."""
        call_counter = {'c': 0}
        original_build = FlowTable._build_snapshot
        def counted_build(self, detached):
            call_counter['c'] += 1
            return original_build(self, detached)
        FlowTable._build_snapshot = counted_build
        try:
            self.ft.inference_queue = MockQueue()
            self.ft.live_queue = MockQueue()
            self.ft.finalize_all_flows()
            self.assertEqual(call_counter['c'], 1)
        finally:
            FlowTable._build_snapshot = original_build

    def test_same_snapshot_instance_to_both_queues(self):
        """Both queues should receive the same snapshot object instance."""
        snapshots = []
        class CaptureQueue(MockQueue):
            def enqueue(self, snapshot):
                snapshots.append(snapshot)
                return True
        self.ft.inference_queue = CaptureQueue()
        self.ft.live_queue = CaptureQueue()
        self.ft.finalize_all_flows()
        self.assertEqual(len(snapshots), 2)
        self.assertIs(snapshots[0], snapshots[1])


if __name__ == "__main__":
    unittest.main()
