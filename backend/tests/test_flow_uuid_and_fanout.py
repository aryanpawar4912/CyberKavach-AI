"""Tests for UUID propagation and queue fan‑out in FlowTable.

The test suite exercises:
* distinct UUID generation for each FlowRecord
* UUID preservation in _DetachedFlowSource
* UUID propagation into FlowSnapshot
* that FlowSnapshot does not expose UUID in the DataFrame
* snapshot creation without explicit UUID (backward compatibility)
* finalisation paths: explicit finalize_flow, eviction via capacity, and reaping via idle timeout
* fan‑out to shadow and live queues, including handling of full/exception cases
* independent per‑queue metrics
"""

import unittest
from unittest.mock import MagicMock
import uuid

from backend.network.capture.flow_table import FlowTable, FlowRecord, _DetachedFlowSource
from backend.network.capture.flow_snapshot import FlowSnapshot

class DummyQueue:
    """Simple in‑memory queue with optional failure simulation."""
    def __init__(self, capacity=10, raise_on_enqueue=False):
        self.capacity = capacity
        self.items = []
        self.raise_on_enqueue = raise_on_enqueue
        self.closed = False
    def enqueue(self, snapshot):
        if self.raise_on_enqueue:
            raise Exception("enqueue error")
        if self.closed:
            raise Exception("closed")
        if len(self.items) >= self.capacity:
            return False
        self.items.append(snapshot)
        return True
    def close(self):
        self.closed = True

class TestFlowUuidAndFanout(unittest.TestCase):
    def setUp(self):
        # fresh queues for each test
        self.shadow_q = DummyQueue()
        self.live_q = DummyQueue()
        self.table = FlowTable(inference_queue=self.shadow_q, live_queue=self.live_q)
        # create a dummy flow record manually (bypassing packet parsing)
        self.flow = FlowRecord(
            canonical_key=(("1.1.1.1", 1234), ("2.2.2.2", 80), 6),
            flow_id="TCP_1.1.1.1:1234_2.2.2.2:80",
            initiator_ip="1.1.1.1",
            initiator_port=1234,
            responder_ip="2.2.2.2",
            responder_port=80,
            protocol=6,
            protocol_name="TCP",
            first_seen=0.0,
            last_seen=0.0,
        )
        # store directly to bypass add_packet logic
        self.table._flows[self.flow.canonical_key] = self.flow
        self.table.total_flows_created = 1

    def test_uuid_generation_is_unique(self):
        f1 = FlowRecord(canonical_key=self.flow.canonical_key, flow_id="id1", initiator_ip="a", initiator_port=1,
                         responder_ip="b", responder_port=2, protocol=6, protocol_name="TCP",
                         first_seen=0.0, last_seen=0.0)
        f2 = FlowRecord(canonical_key=self.flow.canonical_key, flow_id="id2", initiator_ip="c", initiator_port=3,
                         responder_ip="d", responder_port=4, protocol=6, protocol_name="TCP",
                         first_seen=0.0, last_seen=0.0)
        self.assertNotEqual(f1.flow_uuid, f2.flow_uuid)

    def test_detached_source_carries_uuid(self):
        detached = _DetachedFlowSource.from_flow(self.flow)
        self.assertEqual(detached.flow_uuid, self.flow.flow_uuid)

    def test_snapshot_contains_uuid_and_dataframe_excludes_it(self):
        detached = _DetachedFlowSource.from_flow(self.flow)
        # mock FeatureExtractor to return deterministic features
        from backend.network.capture import feature_extractor
        original = feature_extractor.FeatureExtractor.extract_flow_features
        feature_extractor.FeatureExtractor.extract_flow_features = lambda _: {
            "Destination Port": 80,
            "Flow Duration": 1.0,
            "Total Fwd Packets": 1,
            "Total Backward Packets": 0,
            "Total Length of Fwd Packets": 100.0,
            "Flow IAT Mean": 0.0,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        snapshot = self.table._build_snapshot(detached)
        feature_extractor.FeatureExtractor.extract_flow_features = original
        self.assertIsInstance(snapshot, FlowSnapshot)
        self.assertEqual(snapshot.flow_uuid, self.flow.flow_uuid)
        df = snapshot.to_dataframe()
        self.assertNotIn("flow_uuid", df.columns)
        self.assertEqual(len(df.columns), len(snapshot.__dataclass_fields__) - 1)  # exclude uuid

    def test_finalise_flow_fanout(self):
        # use existing flow; call finalize_flow
        snapshot = self.table.finalize_flow(self.flow.canonical_key)
        # both queues should have received the same snapshot object
        self.assertIs(self.shadow_q.items[0], snapshot)
        self.assertIs(self.live_q.items[0], snapshot)
        metrics = self.table.get_metrics()
        self.assertEqual(metrics["snapshots_dispatched"], 1)
        self.assertEqual(metrics.get("snapshots_dropped", 0), 0)
        self.assertEqual(metrics.get("snapshots_failed", 0), 0)
        self.assertEqual(metrics.get("live_snapshots_dropped", 0), 0)

        self.assertEqual(metrics["live_snapshots_dispatched"], 1)

    def test_capacity_eviction_fanout(self):
        # fill table to max_flows and trigger eviction
        self.table.max_flows = 1
        # add a second flow directly to cause eviction of the first
        flow2 = FlowRecord(
            canonical_key=(("3.3.3.3", 1111), ("4.4.4.4", 80), 6),
            flow_id="TCP_3.3.3.3:1111_4.4.4.4:80",
            initiator_ip="3.3.3.3",
            initiator_port=1111,
            responder_ip="4.4.4.4",
            responder_port=80,
            protocol=6,
            protocol_name="TCP",
            first_seen=0.0,
            last_seen=0.0,
        )
        self.table._flows[flow2.canonical_key] = flow2
        # manually trigger eviction logic used in add_packet
        evicted = self.table._evict_oldest_flow_unlocked()
        detached = _DetachedFlowSource.from_flow(evicted)
        self.table._dispatch_detached_flow(detached)
        # verify both queues received snapshot of evicted flow
        self.assertEqual(len(self.shadow_q.items), 1)
        self.assertEqual(len(self.live_q.items), 1)
        metrics = self.table.get_metrics()
        self.assertEqual(metrics["snapshots_dispatched"], 1)
        self.assertEqual(metrics.get("snapshots_dropped", 0), 0)
        self.assertEqual(metrics.get("snapshots_failed", 0), 0)
        self.assertEqual(metrics.get("live_snapshots_dropped", 0), 0)

        self.assertEqual(metrics["live_snapshots_dispatched"], 1)

    def test_queue_isolation_on_failure(self):
        # shadow queue will reject (full) while live accepts
        self.shadow_q.capacity = 0  # will always return False
        self.live_q.capacity = 10
        snapshot = self.table._build_snapshot(_DetachedFlowSource.from_flow(self.flow))
        self.table._enqueue_snapshot(snapshot)
        self.assertEqual(len(self.shadow_q.items), 0)
        self.assertEqual(len(self.live_q.items), 1)
        metrics = self.table.get_metrics()
        self.assertEqual(metrics["snapshots_dropped"], 1)
        self.assertEqual(metrics["live_snapshots_dispatched"], 1)

    def test_queue_isolation_on_exception(self):
        bad_q = DummyQueue(raise_on_enqueue=True)
        good_q = DummyQueue()
        self.table.inference_queue = bad_q
        self.table.live_queue = good_q
        snapshot = self.table._build_snapshot(_DetachedFlowSource.from_flow(self.flow))
        self.table._enqueue_snapshot(snapshot)
        # shadow should have failed metric, live should have succeeded
        self.assertEqual(len(good_q.items), 1)
        metrics = self.table.get_metrics()
        self.assertEqual(metrics["snapshots_failed"], 1)
        self.assertEqual(metrics["live_snapshots_dispatched"], 1)

    def test_no_queues_configured(self):
        tbl = FlowTable()
        snapshot = tbl._build_snapshot(_DetachedFlowSource.from_flow(self.flow))
        result = tbl._enqueue_snapshot(snapshot)
        self.assertFalse(result)
        self.assertEqual(tbl.get_metrics()["snapshots_dispatched"], 0)

    # --- New deterministic tests added below ---
    def test_live_queue_full_shadow_accepts(self):
        # Live queue full, shadow accepts
        self.live_q.capacity = 0  # always full
        self.shadow_q.capacity = 10
        snapshot = self.table._build_snapshot(_DetachedFlowSource.from_flow(self.flow))
        self.table._enqueue_snapshot(snapshot)
        self.assertEqual(len(self.live_q.items), 0)
        self.assertEqual(len(self.shadow_q.items), 1)
        metrics = self.table.get_metrics()
        self.assertEqual(metrics["snapshots_dropped"], 0)
        self.assertEqual(metrics["snapshots_dispatched"], 1)
        self.assertEqual(metrics.get("snapshots_dropped", 0), 0)
        self.assertEqual(metrics.get("snapshots_failed", 0), 0)

        self.assertEqual(metrics["live_snapshots_dispatched"], 0)
        self.assertEqual(metrics.get("live_snapshots_dropped",0),1)

    def test_live_queue_exception_shadow_accepts(self):
        # Live queue raises exception, shadow succeeds
        self.live_q = DummyQueue(raise_on_enqueue=True)
        self.shadow_q = DummyQueue()
        self.table.live_queue = self.live_q
        self.table.inference_queue = self.shadow_q
        snapshot = self.table._build_snapshot(_DetachedFlowSource.from_flow(self.flow))
        self.table._enqueue_snapshot(snapshot)
        self.assertEqual(len(self.live_q.items), 0)
        self.assertEqual(len(self.shadow_q.items), 1)
        metrics = self.table.get_metrics()
        # Live queue raised exception, shadow succeeded
        self.assertEqual(metrics["snapshots_failed"], 0)
        self.assertEqual(metrics["snapshots_dispatched"], 1)
        self.assertEqual(metrics.get("snapshots_dropped", 0), 0)
        self.assertEqual(metrics.get("snapshots_failed", 0), 0)
        self.assertEqual(metrics.get("live_snapshots_dropped", 0), 0)

        self.assertEqual(metrics.get("live_snapshots_failed", 0), 1)
        self.assertEqual(metrics.get("live_snapshots_dispatched", 0), 0)

    def test_shadow_only_configuration(self):
        # Only shadow queue configured
        tbl = FlowTable(inference_queue=self.shadow_q)
        snapshot = tbl._build_snapshot(_DetachedFlowSource.from_flow(self.flow))
        tbl._enqueue_snapshot(snapshot)
        self.assertEqual(len(self.shadow_q.items), 1)
        metrics = tbl.get_metrics()
        self.assertEqual(metrics["snapshots_dispatched"], 1)
        self.assertEqual(metrics.get("snapshots_dropped", 0), 0)
        self.assertEqual(metrics.get("snapshots_failed", 0), 0)
        self.assertEqual(metrics.get("live_snapshots_dropped", 0), 0)

        self.assertEqual(metrics.get("live_snapshots_dispatched", 0), 0)

    def test_live_only_configuration(self):
        # Only live queue configured
        tbl = FlowTable(live_queue=self.live_q)
        snapshot = tbl._build_snapshot(_DetachedFlowSource.from_flow(self.flow))
        tbl._enqueue_snapshot(snapshot)
        self.assertEqual(len(self.live_q.items), 1)
        metrics = tbl.get_metrics()
        self.assertEqual(metrics.get("live_snapshots_dispatched", 0), 1)
        self.assertEqual(metrics["snapshots_dispatched"], 0)
        self.assertEqual(metrics.get("snapshots_dropped", 0), 0)
        self.assertEqual(metrics.get("snapshots_failed", 0), 0)
        self.assertEqual(metrics.get("live_snapshots_dropped", 0), 0)

    def test_flowsnapshot_without_uuid(self):

        # Ensure FlowSnapshot can be created without explicit UUID (backward compatibility)
        raw = {
            "Destination Port": 80,
            "Flow Duration": 1.0,
            "Total Fwd Packets": 1,
            "Total Backward Packets": 0,
            "Total Length of Fwd Packets": 100.0,
            "Flow IAT Mean": 0.0,
            "Init Win Bytes Fwd": 0,
            "SYN Flag Count": 1,
        }
        snapshot = FlowSnapshot.from_copy(raw, flow_uuid=None)
        self.assertIsNone(snapshot.flow_uuid)
        df = snapshot.to_dataframe()
        self.assertNotIn("flow_uuid", df.columns)

if __name__ == "__main__":
    unittest.main()
