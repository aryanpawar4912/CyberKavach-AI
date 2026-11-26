"""Tests for the immutable FlowSnapshot implementation.

The tests verify:
1. Correct snapshot creation from a valid FlowRecord using the public FlowTable API.
2. Exact feature ordering and values.
3. DataFrame conversion matches InferenceService expectations.
4. Immutability of the dataclass.
5. Snapshot independence from the original FlowRecord after mutation.
6. Validation of invalid values (negative Destination Port, NaN, infinity, boolean) raises InferenceValidationError.
7. Missing flow handling raises FlowNotFoundError.
"""

import math
import os
import threading
import unittest
from dataclasses import FrozenInstanceError

import pandas as pd

# Ensure Django settings are available for any import that may touch Django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')

from network.capture.flow_table import FlowTable, FlowNotFoundError
from network.capture.flow_snapshot import FlowSnapshot
from machine_learning.inference_service import InferenceValidationError, InferenceService


class TestFlowSnapshot(unittest.TestCase):
    """Helper to inject a flow via the public add_packet API.

    The method temporarily monkey‑patches ``FlowTable._extract_packet_metadata``
    to return deterministic metadata for a dummy packet object.
    """

    def _inject_flow(self, ft: FlowTable, *, pkt_time: float = 1.0, **meta_overrides):
        base_meta = {
            'src_ip': '10.0.0.1',
            'dst_ip': '10.0.0.2',
            'src_port': 12345,
            'dst_port': 80,
            'protocol': 6,
            'protocol_name': 'TCP',
            'pkt_len': 1500,
            'payload_len': 1400,
            'pkt_time': pkt_time,
            'window': 65535,
            'is_syn': True,
            'is_fin': False,
            'is_rst': False,
        }
        base_meta.update(meta_overrides)
        original = ft._extract_packet_metadata
        ft._extract_packet_metadata = staticmethod(lambda packet: base_meta)
        try:
            flow = ft.add_packet(object())
        finally:
            ft._extract_packet_metadata = original
        return flow

    def _prepare_flow(self, ft: FlowTable):
        # Insert two packets to mimic timestamps 1.0 and 2.0
        flow1 = self._inject_flow(ft, pkt_time=1.0)
        flow2 = self._inject_flow(ft, pkt_time=2.0)
        return flow1

    def test_snapshot_creation_and_values(self):
        ft = FlowTable()
        flow = self._prepare_flow(ft)
        snapshot = FlowSnapshot.from_copy(ft.copy_for_snapshot(flow.canonical_key))
        self.assertEqual(snapshot.destination_port, 80)
        self.assertAlmostEqual(snapshot.flow_duration, (2.0 - 1.0) * 1_000_000.0)
        self.assertEqual(snapshot.total_fwd_packets, 2)
        self.assertEqual(snapshot.total_bwd_packets, 0)
        self.assertAlmostEqual(snapshot.total_len_fwd_packets, 2800.0)
        self.assertAlmostEqual(snapshot.flow_iat_mean, ((2.0 - 1.0) / (2 - 1)) * 1_000_000.0)
        self.assertEqual(snapshot.init_win_bytes_fwd, 65535)
        self.assertEqual(snapshot.syn_flag_count, 2)

    def test_dataframe_conversion(self):
        ft = FlowTable()
        flow = self._prepare_flow(ft)
        snapshot = FlowSnapshot.from_copy(ft.copy_for_snapshot(flow.canonical_key))
        df = snapshot.to_dataframe()
        expected_cols = [
            "Destination Port",
            "Flow Duration",
            "Total Fwd Packets",
            "Total Backward Packets",
            "Total Length of Fwd Packets",
            "Flow IAT Mean",
            "Init Win Bytes Fwd",
            "SYN Flag Count",
        ]
        self.assertListEqual(list(df.columns), expected_cols)
        self.assertEqual(df.shape, (1, 8))
        svc = InferenceService()
        svc.validate_features(df)

    def test_immutability(self):
        ft = FlowTable()
        flow = self._prepare_flow(ft)
        snapshot = FlowSnapshot.from_copy(ft.copy_for_snapshot(flow.canonical_key))
        with self.assertRaises(FrozenInstanceError):
            snapshot.destination_port = 9999

    def test_snapshot_independence(self):
        ft = FlowTable()
        flow = self._prepare_flow(ft)
        snapshot = FlowSnapshot.from_copy(ft.copy_for_snapshot(flow.canonical_key))
        with ft._lock:
            flow.responder_port = 9999
            flow.fwd_packets = 0
            flow.init_win_bytes_fwd = 0
        self.assertNotEqual(snapshot.destination_port, flow.responder_port)
        self.assertNotEqual(snapshot.total_fwd_packets, flow.fwd_packets)
        self.assertNotEqual(snapshot.init_win_bytes_fwd, flow.init_win_bytes_fwd)

    def test_invalid_negative_destination_port(self):
        ft = FlowTable()
        flow = self._inject_flow(ft, pkt_time=1.0, dst_port=-1)
        with self.assertRaises(InferenceValidationError):
            FlowSnapshot.from_copy(ft.copy_for_snapshot(flow.canonical_key))

    def test_invalid_nan_value(self):
        raw_features = {
            "Destination Port": 80,
            "Flow Duration": math.nan,
            "Total Fwd Packets": 2,
            "Total Backward Packets": 1,
            "Total Length of Fwd Packets": 1400.0,
            "Flow IAT Mean": 500.0,
            "Init Win Bytes Fwd": 65535,
            "SYN Flag Count": 1,
        }
        with self.assertRaises(InferenceValidationError):
            FlowSnapshot.from_copy(raw_features)

    def test_invalid_infinite_value(self):
        raw_features = {
            "Destination Port": 80,
            "Flow Duration": math.inf,
            "Total Fwd Packets": 2,
            "Total Backward Packets": 1,
            "Total Length of Fwd Packets": 1400.0,
            "Flow IAT Mean": 500.0,
            "Init Win Bytes Fwd": 65535,
            "SYN Flag Count": 1,
        }
        with self.assertRaises(InferenceValidationError):
            FlowSnapshot.from_copy(raw_features)

    def test_invalid_boolean_value(self):
        ft = FlowTable()
        from network.capture import feature_extractor as fe_mod
        original_extractor = fe_mod.FeatureExtractor.extract_flow_features
        def bad_extractor(_):
            return {
                "Destination Port": True,
                "Flow Duration": 1.0,
                "Total Fwd Packets": 1,
                "Total Backward Packets": 0,
                "Total Length of Fwd Packets": 100.0,
                "Flow IAT Mean": 0.0,
                "Init Win Bytes Fwd": -1,
                "SYN Flag Count": 0,
            }
        fe_mod.FeatureExtractor.extract_flow_features = staticmethod(bad_extractor)
        try:
            flow = self._inject_flow(ft, pkt_time=1.0)
            with self.assertRaises(InferenceValidationError):
                FlowSnapshot.from_copy(ft.copy_for_snapshot(flow.canonical_key))
        finally:
            fe_mod.FeatureExtractor.extract_flow_features = staticmethod(original_extractor)

    def test_missing_flow(self):
        ft = FlowTable()
        missing_key = (("1.1.1.1", 1111), ("2.2.2.2", 2222), 6)
        with self.assertRaises(FlowNotFoundError):
            ft.copy_for_snapshot(missing_key)

    def test_concurrent_snapshot_access(self):
        ft = FlowTable()
        flow = self._inject_flow(ft, pkt_time=1.0)
        key = flow.canonical_key
        start_event = threading.Event()
        def add_second_packet():
            start_event.wait()
            self._inject_flow(ft, pkt_time=2.0)
        t = threading.Thread(target=add_second_packet)
        t.start()
        snapshot1 = FlowSnapshot.from_copy(ft.copy_for_snapshot(key))
        start_event.set()
        t.join()
        snapshot2 = FlowSnapshot.from_copy(ft.copy_for_snapshot(key))
        self.assertGreaterEqual(snapshot2.total_fwd_packets, snapshot1.total_fwd_packets)

if __name__ == "__main__":
    unittest.main()
