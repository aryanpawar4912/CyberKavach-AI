"""
Unit and integration tests for CyberKavach AI Stage 4.2:
Packet Capture Engine, Bidirectional FlowTable, and 8-Feature Extractor.
"""

import time
from unittest.mock import MagicMock, patch
import numpy as np
import pandas as pd
from django.test import SimpleTestCase
from scapy.all import IP, IPv6, TCP, UDP, ICMP, Raw

import sys

try:
    from backend.network.capture.flow_table import FlowRecord, FlowTable
    from backend.network.capture.feature_extractor import FeatureExtractor, BENCHMARK_8_FEATURES
    from backend.network.capture.packet_capture import (
        PacketCaptureEngine,
        PacketCaptureError,
        CapturePermissionError,
    )
    SNIFFER_PATCH_TARGET = 'backend.network.capture.packet_capture.AsyncSniffer'
except ModuleNotFoundError:
    from network.capture.flow_table import FlowRecord, FlowTable
    from network.capture.feature_extractor import FeatureExtractor, BENCHMARK_8_FEATURES
    from network.capture.packet_capture import (
        PacketCaptureEngine,
        PacketCaptureError,
        CapturePermissionError,
    )
    SNIFFER_PATCH_TARGET = 'network.capture.packet_capture.AsyncSniffer'


class FlowTableTests(SimpleTestCase):
    """Tests for bidirectional flow aggregation, directionality, and timeouts."""

    def setUp(self):
        self.flow_table = FlowTable(idle_timeout=2.0, active_timeout=10.0, fin_timeout=0.5, max_flows=100)

    def test_bidirectional_aggregation_same_flow(self):
        """Forward and backward packets between the same endpoints must aggregate into one flow."""
        t0 = 1000.0
        # Packet 1: Client (192.168.1.10:54321) -> Server (10.0.0.1:80) [SYN]
        pkt1 = IP(src='192.168.1.10', dst='10.0.0.1') / TCP(sport=54321, dport=80, flags='S', window=64240)
        pkt1.time = t0

        flow = self.flow_table.add_packet(pkt1)
        self.assertIsNotNone(flow)
        self.assertEqual(self.flow_table.active_count(), 1)
        self.assertEqual(flow.initiator_ip, '192.168.1.10')
        self.assertEqual(flow.initiator_port, 54321)
        self.assertEqual(flow.responder_ip, '10.0.0.1')
        self.assertEqual(flow.responder_port, 80)
        self.assertEqual(flow.fwd_packets, 1)
        self.assertEqual(flow.bwd_packets, 0)
        self.assertEqual(flow.syn_flags, 1)
        self.assertEqual(flow.init_win_bytes_fwd, 64240)

        # Packet 2: Server (10.0.0.1:80) -> Client (192.168.1.10:54321) [SYN-ACK]
        t1 = t0 + 0.05
        pkt2 = IP(src='10.0.0.1', dst='192.168.1.10') / TCP(sport=80, dport=54321, flags='SA', window=28960)
        pkt2.time = t1

        flow2 = self.flow_table.add_packet(pkt2)
        # Must be the exact same flow object and count must remain 1
        self.assertIs(flow, flow2)
        self.assertEqual(self.flow_table.active_count(), 1)
        self.assertEqual(flow.fwd_packets, 1)
        self.assertEqual(flow.bwd_packets, 1)
        self.assertEqual(flow.syn_flags, 2)  # Two packets with SYN
        self.assertEqual(flow.init_win_bytes_fwd, 64240)  # Preserved from first forward packet
        self.assertEqual(flow.last_seen, t1)

    def test_multi_flow_separation(self):
        """Packets from different endpoints or ports must create separate flow entries."""
        pkt_a = IP(src='192.168.1.10', dst='10.0.0.1') / TCP(sport=50001, dport=80, flags='S')
        pkt_b = IP(src='192.168.1.10', dst='10.0.0.1') / TCP(sport=50002, dport=80, flags='S')
        pkt_c = IP(src='192.168.1.20', dst='10.0.0.1') / TCP(sport=50001, dport=80, flags='S')

        self.flow_table.add_packet(pkt_a)
        self.flow_table.add_packet(pkt_b)
        self.flow_table.add_packet(pkt_c)

        self.assertEqual(self.flow_table.active_count(), 3)

    def test_udp_flow_tracking(self):
        """UDP traffic must aggregate correctly without TCP flags or window sizes."""
        pkt = IP(src='192.168.1.50', dst='8.8.8.8') / UDP(sport=53535, dport=53)
        pkt.time = 500.0

        flow = self.flow_table.add_packet(pkt)
        self.assertEqual(flow.protocol, 17)
        self.assertEqual(flow.protocol_name, 'UDP')
        self.assertEqual(flow.responder_port, 53)
        self.assertEqual(flow.init_win_bytes_fwd, 0)
        self.assertEqual(flow.syn_flags, 0)

    def test_icmp_flow_tracking(self):
        """ICMP traffic must set responder_port to 0 and zero TCP-specific fields."""
        pkt = IP(src='192.168.1.1', dst='1.1.1.1') / ICMP()
        pkt.time = 600.0

        flow = self.flow_table.add_packet(pkt)
        self.assertEqual(flow.protocol, 1)
        self.assertEqual(flow.protocol_name, 'ICMP')
        self.assertEqual(flow.responder_port, 0)
        self.assertEqual(flow.init_win_bytes_fwd, 0)
        self.assertEqual(flow.syn_flags, 0)

    def test_ipv6_flow_tracking(self):
        """IPv6 traffic must be parsed and aggregated into flows properly."""
        pkt = IPv6(src='2001:db8::1', dst='2001:db8::2') / TCP(sport=44332, dport=443, flags='S', window=32768)
        pkt.time = 700.0

        flow = self.flow_table.add_packet(pkt)
        self.assertEqual(flow.initiator_ip, '2001:db8::1')
        self.assertEqual(flow.responder_ip, '2001:db8::2')
        self.assertEqual(flow.responder_port, 443)
        self.assertEqual(flow.fwd_packets, 1)
        self.assertEqual(flow.init_win_bytes_fwd, 32768)

    def test_idle_timeout_expiration(self):
        """Inactive flows exceeding idle_timeout must be reaped."""
        t0 = 100.0
        pkt = IP(src='10.1.1.1', dst='10.2.2.2') / TCP(sport=1111, dport=80, flags='S')
        pkt.time = t0
        self.flow_table.add_packet(pkt)

        # Before idle timeout: should not reap
        reaped_early = self.flow_table.reap_expired_flows(current_time=t0 + 1.0)
        self.assertEqual(len(reaped_early), 0)
        self.assertEqual(self.flow_table.active_count(), 1)

        # After idle timeout (idle_timeout=2.0s): should reap
        reaped = self.flow_table.reap_expired_flows(current_time=t0 + 2.5)
        self.assertEqual(len(reaped), 1)
        self.assertEqual(reaped[0].initiator_ip, '10.1.1.1')
        self.assertEqual(self.flow_table.active_count(), 0)

    def test_active_timeout_expiration(self):
        """Flows exceeding active_timeout must be reaped even if continuously active."""
        t0 = 100.0
        flow_table = FlowTable(idle_timeout=5.0, active_timeout=10.0)

        # Send packets at intervals keeping idle < 5.0s
        for sec in range(12):
            pkt = IP(src='10.1.1.2', dst='10.2.2.2') / TCP(sport=2222, dport=80)
            pkt.time = t0 + sec
            flow_table.add_packet(pkt)

        # At t0 + 11s, duration is 11s > active_timeout (10s)
        reaped = flow_table.reap_expired_flows(current_time=t0 + 11.0)
        self.assertEqual(len(reaped), 1)
        self.assertEqual(flow_table.active_count(), 0)

    def test_tcp_termination_fin_rst(self):
        """Flow with FIN or RST flag must be marked terminated and reaped after fin_timeout."""
        t0 = 100.0
        pkt_syn = IP(src='10.1.1.3', dst='10.2.2.3') / TCP(sport=3333, dport=80, flags='S')
        pkt_syn.time = t0
        flow = self.flow_table.add_packet(pkt_syn)
        self.assertFalse(flow.is_terminated)

        # Send FIN packet
        pkt_fin = IP(src='10.1.1.3', dst='10.2.2.3') / TCP(sport=3333, dport=80, flags='FA')
        pkt_fin.time = t0 + 0.1
        self.flow_table.add_packet(pkt_fin)
        self.assertTrue(flow.is_terminated)

        # Before fin_timeout (fin_timeout=0.5)
        reaped_early = self.flow_table.reap_expired_flows(current_time=t0 + 0.3)
        self.assertEqual(len(reaped_early), 0)

        # After fin_timeout
        reaped = self.flow_table.reap_expired_flows(current_time=t0 + 0.7)
        self.assertEqual(len(reaped), 1)

    def test_bounded_memory_eviction(self):
        """When capacity is reached, oldest inactive flow must be evicted."""
        bounded_table = FlowTable(max_flows=3)

        for i in range(3):
            pkt = IP(src=f'10.0.0.{i+1}', dst='10.255.255.1') / TCP(sport=1000 + i, dport=80)
            pkt.time = 100.0 + i
            bounded_table.add_packet(pkt)

        self.assertEqual(bounded_table.active_count(), 3)

        # Adding a 4th flow exceeds capacity (max_flows=3); oldest (10.0.0.1 at t=100.0) must be evicted
        pkt_overflow = IP(src='10.0.0.99', dst='10.255.255.1') / TCP(sport=9999, dport=80)
        pkt_overflow.time = 110.0
        bounded_table.add_packet(pkt_overflow)

        self.assertEqual(bounded_table.active_count(), 3)
        self.assertEqual(bounded_table.total_flows_evicted, 1)
        # Confirm oldest flow was removed
        self.assertIsNone(bounded_table.get_flow('10.0.0.1', 1000, '10.255.255.1', 80, 6))
        # Confirm newest flow exists
        self.assertIsNotNone(bounded_table.get_flow('10.0.0.99', 9999, '10.255.255.1', 80, 6))


class FeatureExtractorTests(SimpleTestCase):
    """Tests for 8-feature extraction values, ordering, types, and units."""

    def test_extract_flow_features_8_fields(self):
        """Extracted dict must contain strictly the 8 benchmark features with correct units."""
        flow = FlowRecord(
            canonical_key=(('192.168.1.10', 50000), ('10.0.0.1', 443), 6),
            flow_id='TCP_192.168.1.10:50000_10.0.0.1:443',
            initiator_ip='192.168.1.10',
            initiator_port=50000,
            responder_ip='10.0.0.1',
            responder_port=443,
            protocol=6,
            protocol_name='TCP',
            first_seen=100.0,
            last_seen=102.5,
            packet_timestamps=[100.0, 100.5, 101.5, 102.5],
            fwd_packets=3,
            bwd_packets=1,
            fwd_bytes=1500,
            bwd_bytes=500,
            fwd_payload_bytes=1500,
            bwd_payload_bytes=500,
            init_win_bytes_fwd=65535,
            syn_flags=1,
        )

        feats = FeatureExtractor.extract_flow_features(flow)

        # Check keys match BENCHMARK_8_FEATURES exactly
        self.assertEqual(list(feats.keys()), BENCHMARK_8_FEATURES)

        # Check values and units
        self.assertEqual(feats['Destination Port'], 443)
        # Flow Duration: (102.5 - 100.0) * 1e6 = 2,500,000.0 microseconds
        self.assertAlmostEqual(feats['Flow Duration'], 2500000.0, places=1)
        self.assertEqual(feats['Total Fwd Packets'], 3)
        self.assertEqual(feats['Total Backward Packets'], 1)
        self.assertEqual(feats['Total Length of Fwd Packets'], 1500.0)
        # Flow IAT Mean: (102.5 - 100.0) / (4 - 1) * 1e6 = 2.5 / 3 * 1e6 = 833,333.33 microseconds
        self.assertAlmostEqual(feats['Flow IAT Mean'], 833333.33, places=1)
        self.assertEqual(feats['Init Win Bytes Fwd'], 65535)
        self.assertEqual(feats['SYN Flag Count'], 1)

    def test_single_packet_flow_edge_case(self):
        """Single-packet flows (N=1) must produce 0.0 duration and 0.0 IAT mean."""
        flow = FlowRecord(
            canonical_key=(('192.168.1.1', 1234), ('8.8.8.8', 53), 17),
            flow_id='UDP_192.168.1.1:1234_8.8.8.8:53',
            initiator_ip='192.168.1.1',
            initiator_port=1234,
            responder_ip='8.8.8.8',
            responder_port=53,
            protocol=17,
            protocol_name='UDP',
            first_seen=100.0,
            last_seen=100.0,
            packet_timestamps=[100.0],
            fwd_packets=1,
            bwd_packets=0,
            fwd_bytes=64,
            bwd_bytes=0,
            fwd_payload_bytes=64,
            bwd_payload_bytes=0,
            init_win_bytes_fwd=0,
            syn_flags=0,
        )

        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Destination Port'], 53)
        self.assertEqual(feats['Flow Duration'], 0.0)
        self.assertEqual(feats['Total Fwd Packets'], 1)
        self.assertEqual(feats['Total Backward Packets'], 0)
        self.assertEqual(feats['Total Length of Fwd Packets'], 64.0)
        self.assertEqual(feats['Flow IAT Mean'], 0.0)
        self.assertEqual(feats['Init Win Bytes Fwd'], -1)
        self.assertEqual(feats['SYN Flag Count'], 0)

    def test_to_dataframe_schema_and_types(self):
        """to_dataframe must output DataFrame with exact 8 columns and correct dtypes."""
        flow1 = FlowRecord(
            canonical_key=(('1.1.1.1', 10), ('2.2.2.2', 80), 6),
            flow_id='f1', initiator_ip='1.1.1.1', initiator_port=10,
            responder_ip='2.2.2.2', responder_port=80, protocol=6,
            protocol_name='TCP', first_seen=1.0, last_seen=2.0,
            packet_timestamps=[1.0, 2.0], fwd_packets=1, bwd_packets=1,
            fwd_bytes=100, bwd_bytes=200, init_win_bytes_fwd=5840, syn_flags=1
        )
        flow2 = FlowRecord(
            canonical_key=(('3.3.3.3', 20), ('4.4.4.4', 53), 17),
            flow_id='f2', initiator_ip='3.3.3.3', initiator_port=20,
            responder_ip='4.4.4.4', responder_port=53, protocol=17,
            protocol_name='UDP', first_seen=10.0, last_seen=10.0,
            packet_timestamps=[10.0], fwd_packets=1, bwd_packets=0,
            fwd_bytes=50, bwd_bytes=0, init_win_bytes_fwd=0, syn_flags=0
        )

        df = FeatureExtractor.to_dataframe([flow1, flow2])

        self.assertIsInstance(df, pd.DataFrame)
        self.assertEqual(list(df.columns), BENCHMARK_8_FEATURES)
        self.assertEqual(len(df), 2)

        # Check dtypes
        self.assertEqual(df['Destination Port'].dtype, np.int64)
        self.assertEqual(df['Flow Duration'].dtype, np.float64)
        self.assertEqual(df['Total Fwd Packets'].dtype, np.int64)
        self.assertEqual(df['Total Backward Packets'].dtype, np.int64)
        self.assertEqual(df['Total Length of Fwd Packets'].dtype, np.float64)
        self.assertEqual(df['Flow IAT Mean'].dtype, np.float64)
        self.assertEqual(df['Init Win Bytes Fwd'].dtype, np.int64)
        self.assertEqual(df['SYN Flag Count'].dtype, np.int64)

        # Check no NaN / infinite values
        self.assertFalse(df.isna().any().any())
        self.assertTrue(np.isfinite(df.values).all())


class PacketCaptureEngineTests(SimpleTestCase):
    """Tests for PacketCaptureEngine lifecycle, payload stripping, and interface helpers."""

    def setUp(self):
        self.engine = PacketCaptureEngine()

    def tearDown(self):
        if self.engine._is_running:
            self.engine.stop()

    def test_zero_payload_enforcement(self):
        """Raw packet payload layers must be stripped before passing to flow table."""
        # Create packet with sensitive payload
        secret_data = b"CONFIDENTIAL_USER_PASSWORD_12345"
        pkt = IP(src='192.168.1.100', dst='10.0.0.5') / TCP(sport=50000, dport=80) / Raw(secret_data)

        # Verify Raw layer exists before callback
        self.assertTrue(pkt.haslayer(Raw))

        # Process packet through engine callback
        self.engine._packet_callback(pkt)

        # Verify Raw layer was stripped
        self.assertFalse(pkt.haslayer(Raw))
        self.assertEqual(self.engine.packets_captured, 1)

        # Verify flow table does not store payload
        flow = self.engine.flow_table.get_flow('192.168.1.100', 50000, '10.0.0.5', 80, 6)
        self.assertIsNotNone(flow)
        # FlowRecord has no payload attributes
        self.assertFalse(hasattr(flow, 'payload'))
        self.assertFalse(hasattr(flow, 'raw_data'))

    def test_check_npcap_status(self):
        """check_npcap_status must report scapy and npcap detection info."""
        status = PacketCaptureEngine.check_npcap_status()
        self.assertIsInstance(status, dict)
        self.assertIn('scapy_available', status)
        self.assertIn('is_windows', status)
        self.assertIn('npcap_installed', status)
        self.assertTrue(status['scapy_available'])

    def test_list_interfaces(self):
        """list_interfaces must return non-empty list of available network interfaces."""
        ifaces = PacketCaptureEngine.list_interfaces()
        self.assertIsInstance(ifaces, list)
        self.assertGreater(len(ifaces), 0)
        # Verify interface dict schema
        sample = ifaces[0]
        self.assertIn('name', sample)
        self.assertIn('description', sample)
        self.assertIn('is_loopback', sample)
        self.assertIn('device', sample)

    def test_resolve_interface(self):
        """resolve_interface must return None for empty query or resolve string."""
        self.assertIsNone(PacketCaptureEngine.resolve_interface(None))
        self.assertIsNone(PacketCaptureEngine.resolve_interface(''))
        res = PacketCaptureEngine.resolve_interface('Loopback Pseudo-Interface 1')
        self.assertIsNotNone(res)

    def test_concurrency_lock_prevents_multiple_runs(self):
        """Calling start() when already running must raise RuntimeError."""
        self.engine._is_running = True
        with self.assertRaises(RuntimeError) as ctx:
            self.engine.start()
        self.assertIn("already running", str(ctx.exception))
        self.engine._is_running = False

    def test_get_status_structure(self):
        """get_status must return expected diagnostic and metrics keys."""
        status = self.engine.get_status()
        expected_keys = [
            'is_running', 'interface', 'bpf_filter', 'packets_captured',
            'bytes_captured', 'packets_dropped', 'active_flows', 'uptime_seconds'
        ]
        for key in expected_keys:
            self.assertIn(key, status)
        self.assertFalse(status['is_running'])
        self.assertEqual(status['packets_captured'], 0)

    def test_mock_capture_lifecycle(self):
        """Verify clean start and stop lifecycle with mocked AsyncSniffer."""
        with patch(SNIFFER_PATCH_TARGET) as mock_sniffer_cls:
            mock_sniffer_instance = MagicMock()
            mock_sniffer_instance.exception = None
            mock_sniffer_instance.thread.is_alive.return_value = False
            mock_sniffer_instance.running = False
            mock_sniffer_cls.return_value = mock_sniffer_instance

            self.engine.start(interface='mock_eth0', bpf_filter='tcp')
            self.assertTrue(self.engine._is_running)
            self.assertEqual(self.engine.interface_used, 'mock_eth0')
            mock_sniffer_instance.start.assert_called_once()

            self.engine.stop()
            self.assertFalse(self.engine._is_running)
            mock_sniffer_instance.stop.assert_called_once()

    def test_permission_error_handling(self):
        """When Npcap raises permission error, engine raises CapturePermissionError."""
        with patch(SNIFFER_PATCH_TARGET) as mock_sniffer_cls:
            mock_sniffer_instance = MagicMock()
            # Simulate Npcap Admin-only mode exception
            mock_sniffer_instance.exception = OSError(
                "You don't have permission to perform this capture on that device "
                "(The helper program for 'Admin-only Mode' must be allowed to make changes)"
            )
            mock_sniffer_cls.return_value = mock_sniffer_instance

            with self.assertRaises(CapturePermissionError) as ctx:
                self.engine.start(interface=r'\Device\NPF_Loopback')

            self.assertIn("Permission denied", str(ctx.exception))
            self.assertFalse(self.engine._is_running)
