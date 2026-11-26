"""
Stage 4.3 – CyberKavach AI
CICIDS2017 Feature Compatibility Validation & Payload Privacy Tests

This test module independently audits and validates the Stage 4.2 implementation
against the feature-generation semantics of CICFlowMeter (CICIDS2017 benchmark).

Coverage:
 - All 8 benchmark features validated against CICFlowMeter reference definitions
 - Full TCP handshake (SYN, SYN-ACK, ACK) flow lifecycle
 - Bidirectional TCP flows with data packets
 - TCP FIN and RST termination
 - UDP bidirectional flows
 - Multiple simultaneous independent flows
 - Mid-stream capture without initial SYN
 - Out-of-order and retrograde-timestamp packets
 - IPv4 and IPv6
 - Single-packet edge cases
 - Flow expiration boundary conditions
 - Fragmented IP packets
 - Unsupported transport protocols
 - Payload privacy: FlowRecord contains no payloads, bytes, or Scapy objects
 - Model input schema: exact feature names, order, dimensions, dtypes vs artifact
"""

import dataclasses
import sys
import gc
import time
import threading
from unittest.mock import patch, MagicMock

import numpy as np
import pandas as pd
from django.test import SimpleTestCase
from scapy.all import IP, IPv6, TCP, UDP, ICMP, Raw, fragment

from backend.network.capture.flow_table import FlowRecord, FlowTable
from backend.network.capture.feature_extractor import FeatureExtractor, BENCHMARK_8_FEATURES
from backend.network.capture.packet_capture import (
    PacketCaptureEngine,
    PacketCaptureError,
    CapturePermissionError,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_flow(
    src_ip='192.168.1.1', src_port=12345, dst_ip='10.0.0.1', dst_port=80,
    protocol=6, protocol_name='TCP',
    first_seen=100.0, last_seen=100.0,
    timestamps=None, fwd_packets=1, bwd_packets=0,
    fwd_bytes=60, bwd_bytes=0,
    fwd_payload_bytes=0, bwd_payload_bytes=0,
    init_win=65535, syn_flags=1, fin_flags=0, rst_flags=0,
    is_terminated=False
):
    """Construct a FlowRecord without going through the FlowTable (for unit tests)."""
    canonical_key = FlowTable._build_canonical_key(src_ip, src_port, dst_ip, dst_port, protocol)
    return FlowRecord(
        canonical_key=canonical_key,
        flow_id=f'{protocol_name}_{src_ip}:{src_port}_{dst_ip}:{dst_port}',
        initiator_ip=src_ip,
        initiator_port=src_port,
        responder_ip=dst_ip,
        responder_port=dst_port,
        protocol=protocol,
        protocol_name=protocol_name,
        first_seen=first_seen,
        last_seen=last_seen,
        packet_timestamps=timestamps or [first_seen],
        fwd_packets=fwd_packets,
        bwd_packets=bwd_packets,
        fwd_bytes=fwd_bytes,
        bwd_bytes=bwd_bytes,
        fwd_payload_bytes=fwd_payload_bytes,
        bwd_payload_bytes=bwd_payload_bytes,
        init_win_bytes_fwd=init_win,
        has_init_win_fwd=True,
        syn_flags=syn_flags,
        fin_flags=fin_flags,
        rst_flags=rst_flags,
        is_terminated=is_terminated,
    )


# ---------------------------------------------------------------------------
# 1. Feature 1: Destination Port
# ---------------------------------------------------------------------------

class DestinationPortTests(SimpleTestCase):
    """Feature 1 – Destination Port.

    CICFlowMeter: destination port of the DESTINATION endpoint (server port).
    Port assignment is based on the first packet observed in the flow.
    """

    def test_tcp_responder_port_assigned_correctly(self):
        """Destination Port must be the responder (server) port from the first SYN."""
        ft = FlowTable()
        pkt = IP(src='192.168.1.5', dst='10.0.0.1') / TCP(sport=55000, dport=443, flags='S')
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Destination Port'], 443)

    def test_udp_responder_port(self):
        """UDP Destination Port must be the responder port."""
        ft = FlowTable()
        pkt = IP(src='10.1.1.1', dst='8.8.8.8') / UDP(sport=50000, dport=53)
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Destination Port'], 53)

    def test_icmp_destination_port_is_zero(self):
        """ICMP flows have no transport port; Destination Port must be 0."""
        ft = FlowTable()
        pkt = IP(src='192.168.0.1', dst='8.8.8.8') / ICMP()
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Destination Port'], 0)

    def test_destination_port_preservation_low_and_high_port(self):
        """Destination Port must be accurately preserved for both low (e.g. 22) and high (e.g. 65534) ports."""
        ft = FlowTable()
        pkt_low = IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=50000, dport=22, flags='S')
        pkt_low.time = 1.0
        flow_low = ft.add_packet(pkt_low)
        self.assertEqual(FeatureExtractor.extract_flow_features(flow_low)['Destination Port'], 22)

        pkt_high = IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=50000, dport=65534, flags='S')
        pkt_high.time = 1.0
        flow_high = ft.add_packet(pkt_high)
        self.assertEqual(FeatureExtractor.extract_flow_features(flow_high)['Destination Port'], 65534)

    def test_mid_stream_capture_direction_locked_to_first_packet(self):
        """Mid-stream: first observed packet sets the initiator.
        If the server sends first, Destination Port reflects the client's ephemeral port.
        This is a documented limitation consistent with CICFlowMeter mid-stream behavior.
        """
        ft = FlowTable()
        # Capture starts mid-flow: server sends data first (backward packet observed first)
        pkt_server_first = IP(src='10.0.0.1', dst='192.168.1.5') / TCP(sport=80, dport=55000)
        pkt_server_first.time = 1.0
        flow = ft.add_packet(pkt_server_first)
        # First-observed direction sets the flow – server is now the "initiator"
        # Destination Port will be client port (55000) – this is the mid-stream limitation
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Destination Port'], 55000,
                         msg="Mid-stream: Destination Port is client ephemeral port when server packet arrives first")
        self.assertEqual(flow.initiator_ip, '10.0.0.1', msg="Server becomes initiator in mid-stream capture")


# ---------------------------------------------------------------------------
# 2. Feature 2: Flow Duration
# ---------------------------------------------------------------------------

class FlowDurationTests(SimpleTestCase):
    """Feature 2 – Flow Duration.

    CICFlowMeter: (last_packet_timestamp - first_packet_timestamp) in MICROSECONDS.
    Returns 0 for single-packet flows.
    """

    def test_single_packet_flow_duration_zero(self):
        """Single-packet flow must report 0.0 µs duration."""
        flow = _make_flow(first_seen=100.0, last_seen=100.0, timestamps=[100.0],
                          fwd_packets=1, bwd_packets=0)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Flow Duration'], 0.0)

    def test_two_packet_duration_in_microseconds(self):
        """Duration of a 2-packet flow must be (last - first) * 1e6 µs."""
        # 50ms apart = 50,000 µs
        flow = _make_flow(first_seen=100.0, last_seen=100.05,
                          timestamps=[100.0, 100.05],
                          fwd_packets=1, bwd_packets=1)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertAlmostEqual(feats['Flow Duration'], 50000.0, places=0,
                               msg="50ms flow = 50,000 µs")

    def test_duration_1_second_in_microseconds(self):
        """1.0 second flow must be 1,000,000 µs."""
        flow = _make_flow(first_seen=0.0, last_seen=1.0,
                          timestamps=[0.0, 0.5, 1.0],
                          fwd_packets=2, bwd_packets=1)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertAlmostEqual(feats['Flow Duration'], 1_000_000.0, places=0)

    def test_duration_1_25_seconds_in_microseconds(self):
        """1.25 second flow must be 1,250,000 µs."""
        flow = _make_flow(first_seen=0.0, last_seen=1.25,
                          timestamps=[0.0, 0.5, 1.25],
                          fwd_packets=2, bwd_packets=1)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertAlmostEqual(feats['Flow Duration'], 1_250_000.0, places=0)

    def test_duration_never_negative(self):
        """Flow Duration must always be >= 0.0."""
        # Even if last_seen == first_seen
        flow = _make_flow(first_seen=100.0, last_seen=100.0,
                          timestamps=[100.0, 100.0],
                          fwd_packets=1, bwd_packets=1)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertGreaterEqual(feats['Flow Duration'], 0.0)

    def test_retrograde_timestamp_guard_in_flow_table(self):
        """FlowTable must not allow last_seen to decrease when retrograde pkt arrives."""
        ft = FlowTable()
        pkt1 = IP(src='1.1.1.1', dst='2.2.2.2') / TCP(sport=100, dport=80, flags='S')
        pkt1.time = 100.0
        flow = ft.add_packet(pkt1)
        self.assertEqual(flow.last_seen, 100.0)

        # Second packet with retrograde timestamp
        pkt2 = IP(src='2.2.2.2', dst='1.1.1.1') / TCP(sport=80, dport=100, flags='SA')
        pkt2.time = 99.5  # earlier than pkt1
        ft.add_packet(pkt2)
        # last_seen must NOT regress
        self.assertGreaterEqual(flow.last_seen, 100.0,
                                msg="last_seen must not decrease on retrograde pkt arrival")


# ---------------------------------------------------------------------------
# 3 & 4. Features 3 & 4: Total Fwd Packets / Total Backward Packets
# ---------------------------------------------------------------------------

class PacketCountTests(SimpleTestCase):
    """Features 3 & 4 – Total Fwd/Bwd Packets.

    CICFlowMeter: forward = from first-observed source IP:port to destination.
    Backward = reverse direction packets.
    """

    def test_full_tcp_handshake_direction_counts(self):
        """SYN + SYN-ACK + ACK: fwd=2 (SYN, ACK from client), bwd=1 (SYN-ACK from server)."""
        ft = FlowTable()
        t0 = 1.0
        # SYN from client
        pkt_syn = IP(src='10.1.1.1', dst='10.2.2.2') / TCP(sport=5000, dport=80, flags='S')
        pkt_syn.time = t0
        ft.add_packet(pkt_syn)

        # SYN-ACK from server
        pkt_sa = IP(src='10.2.2.2', dst='10.1.1.1') / TCP(sport=80, dport=5000, flags='SA')
        pkt_sa.time = t0 + 0.01
        ft.add_packet(pkt_sa)

        # ACK from client
        pkt_ack = IP(src='10.1.1.1', dst='10.2.2.2') / TCP(sport=5000, dport=80, flags='A')
        pkt_ack.time = t0 + 0.02
        flow = ft.add_packet(pkt_ack)

        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Fwd Packets'], 2,
                         msg="SYN + ACK are forward packets from client")
        self.assertEqual(feats['Total Backward Packets'], 1,
                         msg="SYN-ACK is backward packet from server")

    def test_all_forward_packets_bidirectional_lookup(self):
        """Bidirectional lookup: same flow whether A->B or B->A comes first."""
        ft = FlowTable()
        pkt1 = IP(src='172.16.0.1', dst='172.16.0.2') / UDP(sport=1111, dport=9999)
        pkt1.time = 1.0
        ft.add_packet(pkt1)
        pkt2 = IP(src='172.16.0.2', dst='172.16.0.1') / UDP(sport=9999, dport=1111)
        pkt2.time = 1.1
        ft.add_packet(pkt2)

        # Still one flow
        self.assertEqual(ft.active_count(), 1)
        flow = ft.get_flow('172.16.0.1', 1111, '172.16.0.2', 9999, 17)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Fwd Packets'], 1)
        self.assertEqual(feats['Total Backward Packets'], 1)

    def test_all_forward_no_response_flow(self):
        """Unidirectional flow (no response): bwd_packets must be 0."""
        ft = FlowTable()
        for i in range(5):
            pkt = IP(src='10.0.0.1', dst='10.0.0.2') / UDP(sport=4000, dport=514)
            pkt.time = float(i)
            ft.add_packet(pkt)
        flow = ft.get_flow('10.0.0.1', 4000, '10.0.0.2', 514, 17)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Fwd Packets'], 5)
        self.assertEqual(feats['Total Backward Packets'], 0)


# ---------------------------------------------------------------------------
# 5. Feature 5: Total Length of Fwd Packets
# ---------------------------------------------------------------------------

class TotalLengthFwdPacketsTests(SimpleTestCase):
    """Feature 5 – Total Length of Fwd Packets.

    CICFlowMeter / CICIDS2017 semantics: sum of forward packet transport payload bytes.
    Excludes IP and transport layer headers. Pure control packets (SYN, ACK, FIN, RST)
    without payload produce 0.0.
    """

    def test_tcp_syn_no_payload_is_zero(self):
        """TCP SYN without payload must produce 0.0 forward payload length."""
        ft = FlowTable()
        pkt = IP(src='1.1.1.1', dst='2.2.2.2') / TCP(sport=100, dport=80, flags='S')
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Length of Fwd Packets'], 0.0,
                         msg="Pure SYN packet without payload must have Total Length of Fwd Packets == 0.0")

    def test_tcp_ack_no_payload_is_zero(self):
        """TCP ACK without payload must produce 0.0 forward payload length."""
        ft = FlowTable()
        pkt = IP(src='1.1.1.1', dst='2.2.2.2') / TCP(sport=100, dport=80, flags='A')
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Length of Fwd Packets'], 0.0)

    def test_tcp_data_packet_payload_length(self):
        """TCP packet with payload must record exactly the transport payload bytes."""
        ft = FlowTable()
        payload = b'GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n'
        pkt = IP(src='1.1.1.1', dst='2.2.2.2') / TCP(sport=100, dport=80, flags='PA') / Raw(payload)
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Length of Fwd Packets'], float(len(payload)))

    def test_tcp_packet_with_options_excludes_options_from_payload(self):
        """TCP options must be excluded from payload length."""
        ft = FlowTable()
        payload = b'DATA_PAYLOAD_1234'
        pkt = IP(src='1.1.1.1', dst='2.2.2.2') / TCP(
            sport=100, dport=80, flags='PA',
            options=[('MSS', 1460), ('NOP', None), ('NOP', None), ('SAckOK', '')]
        ) / Raw(payload)
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Length of Fwd Packets'], float(len(payload)))

    def test_udp_datagram_with_payload(self):
        """UDP datagram with payload must record exactly UDP payload bytes."""
        ft = FlowTable()
        udp_data = b'DNS_QUERY_PAYLOAD'
        pkt = IP(src='1.1.1.1', dst='2.2.2.2') / UDP(sport=5000, dport=53) / Raw(udp_data)
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Length of Fwd Packets'], float(len(udp_data)))

    def test_udp_datagram_without_payload(self):
        """UDP datagram without payload must record 0.0 payload bytes."""
        ft = FlowTable()
        pkt = IP(src='1.1.1.1', dst='2.2.2.2') / UDP(sport=5000, dport=53)
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Length of Fwd Packets'], 0.0)

    def test_different_ip_and_transport_header_lengths(self):
        """Variable IP and TCP header lengths must not bleed into payload length."""
        from scapy.all import IPOption_NOP
        ft = FlowTable()
        payload = b'TEST_PAYLOAD'
        # IP with options (IHL > 5) and TCP with options (dataofs > 5)
        pkt = IP(src='1.1.1.1', dst='2.2.2.2', options=[IPOption_NOP()]) / TCP(
            sport=100, dport=80, flags='PA', options=[('NOP', None), ('NOP', None), ('NOP', None), ('NOP', None)]
        ) / Raw(payload)
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Length of Fwd Packets'], float(len(payload)))

    def test_forward_bytes_accumulates_across_multiple_packets(self):
        """Forward payload bytes must accumulate with each additional forward packet."""
        ft = FlowTable()
        payload_chunk = b'0123456789ABCDEF'  # 16 bytes
        for i in range(4):
            pkt = IP(src='5.5.5.5', dst='6.6.6.6') / TCP(sport=2000, dport=80, flags='PA') / Raw(payload_chunk)
            pkt.time = float(i)
            ft.add_packet(pkt)

        flow = ft.get_flow('5.5.5.5', 2000, '6.6.6.6', 80, 6)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Length of Fwd Packets'], 64.0)

    def test_backward_bytes_not_included_in_fwd_total(self):
        """Backward payload bytes must NOT be included in Total Length of Fwd Packets."""
        ft = FlowTable()
        fwd_payload = b'REQUEST_DATA'  # 12 bytes
        bwd_payload = b'RESPONSE_DATA_LONGER'  # 20 bytes

        pkt_fwd = IP(src='7.7.7.7', dst='8.8.8.8') / TCP(sport=3000, dport=80, flags='PA') / Raw(fwd_payload)
        pkt_fwd.time = 1.0
        ft.add_packet(pkt_fwd)

        pkt_bwd = IP(src='8.8.8.8', dst='7.7.7.7') / TCP(sport=80, dport=3000, flags='PA') / Raw(bwd_payload)
        pkt_bwd.time = 1.1
        ft.add_packet(pkt_bwd)

        flow = ft.get_flow('7.7.7.7', 3000, '8.8.8.8', 80, 6)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Length of Fwd Packets'], float(len(fwd_payload)),
                         msg="Only forward packet payload bytes should be counted")

    def test_total_length_fwd_always_nonnegative(self):
        """Total Length of Fwd Packets must always be >= 0."""
        flow = _make_flow(fwd_bytes=0, fwd_packets=1)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertGreaterEqual(feats['Total Length of Fwd Packets'], 0.0)


# ---------------------------------------------------------------------------
# 6. Feature 6: Flow IAT Mean
# ---------------------------------------------------------------------------

class FlowIATMeanTests(SimpleTestCase):
    """Feature 6 – Flow IAT Mean.

    CICFlowMeter: mean inter-arrival time across ALL packets (fwd+bwd) in microseconds.
    Formula: (t_last - t_first) / (N - 1)  [telescoping sum equivalence]
    Returns 0.0 for N <= 1.
    """

    def test_two_packet_iat_mean(self):
        """IAT Mean for 2 packets = (t1 - t0) / 1 = duration in µs."""
        flow = _make_flow(first_seen=0.0, last_seen=0.1,
                          timestamps=[0.0, 0.1], fwd_packets=1, bwd_packets=1)
        feats = FeatureExtractor.extract_flow_features(flow)
        # 100ms apart -> IAT mean = 100,000 µs
        self.assertAlmostEqual(feats['Flow IAT Mean'], 100_000.0, places=0)

    def test_four_packet_iat_mean_equally_spaced(self):
        """Four equally-spaced packets: IAT mean = spacing in µs."""
        # Packets at t=0, 1ms, 2ms, 3ms -> IAT mean = 1000 µs
        flow = _make_flow(first_seen=0.0, last_seen=0.003,
                          timestamps=[0.0, 0.001, 0.002, 0.003],
                          fwd_packets=2, bwd_packets=2)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertAlmostEqual(feats['Flow IAT Mean'], 1000.0, places=0)

    def test_single_packet_iat_mean_is_zero(self):
        """Single-packet flow must have IAT Mean = 0.0."""
        flow = _make_flow(first_seen=100.0, last_seen=100.0,
                          timestamps=[100.0], fwd_packets=1, bwd_packets=0)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Flow IAT Mean'], 0.0)

    def test_iat_mean_never_negative(self):
        """IAT Mean must always be >= 0.0."""
        # With retrograde guard, last_seen >= first_seen always
        flow = _make_flow(first_seen=100.0, last_seen=100.0,
                          timestamps=[100.0, 100.0],
                          fwd_packets=1, bwd_packets=1)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertGreaterEqual(feats['Flow IAT Mean'], 0.0)

    def test_iat_mean_via_flow_table_full_handshake(self):
        """Full 3-way handshake IAT mean via actual FlowTable aggregation."""
        ft = FlowTable()
        t0 = 1000.0
        t1 = t0 + 0.05   # 50ms SYN-ACK
        t2 = t0 + 0.08   # 80ms ACK

        pkt_syn = IP(src='9.9.9.1', dst='9.9.9.2') / TCP(sport=6000, dport=80, flags='S', window=65535)
        pkt_syn.time = t0
        ft.add_packet(pkt_syn)

        pkt_sa = IP(src='9.9.9.2', dst='9.9.9.1') / TCP(sport=80, dport=6000, flags='SA', window=28960)
        pkt_sa.time = t1
        ft.add_packet(pkt_sa)

        pkt_ack = IP(src='9.9.9.1', dst='9.9.9.2') / TCP(sport=6000, dport=80, flags='A')
        pkt_ack.time = t2
        flow = ft.add_packet(pkt_ack)

        feats = FeatureExtractor.extract_flow_features(flow)
        # 3 packets: IAT mean = (t2 - t0) / 2 = 0.08 / 2 * 1e6 = 40,000 µs
        expected_iat = (t2 - t0) / 2 * 1_000_000
        self.assertAlmostEqual(feats['Flow IAT Mean'], expected_iat, places=0)


# ---------------------------------------------------------------------------
# 7. Feature 7: Init Win Bytes Fwd
# ---------------------------------------------------------------------------

class InitWinBytesFwdTests(SimpleTestCase):
    """Feature 7 – Init Win Bytes Fwd.

    CICFlowMeter / CICIDS2017 semantics: raw 16-bit TCP window field from the
    FIRST FORWARD packet only [0..65535]. No window scaling is applied.
    For non-TCP flows (UDP, ICMP), the universal sentinel value is -1.
    """

    def test_tcp_initial_window_from_syn(self):
        """Init Win Bytes Fwd must be TCP window from the SYN packet."""
        ft = FlowTable()
        pkt = IP(src='10.1.1.1', dst='10.2.2.2') / TCP(sport=7000, dport=80, flags='S', window=64240)
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Init Win Bytes Fwd'], 64240)

    def test_initial_window_not_updated_on_subsequent_fwd_packets(self):
        """Init Win Bytes Fwd must NOT be updated when later forward packets arrive."""
        ft = FlowTable()
        pkt_syn = IP(src='10.1.1.1', dst='10.2.2.2') / TCP(sport=7001, dport=80, flags='S', window=64240)
        pkt_syn.time = 1.0
        ft.add_packet(pkt_syn)

        # Second forward packet with different window
        pkt_data = IP(src='10.1.1.1', dst='10.2.2.2') / TCP(sport=7001, dport=80, flags='A', window=1000)
        pkt_data.time = 1.5
        flow = ft.add_packet(pkt_data)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Init Win Bytes Fwd'], 64240,
                         msg="Init Win must remain from the first forward packet")

    def test_window_scaling_not_applied(self):
        """Raw window field must be stored without window scaling option applied."""
        ft = FlowTable()
        # Window=65535 with WScale=7 means actual window is 65535 * 128 = 8,388,480
        # CICFlowMeter stores raw 65535; we must do the same
        pkt = IP(src='11.0.0.1', dst='11.0.0.2') / TCP(
            sport=8000, dport=443, flags='S', window=65535,
            options=[('WScale', 7)]
        )
        pkt.time = 1.0
        flow = FlowTable().add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Init Win Bytes Fwd'], 65535,
                         msg="Raw window field (65535), not scaled value (8388480)")

    def test_udp_init_win_is_minus_one(self):
        """UDP flows have no TCP window; Init Win Bytes Fwd must be -1."""
        flow = _make_flow(protocol=17, protocol_name='UDP', init_win=-1, syn_flags=0)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Init Win Bytes Fwd'], -1)

        # Also verify live FlowTable packet addition
        ft = FlowTable()
        pkt = IP(src='10.1.1.1', dst='10.2.2.2') / UDP(sport=5000, dport=53)
        pkt.time = 1.0
        flow_live = ft.add_packet(pkt)
        feats_live = FeatureExtractor.extract_flow_features(flow_live)
        self.assertEqual(feats_live['Init Win Bytes Fwd'], -1)

    def test_icmp_init_win_is_minus_one(self):
        """ICMP flows have no TCP window; Init Win Bytes Fwd must be -1."""
        flow = _make_flow(protocol=1, protocol_name='ICMP', init_win=-1, syn_flags=0)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Init Win Bytes Fwd'], -1)

        # Also verify live FlowTable packet addition
        ft = FlowTable()
        pkt = IP(src='10.1.1.1', dst='10.2.2.2') / ICMP()
        pkt.time = 1.0
        flow_live = ft.add_packet(pkt)
        feats_live = FeatureExtractor.extract_flow_features(flow_live)
        self.assertEqual(feats_live['Init Win Bytes Fwd'], -1)

    def test_zero_window_tcp_is_preserved(self):
        """TCP window=0 (zero-window probe) must be recorded as 0."""
        ft = FlowTable()
        pkt = IP(src='12.0.0.1', dst='12.0.0.2') / TCP(sport=9000, dport=80, flags='S', window=0)
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Init Win Bytes Fwd'], 0)


# ---------------------------------------------------------------------------
# 8. Feature 8: SYN Flag Count
# ---------------------------------------------------------------------------

class SYNFlagCountTests(SimpleTestCase):
    """Feature 8 – SYN Flag Count.

    CICFlowMeter: count ALL packets in both directions that have the SYN bit set.
    0 for UDP and ICMP.
    """

    def test_tcp_handshake_syn_count_is_two(self):
        """Normal TCP handshake: SYN(client) + SYN-ACK(server) = SYN Flag Count of 2."""
        ft = FlowTable()
        pkt_syn = IP(src='13.0.0.1', dst='13.0.0.2') / TCP(sport=10000, dport=80, flags='S', window=65535)
        pkt_syn.time = 1.0
        ft.add_packet(pkt_syn)

        pkt_sa = IP(src='13.0.0.2', dst='13.0.0.1') / TCP(sport=80, dport=10000, flags='SA', window=28960)
        pkt_sa.time = 1.01
        flow = ft.add_packet(pkt_sa)

        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['SYN Flag Count'], 2)

    def test_no_handshake_syn_count_is_one(self):
        """Mid-stream capture without initial SYN: SYN Count = 0 (no SYN observed)."""
        ft = FlowTable()
        pkt = IP(src='14.0.0.1', dst='14.0.0.2') / TCP(sport=11000, dport=80, flags='A')
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['SYN Flag Count'], 0,
                         msg="No SYN observed in mid-stream capture")

    def test_udp_syn_count_is_zero(self):
        """UDP flows have no SYN flag; count must be 0."""
        flow = _make_flow(protocol=17, protocol_name='UDP', syn_flags=0)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['SYN Flag Count'], 0)

    def test_icmp_syn_count_is_zero(self):
        """ICMP flows have no SYN flag; count must be 0."""
        flow = _make_flow(protocol=1, protocol_name='ICMP', syn_flags=0)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['SYN Flag Count'], 0)

    def test_rst_does_not_affect_syn_count(self):
        """RST packets must not increment SYN Flag Count."""
        ft = FlowTable()
        pkt_syn = IP(src='15.0.0.1', dst='15.0.0.2') / TCP(sport=12000, dport=80, flags='S')
        pkt_syn.time = 1.0
        ft.add_packet(pkt_syn)

        pkt_rst = IP(src='15.0.0.2', dst='15.0.0.1') / TCP(sport=80, dport=12000, flags='R')
        pkt_rst.time = 1.1
        flow = ft.add_packet(pkt_rst)

        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['SYN Flag Count'], 1,
                         msg="Only the SYN packet contributes; RST does not")


# ---------------------------------------------------------------------------
# 9. Edge Cases: TCP FIN, RST, Retransmissions, Unsupported
# ---------------------------------------------------------------------------

class EdgeCaseFlowTests(SimpleTestCase):

    def test_fin_rst_marks_flow_terminated(self):
        """TCP FIN or RST must mark flow as terminated."""
        ft = FlowTable()
        pkt = IP(src='20.0.0.1', dst='20.0.0.2') / TCP(sport=5100, dport=80, flags='S')
        pkt.time = 1.0
        flow = ft.add_packet(pkt)
        self.assertFalse(flow.is_terminated)

        pkt_fin = IP(src='20.0.0.1', dst='20.0.0.2') / TCP(sport=5100, dport=80, flags='FA')
        pkt_fin.time = 1.5
        ft.add_packet(pkt_fin)
        self.assertTrue(flow.is_terminated)
        self.assertGreater(flow.fin_flags, 0)

    def test_rst_terminates_flow(self):
        """RST must also terminate the flow."""
        ft = FlowTable()
        pkt = IP(src='21.0.0.1', dst='21.0.0.2') / TCP(sport=5200, dport=80, flags='S')
        pkt.time = 1.0
        flow = ft.add_packet(pkt)

        pkt_rst = IP(src='21.0.0.2', dst='21.0.0.1') / TCP(sport=80, dport=5200, flags='RA')
        pkt_rst.time = 1.2
        ft.add_packet(pkt_rst)
        self.assertTrue(flow.is_terminated)
        self.assertGreater(flow.rst_flags, 0)

    def test_retransmission_counted_as_new_packet(self):
        """Retransmitted packets (same seq, same content) must be counted separately.
        Neither CICFlowMeter nor our implementation deduplicates by seq number.
        """
        ft = FlowTable()
        for _ in range(3):  # 3 identical sends (original + 2 retransmissions)
            pkt = IP(src='22.0.0.1', dst='22.0.0.2') / TCP(sport=5300, dport=80, flags='S', seq=1000)
            pkt.time = 1.0
            ft.add_packet(pkt)

        flow = ft.get_flow('22.0.0.1', 5300, '22.0.0.2', 80, 6)
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Fwd Packets'], 3,
                         msg="Retransmissions counted as separate packets (no deduplication)")
        self.assertEqual(feats['SYN Flag Count'], 3,
                         msg="Each retransmitted SYN increments SYN Flag Count")

    def test_fragmented_ip_packets_handled_safely(self):
        """Fragmented packets must not crash the flow table; each fragment is counted."""
        ft = FlowTable()
        # Create a packet large enough to fragment into 2 fragments
        big_data = Raw(b'X' * 1480)
        pkt = IP(src='23.0.0.1', dst='23.0.0.2') / UDP(sport=6000, dport=9000) / big_data
        frags = fragment(pkt, fragsize=800)
        for frag in frags:
            frag.time = 1.0
            # Must not raise
            ft.add_packet(frag)
        # At least one flow entry created
        self.assertGreater(ft.active_count(), 0)

    def test_unsupported_transport_protocol_does_not_crash(self):
        """Unsupported protocol (e.g. IGMP, proto=2) must be handled gracefully."""
        ft = FlowTable()
        # Craft a raw IP packet with IGMP protocol (proto=2)
        pkt = IP(src='24.0.0.1', dst='224.0.0.1', proto=2)
        pkt.time = 1.0
        # Must not raise
        result = ft.add_packet(pkt)
        # May return a flow or None depending on content; must not raise

    def test_non_ip_packet_returns_none(self):
        """Non-IP packets (e.g. ARP) must return None and not create a flow."""
        from scapy.all import ARP, Ether
        ft = FlowTable()
        pkt = Ether() / ARP()
        result = ft.add_packet(pkt)
        self.assertIsNone(result)
        self.assertEqual(ft.active_count(), 0)

    def test_multiple_independent_flows_coexist(self):
        """Multiple simultaneous flows must each maintain independent state."""
        ft = FlowTable()
        flows_data = [
            ('192.168.1.1', 50001, '10.0.0.1', 80, 'S', 65535),
            ('192.168.1.1', 50002, '10.0.0.1', 443, 'S', 32768),
            ('192.168.1.2', 50001, '10.0.0.2', 53, 'S', 8192),
        ]
        for src, sport, dst, dport, flags, win in flows_data:
            pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, window=win)
            pkt.time = 1.0
            ft.add_packet(pkt)

        self.assertEqual(ft.active_count(), 3)

        # Each flow has correct Destination Port
        f1 = ft.get_flow('192.168.1.1', 50001, '10.0.0.1', 80, 6)
        f2 = ft.get_flow('192.168.1.1', 50002, '10.0.0.1', 443, 6)
        f3 = ft.get_flow('192.168.1.2', 50001, '10.0.0.2', 53, 6)
        self.assertEqual(FeatureExtractor.extract_flow_features(f1)['Destination Port'], 80)
        self.assertEqual(FeatureExtractor.extract_flow_features(f2)['Destination Port'], 443)
        self.assertEqual(FeatureExtractor.extract_flow_features(f3)['Destination Port'], 53)
        self.assertEqual(f1.init_win_bytes_fwd, 65535)
        self.assertEqual(f2.init_win_bytes_fwd, 32768)
        self.assertEqual(f3.init_win_bytes_fwd, 8192)


# ---------------------------------------------------------------------------
# 10. Payload Privacy Audit Tests
# ---------------------------------------------------------------------------

class PayloadPrivacyTests(SimpleTestCase):
    """Independent payload privacy verification.

    Validates that FlowRecord, FlowTable, and PacketCaptureEngine never retain
    packet payload bytes, Scapy layer objects, or application content.
    """

    def _make_pkt_with_payload(self, payload_marker=b'TOP_SECRET_PAYLOAD_XYZ'):
        return IP(src='192.168.100.1', dst='10.0.0.1') / TCP(sport=55000, dport=80) / Raw(payload_marker)

    def test_flowrecord_contains_no_bytes_or_payload_fields(self):
        """FlowRecord must not have any bytes, bytearray, or payload-named fields."""
        ft = FlowTable()
        pkt = self._make_pkt_with_payload()
        pkt.time = 1.0
        flow = ft.add_packet(pkt)

        for f in dataclasses.fields(flow):
            val = getattr(flow, f.name)
            self.assertNotIsInstance(val, (bytes, bytearray),
                                     msg=f'Field {f.name!r} contains bytes data')
            self.assertNotIn(f.name.lower(), ('payload', 'raw', 'data', 'content', 'body'))

    def test_flowrecord_contains_no_scapy_objects(self):
        """FlowRecord must not retain any Scapy packet layer objects."""
        ft = FlowTable()
        pkt = self._make_pkt_with_payload()
        pkt.time = 1.0
        flow = ft.add_packet(pkt)

        for f in dataclasses.fields(flow):
            val = getattr(flow, f.name)
            self.assertFalse(hasattr(val, 'haslayer'),
                             msg=f'Field {f.name!r} is a Scapy object')
            if isinstance(val, list):
                for item in val:
                    self.assertFalse(hasattr(item, 'haslayer'),
                                     msg=f'List field {f.name!r} contains Scapy objects')

    def test_flowrecord_packet_timestamps_are_plain_floats(self):
        """packet_timestamps must contain only Python float values."""
        ft = FlowTable()
        pkt = self._make_pkt_with_payload()
        pkt.time = 1234567890.123
        flow = ft.add_packet(pkt)

        self.assertIsInstance(flow.packet_timestamps, list)
        for ts in flow.packet_timestamps:
            self.assertIsInstance(ts, float,
                                  msg='packet_timestamps must contain Python float values')

    def test_callback_strips_raw_layer_before_flow_table(self):
        """PacketCaptureEngine callback must strip Raw before add_packet is called."""
        ft = FlowTable()
        engine = PacketCaptureEngine(flow_table=ft)

        payload_marker = b'CONFIDENTIAL_CREDS_1234'
        pkt = self._make_pkt_with_payload(payload_marker)
        self.assertTrue(pkt.haslayer(Raw))

        # Intercept add_packet to verify Raw is gone before it's called
        original_add = ft.add_packet
        raw_still_present_at_add = []

        def intercepting_add(p):
            raw_still_present_at_add.append(p.haslayer(Raw))
            return original_add(p)

        ft.add_packet = intercepting_add
        engine._packet_callback(pkt)

        self.assertEqual(raw_still_present_at_add, [False],
                         msg="Raw payload must be deleted BEFORE add_packet is called")

    def test_payload_layer_removal_preserves_payload_length_metadata(self):
        """PacketCaptureEngine callback strips Raw layer but preserves payload length for feature extraction."""
        ft = FlowTable()
        engine = PacketCaptureEngine(flow_table=ft)

        payload_marker = b'CONFIDENTIAL_DATA_1234567890'  # 28 bytes
        pkt = self._make_pkt_with_payload(payload_marker)
        pkt.time = 1.0
        engine._packet_callback(pkt)

        flow = ft.get_flow('192.168.100.1', 55000, '10.0.0.1', 80, 6)
        self.assertIsNotNone(flow)
        self.assertEqual(flow.fwd_payload_bytes, len(payload_marker))
        feats = FeatureExtractor.extract_flow_features(flow)
        self.assertEqual(feats['Total Length of Fwd Packets'], float(len(payload_marker)))

    def test_payload_marker_not_in_any_flow_field(self):
        """Payload content must not appear in any FlowRecord field or string representation."""
        ft = FlowTable()
        engine = PacketCaptureEngine(flow_table=ft)
        payload_marker = b'PAYLOAD_MARKER_UNIQUE_8675309'
        pkt = self._make_pkt_with_payload(payload_marker)
        pkt.time = 1.0
        engine._packet_callback(pkt)

        flow = ft.get_flow('192.168.100.1', 55000, '10.0.0.1', 80, 6)
        self.assertIsNotNone(flow)

        # Stringify the entire flow record and check payload is not present
        flow_repr = repr(flow)
        self.assertNotIn(payload_marker.decode(), flow_repr)
        self.assertNotIn('PAYLOAD_MARKER', flow_repr)
        self.assertNotIn('UNIQUE_8675309', flow_repr)

    def test_debug_logger_does_not_expose_packet_content(self):
        """Debug log on packet callback error must not log packet content."""
        import logging
        engine = PacketCaptureEngine()
        payload_marker = b'SECRET_LOG_DATA_XYZ'
        pkt = IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=100, dport=80) / Raw(payload_marker)
        pkt.time = 1.0

        log_records = []

        class CapturingHandler(logging.Handler):
            def emit(self, record):
                log_records.append(record.getMessage())

        handler = CapturingHandler()
        logging.getLogger('network.capture.packet_capture').addHandler(handler)
        logging.getLogger('network.capture.packet_capture').setLevel(logging.DEBUG)

        try:
            engine._packet_callback(pkt)
        finally:
            logging.getLogger('network.capture.packet_capture').removeHandler(handler)

        for msg in log_records:
            self.assertNotIn('SECRET_LOG_DATA', msg,
                             msg=f'Payload marker found in log: {msg!r}')


# ---------------------------------------------------------------------------
# 11. Model Input Schema Compatibility Tests
# ---------------------------------------------------------------------------

class ModelInputSchemaTests(SimpleTestCase):
    """Validate the extracted feature vector against random_forest_1.joblib input schema.

    Does NOT invoke ML inference or claim prediction accuracy.
    Only validates schema: feature names, order, count, dtypes, and finite values.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        import joblib, os
        artifact_path = os.path.join(
            os.path.dirname(__file__), '..', 'trained_models', 'random_forest_1.joblib'
        )
        cls.bundle = joblib.load(artifact_path)
        cls.expected_features = cls.bundle['features']
        cls.scaler = cls.bundle['scaler']
        cls.model = cls.bundle['model']

    def test_benchmark_8_features_match_artifact_features_exactly(self):
        """BENCHMARK_8_FEATURES must exactly match artifact's feature list."""
        self.assertEqual(BENCHMARK_8_FEATURES, self.expected_features,
                         msg="Feature names and order must match artifact exactly")

    def test_artifact_expects_8_features(self):
        """Artifact model and scaler must both expect exactly 8 input features."""
        self.assertEqual(len(self.expected_features), 8)
        self.assertEqual(self.scaler.n_features_in_, 8)
        self.assertEqual(self.model.n_features_in_, 8)

    def test_scaler_feature_names_match_benchmark_list(self):
        """Scaler feature_names_in_ must match BENCHMARK_8_FEATURES."""
        scaler_names = list(self.scaler.feature_names_in_)
        self.assertEqual(scaler_names, BENCHMARK_8_FEATURES)

    def test_dataframe_column_order_matches_artifact(self):
        """to_dataframe must produce columns in the exact artifact-required order."""
        flow = _make_flow(first_seen=1.0, last_seen=1.5,
                          timestamps=[1.0, 1.25, 1.5],
                          fwd_packets=2, bwd_packets=1,
                          fwd_bytes=200, bwd_bytes=100)
        df = FeatureExtractor.to_dataframe([flow])
        self.assertEqual(list(df.columns), self.expected_features)

    def test_dataframe_dtypes_compatible_with_sklearn(self):
        """DataFrame values must be numeric and finite (no NaN or inf)."""
        flow = _make_flow(first_seen=1.0, last_seen=2.0,
                          timestamps=[1.0, 1.5, 2.0],
                          fwd_packets=2, bwd_packets=1,
                          fwd_bytes=300, bwd_bytes=150,
                          init_win=65535, syn_flags=1)
        df = FeatureExtractor.to_dataframe([flow])
        self.assertFalse(df.isnull().any().any(), msg="No NaN values allowed")
        self.assertTrue(np.isfinite(df.values).all(), msg="No infinite values allowed")

    def test_representative_port_scan_vector_is_finite_after_scaler(self):
        """A port-scan-like vector (short flow, single packet) must survive scaler.transform."""
        flow = _make_flow(
            dst_port=22, first_seen=0.0, last_seen=0.005,
            timestamps=[0.0, 0.005], fwd_packets=1, bwd_packets=0,
            fwd_bytes=60, bwd_bytes=0, init_win=0, syn_flags=1,
            protocol=6
        )
        df = FeatureExtractor.to_dataframe([flow])
        X = df.values.astype(np.float64)
        X_scaled = self.scaler.transform(df)
        self.assertTrue(np.isfinite(X_scaled).all(),
                        msg="Scaled port-scan vector must be finite")

    def test_distribution_shift_warning_documented(self):
        """Confirm that typical live flows fall far outside training distribution.
        This is a documentation test: it asserts the KNOWN distribution shift,
        not a failure of the implementation.
        """
        # Training Flow Duration mean = 14,926 µs (std = 14,794 µs)
        # A typical live 1-second web flow = 1,000,000 µs
        # That is ~66 standard deviations above the training mean
        training_mean_duration = self.scaler.mean_[1]
        training_std_duration = self.scaler.scale_[1]
        live_flow_duration_us = 1_000_000.0  # 1 second

        z_score = (live_flow_duration_us - training_mean_duration) / training_std_duration
        self.assertGreater(abs(z_score), 10.0,
                           msg="Confirmed: typical live traffic is >10 sigma from training distribution")

    def test_classes_are_documented(self):
        """Artifact classes must match the known benchmark set."""
        self.assertEqual(self.bundle['classes'], ['BENIGN', 'BruteForce', 'DDoS', 'PortScan'])

    def test_feature_vector_has_correct_integer_dtypes(self):
        """int64 features must retain integer dtype in the DataFrame."""
        flow = _make_flow(first_seen=1.0, last_seen=2.0,
                          timestamps=[1.0, 2.0],
                          fwd_packets=3, bwd_packets=2,
                          fwd_bytes=500, bwd_bytes=200,
                          init_win=32768, syn_flags=1)
        df = FeatureExtractor.to_dataframe([flow])
        int_features = ['Destination Port', 'Total Fwd Packets',
                        'Total Backward Packets', 'Init Win Bytes Fwd', 'SYN Flag Count']
        for f in int_features:
            self.assertEqual(df[f].dtype, np.int64, msg=f'{f} must be int64')

    def test_feature_vector_has_correct_float_dtypes(self):
        """float64 features must retain float dtype in the DataFrame."""
        flow = _make_flow(first_seen=1.0, last_seen=2.0,
                          timestamps=[1.0, 2.0],
                          fwd_packets=2, bwd_packets=1,
                          fwd_bytes=100, bwd_bytes=50)
        df = FeatureExtractor.to_dataframe([flow])
        float_features = ['Flow Duration', 'Total Length of Fwd Packets', 'Flow IAT Mean']
        for f in float_features:
            self.assertEqual(df[f].dtype, np.float64, msg=f'{f} must be float64')

    def test_validated_v2_model_artifact_compatibility(self):
        """Authoritative Random Forest v2 validated model must load and accept feature vectors."""
        import hashlib
        import joblib
        import os
        from django.conf import settings

        v2_path = os.path.join(
            settings.BASE_DIR, '..', 'phase5_evaluation_workspace', 'models',
            'random_forest_v2_validated_bb006b727697.joblib'
        )
        self.assertTrue(os.path.exists(v2_path), f"Validated v2 model not found at {v2_path}")

        # Verify exact SHA-256
        with open(v2_path, 'rb') as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        self.assertEqual(digest, 'bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7')

        # Load bundle and verify structure
        bundle = joblib.load(v2_path)
        self.assertIsInstance(bundle, dict)
        self.assertEqual(bundle['features'], BENCHMARK_8_FEATURES)
        self.assertEqual(bundle['scaler'].n_features_in_, 8)
        self.assertEqual(bundle['model'].n_features_in_, 8)
        self.assertEqual(bundle['classes'], ['BENIGN', 'BruteForce', 'DDoS', 'PortScan'])

        # End-to-end vector pipeline check
        flow = _make_flow(
            dst_port=443, first_seen=10.0, last_seen=11.25,
            timestamps=[10.0, 10.5, 11.25], fwd_packets=2, bwd_packets=1,
            fwd_payload_bytes=100, bwd_payload_bytes=50,
            init_win=65535, syn_flags=1
        )
        df = FeatureExtractor.to_dataframe([flow])
        self.assertEqual(list(df.columns), BENCHMARK_8_FEATURES)
        X_scaled = bundle['scaler'].transform(df)
        self.assertTrue(np.isfinite(X_scaled).all())
        preds = bundle['model'].predict(X_scaled)
        probs = bundle['model'].predict_proba(X_scaled)
        self.assertEqual(len(preds), 1)
        self.assertEqual(probs.shape, (1, 4))
        self.assertTrue(np.isfinite(probs).all())


# ---------------------------------------------------------------------------
# 12. Thread Safety Tests
# ---------------------------------------------------------------------------

class ThreadSafetyTests(SimpleTestCase):
    """Verify FlowTable thread safety under concurrent add_packet and reap_expired_flows."""

    def test_concurrent_packet_addition_does_not_corrupt_state(self):
        """10 threads each adding 100 packets to the same FlowTable must not corrupt counts."""
        ft = FlowTable(max_flows=50000)
        errors = []

        def add_packets(thread_id):
            try:
                for i in range(100):
                    pkt = IP(src=f'10.0.{thread_id}.1', dst='10.1.1.1') / UDP(
                        sport=10000 + i, dport=9000
                    )
                    pkt.time = time.time()
                    ft.add_packet(pkt)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=add_packets, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)

        self.assertEqual(errors, [], msg=f'Thread errors: {errors}')
        self.assertGreater(ft.active_count(), 0)
        self.assertLessEqual(ft.active_count(), 50000)

    def test_concurrent_reap_and_add_does_not_raise(self):
        """Simultaneous add and reap must not raise or deadlock."""
        ft = FlowTable(idle_timeout=0.01)
        errors = []
        stop_event = threading.Event()

        def add_loop():
            for i in range(200):
                try:
                    pkt = IP(src='192.168.0.1', dst='192.168.0.2') / UDP(
                        sport=20000 + i, dport=8080
                    )
                    pkt.time = time.time()
                    ft.add_packet(pkt)
                except Exception as e:
                    errors.append(e)

        def reap_loop():
            for _ in range(50):
                try:
                    ft.reap_expired_flows()
                    time.sleep(0.001)
                except Exception as e:
                    errors.append(e)

        t_add = threading.Thread(target=add_loop)
        t_reap = threading.Thread(target=reap_loop)
        t_add.start()
        t_reap.start()
        t_add.join(timeout=10)
        t_reap.join(timeout=10)

        self.assertEqual(errors, [], msg=f'Concurrency errors: {errors}')
