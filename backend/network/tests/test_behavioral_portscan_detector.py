"""
Comprehensive tests (A-L) for the Behavioral TCP SYN PortScan Detector,
LiveCaptureCoordinator integration, BehavioralPortScanAlert persistence/API,
and strict separation from the pinned Random Forest v2 ML pipeline.
"""

import threading
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient
from scapy.layers.inet import IP, TCP

from accounts.models import UserRole
from detection.models import LiveDetection
from network.capture.behavioral_portscan_detector import (
    BehavioralPortScanDetector,
    PORTSCAN_CATEGORY,
    PORTSCAN_PROVENANCE,
)
from network.capture.packet_capture import PacketCaptureEngine
from network.live_capture_coordinator import LiveCaptureCoordinator
from network.models import BehavioralPortScanAlert, CaptureSource

User = get_user_model()


class FakeClock:
    def __init__(self, initial: float = 1000.0):
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _syn_pkt(src: str, dst: str, dport: int, sport: int = 50000, flags: str = "S") -> IP:
    return IP(bytes(IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, window=1024)))


class BehavioralPortScanDetectorUnitTests(TestCase):
    def test_a_positive_nmap_syn_scan_10_ports(self):
        clock = FakeClock()
        det = BehavioralPortScanDetector(window_seconds=10.0, threshold=8, clock=clock)
        ports = [22, 80, 135, 139, 443, 445, 3389, 5985, 8000, 8080]
        events = []
        for idx, p in enumerate(ports):
            clock.advance(0.1)
            ev = det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", p, sport=50000 + idx))
            if ev is not None:
                events.append(ev)

        self.assertEqual(len(events), 1)
        ev = events[0]
        self.assertEqual(ev.provenance, PORTSCAN_PROVENANCE)
        self.assertEqual(ev.category, PORTSCAN_CATEGORY)
        self.assertEqual(ev.source_ip, "192.168.1.159")
        self.assertEqual(ev.destination_ip, "192.168.1.139")
        self.assertEqual(ev.distinct_port_count, 8)
        self.assertEqual(len(det.drain_pending_events()), 1)

    def test_b_mixed_nmap_responses_exclude_synack_and_rst(self):
        clock = FakeClock()
        det = BehavioralPortScanDetector(window_seconds=10.0, threshold=8, clock=clock)
        # 5 filtered ports (SYN only) + 2 open ports (SYN, SYN-ACK, RST) = only 7 distinct initial SYNs
        for p in (22, 80, 443, 3389, 5985):
            self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", p, flags="S")))
        for p in (135, 139):
            self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", p, flags="S")))
            self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.139", "192.168.1.159", p, sport=p, flags="SA")))
            self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", p, flags="R")))
            self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", p, flags="A")))

        self.assertEqual(det.get_metrics()["alerts_emitted"], 0)
        # 8th distinct initial SYN triggers alert
        ev = det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", 445, flags="S"))
        self.assertIsNotNone(ev)
        self.assertEqual(ev.distinct_port_count, 8)

    def test_c_retransmissions_to_same_port_count_once(self):
        clock = FakeClock()
        det = BehavioralPortScanDetector(window_seconds=10.0, threshold=8, clock=clock)
        for _ in range(20):
            clock.advance(0.1)
            self.assertIsNone(det.observe_packet(_syn_pkt("10.0.0.5", "10.0.0.10", 443)))
        self.assertEqual(det.get_metrics()["alerts_emitted"], 0)

    def test_d_negative_ordinary_browsing(self):
        clock = FakeClock()
        det = BehavioralPortScanDetector(window_seconds=10.0, threshold=8, clock=clock)
        for i in range(15):
            clock.advance(0.2)
            self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.139", "93.184.216.34", 443 if i % 2 == 0 else 80, sport=51000 + i)))
        self.assertEqual(det.get_metrics()["alerts_emitted"], 0)

    def test_e_sliding_window_expiration(self):
        clock = FakeClock()
        det = BehavioralPortScanDetector(window_seconds=10.0, threshold=8, clock=clock)
        for idx, p in enumerate([21, 22, 23, 25, 80, 110, 135]):
            clock.advance(1.5)
            self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", p)))
        # Advance beyond 10s so early ports expire before 8th arrives
        clock.advance(5.0)
        self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", 443)))
        self.assertEqual(det.get_metrics()["alerts_emitted"], 0)

    def test_f_source_isolation(self):
        clock = FakeClock()
        det = BehavioralPortScanDetector(window_seconds=10.0, threshold=8, clock=clock)
        for p in (22, 80, 135, 139):
            self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.10", "192.168.1.139", p)))
        for p in (443, 445, 3389, 8080):
            self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.11", "192.168.1.139", p)))
        self.assertEqual(det.get_metrics()["alerts_emitted"], 0)

    def test_g_target_isolation(self):
        clock = FakeClock()
        det = BehavioralPortScanDetector(window_seconds=10.0, threshold=8, clock=clock)
        for p in (22, 80, 135, 139):
            self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", p)))
        for p in (443, 445, 3389, 8080):
            self.assertIsNone(det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.140", p)))
        self.assertEqual(det.get_metrics()["alerts_emitted"], 0)

    def test_h_deduplication_during_continuing_scan(self):
        clock = FakeClock()
        det = BehavioralPortScanDetector(window_seconds=10.0, threshold=8, clock=clock)
        emitted = 0
        for p in range(100, 125):
            clock.advance(0.05)
            if det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", p)) is not None:
                emitted += 1
        self.assertEqual(emitted, 1)

    def test_i_recovery_after_window_expiry_triggers_new_alert(self):
        clock = FakeClock()
        det = BehavioralPortScanDetector(window_seconds=10.0, threshold=8, clock=clock)
        for p in range(1, 11):
            det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", p))
        self.assertEqual(det.get_metrics()["alerts_emitted"], 1)

        # Advance past window so all previous ports expire
        clock.advance(11.0)
        for p in range(200, 210):
            det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", p))
        self.assertEqual(det.get_metrics()["alerts_emitted"], 2)

    def test_j_concurrency_safety_no_duplicate_alerts(self):
        clock = FakeClock()
        det = BehavioralPortScanDetector(window_seconds=10.0, threshold=8, clock=clock)
        results = []
        lock = threading.Lock()

        def worker(port_list):
            for p in port_list:
                ev = det.observe_packet(_syn_pkt("192.168.1.159", "192.168.1.139", p))
                if ev is not None:
                    with lock:
                        results.append(ev)

        threads = [
            threading.Thread(target=worker, args=(range(1, 15),)),
            threading.Thread(target=worker, args=(range(15, 30),)),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(results), 1)
        self.assertEqual(det.get_metrics()["alerts_emitted"], 1)


class BehavioralPortScanIntegrationAndMLSeparationTests(TransactionTestCase):
    def setUp(self):
        LiveCaptureCoordinator.clear_active_coordinator()
        self.inv = User.objects.create_user(username="beh_inv", password="Password123!", email="beh_inv@local")
        self.inv.profile.role = UserRole.INVESTIGATOR
        self.inv.profile.save()
        self.std = User.objects.create_user(username="beh_std", password="Password123!", email="beh_std@local")
        self.std.profile.role = UserRole.STANDARD_USER
        self.std.profile.save()
        self.inv_client = APIClient(); self.inv_client.force_authenticate(user=self.inv)
        self.std_client = APIClient(); self.std_client.force_authenticate(user=self.std)

    def tearDown(self):
        coord = LiveCaptureCoordinator.get_active_coordinator()
        if coord is not None:
            try:
                coord.stop(shutdown_timeout=2.0)
            except Exception:
                pass
        LiveCaptureCoordinator.clear_active_coordinator()

    def test_k_packet_capture_engine_and_coordinator_integration_and_api(self):
        # 1. PacketCaptureEngine callback feeds behavioral detector without DB writes
        det = BehavioralPortScanDetector(window_seconds=10.0, threshold=8)
        engine = PacketCaptureEngine()
        engine.portscan_detector = det
        for p in [22, 80, 135, 139, 443, 445, 3389, 5985, 8000, 8080]:
            engine._packet_callback(_syn_pkt("192.168.1.159", "192.168.1.139", p))
        self.assertEqual(det.get_metrics()["alerts_emitted"], 1)

        # 2. Full synthetic_lab LiveCaptureCoordinator integration + shutdown cleanup + API
        with override_settings(ML_INFERENCE_ENABLED=True, ML_LIVE_MODE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False):
            coord = LiveCaptureCoordinator(capture_source=CaptureSource.SYNTHETIC_LAB, interface="synthetic-test")
            coord.start()
            pkts = [_syn_pkt("192.168.1.159", "192.168.1.139", p, sport=51000 + p) for p in [22, 80, 135, 139, 443, 445, 3389, 5985, 8000, 8080]]
            coord.inject_synthetic_packets(pkts)
            snap = coord.stop(shutdown_timeout=5.0)

        self.assertEqual(snap["behavioral_portscan_alerts"], 1)
        self.assertEqual(coord.portscan_detector.get_metrics()["active_pairs"], 0)  # reset on shutdown

        alerts = list(BehavioralPortScanAlert.objects.all())
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].provenance, PORTSCAN_PROVENANCE)
        self.assertEqual(alerts[0].category, PORTSCAN_CATEGORY)
        self.assertEqual(alerts[0].distinct_port_count, 8)

        # API & RBAC verification
        url = reverse("network-behavioral-alerts")
        self.assertEqual(self.std_client.get(url).status_code, status.HTTP_403_FORBIDDEN)
        resp = self.inv_client.get(url)
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        data = resp.json()
        self.assertEqual(data["provenance"], PORTSCAN_PROVENANCE)
        self.assertEqual(data["total_count"], 1)
        self.assertEqual(data["results"][0]["source_ip"], "192.168.1.159")

        # L. ML separation: 0-payload Nmap SYN flows remain BENIGN in RF v2 -> 0 LiveDetection rows
        self.assertEqual(LiveDetection.objects.count(), 0)
        self.assertEqual(snap["benign_skipped"], 10)
        self.assertEqual(snap["detections_persisted"], 0)
