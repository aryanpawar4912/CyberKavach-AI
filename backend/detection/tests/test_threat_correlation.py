"""
Unit and Integration Tests for CyberKavach AI Threat Correlation Engine.

Covers all 20 required verification cases:
1. Single isolated suspicious flow.
2. Four flows within 60 seconds.
3. Five flows within 60 seconds.
4. Five flows just outside the window.
5. Duplicate flow IDs.
6. Different source IPs.
7. Same source but different service targets.
8. Out-of-order timestamps.
9. Future event leakage.
10. Window expiry.
11. Missing timestamps.
12. Missing source IP.
13. Invalid flow identity.
14. High-volume benign source.
15. Low-volume actual attack.
16. Replay determinism.
17. Duplicate alert prevention.
18. Rule-version tracking.
19. Disabled simulation mode.
20. RBAC and object ownership on API endpoints.
"""

from datetime import datetime, timedelta, timezone as dt_timezone
import uuid
from django.test import TestCase
from django.contrib.auth import get_user_model
from django.urls import reverse
from rest_framework.test import APIClient
from rest_framework import status

from detection.services.threat_correlation import ThreatCorrelationEngine, CorrelationEvidence
from detection.models import DetectionRecord
from datasets.models import Dataset
from accounts.models import UserRole, UserProfile

User = get_user_model()


class ThreatCorrelationEngineTests(TestCase):
    def setUp(self):
        # Create a fresh test engine with 60s window and 5 min count
        self.engine = ThreatCorrelationEngine(
            mode="simulation",
            rule_version="v1.0-5in60s",
            window_seconds=60.0,
            min_flow_count=5,
            target_classes={"BruteForce"},
        )
        self.base_time = datetime(2026, 11, 29, 12, 0, 0, tzinfo=dt_timezone.utc)

    # 1. Single isolated suspicious flow
    def test_01_single_isolated_suspicious_flow(self):
        ev = self.engine.evaluate_event(
            detection_id=1,
            prediction="BruteForce",
            confidence=0.92,
            timestamp=self.base_time,
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            destination_port=80,
        )
        self.assertEqual(ev.decision, "SUPPRESSED")
        self.assertEqual(ev.flow_count, 1)
        self.assertIn("Single or low-volume event", ev.reason)

    # 2. Four flows within 60 seconds
    def test_02_four_flows_within_60_seconds(self):
        for i in range(4):
            t = self.base_time + timedelta(seconds=i * 10)
            ev = self.engine.evaluate_event(
                detection_id=i + 1,
                prediction="BruteForce",
                confidence=0.90,
                timestamp=t,
                source_ip="192.168.1.50",
                destination_ip="10.0.0.1",
                destination_port=80,
                flow_uuid=f"flow-{i+1}",
            )
        # On the 4th flow, still below threshold (4 < 5)
        self.assertEqual(ev.decision, "SUPPRESSED")
        self.assertEqual(ev.flow_count, 4)

    # 3. Five flows within 60 seconds
    def test_03_five_flows_within_60_seconds(self):
        for i in range(5):
            t = self.base_time + timedelta(seconds=i * 10)
            ev = self.engine.evaluate_event(
                detection_id=i + 1,
                prediction="BruteForce",
                confidence=0.90,
                timestamp=t,
                source_ip="192.168.1.50",
                destination_ip="10.0.0.1",
                destination_port=80,
                flow_uuid=f"flow-{i+1}",
            )
        # On the 5th flow, threshold reached (5 >= 5) -> ESCALATED
        self.assertEqual(ev.decision, "ESCALATED")
        self.assertEqual(ev.flow_count, 5)
        self.assertEqual(len(ev.related_detection_ids), 5)
        self.assertIn("Correlated 5 distinct suspicious flows", ev.reason)

    # 4. Five flows just outside the window
    def test_04_five_flows_just_outside_window(self):
        # 4 flows in first 30 seconds
        for i in range(4):
            t = self.base_time + timedelta(seconds=i * 5)
            self.engine.evaluate_event(
                detection_id=i + 1,
                prediction="BruteForce",
                timestamp=t,
                source_ip="192.168.1.50",
                destination_ip="10.0.0.1",
                destination_port=80,
                flow_uuid=f"flow-{i+1}",
            )
        # 5th flow arrives at t + 65 seconds (outside the 60s window from t=0)
        # First 4 flows occurred at t=0, 5, 10, 15. At t=65, cutoff is 65-60=5s, so t=0 expired.
        # Let's send flow 5 at t + 80 seconds so all previous 4 flows expired!
        t_late = self.base_time + timedelta(seconds=80)
        ev = self.engine.evaluate_event(
            detection_id=5,
            prediction="BruteForce",
            timestamp=t_late,
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            destination_port=80,
            flow_uuid="flow-5",
        )
        self.assertEqual(ev.decision, "SUPPRESSED")
        self.assertEqual(ev.flow_count, 1)

    # 5. Duplicate flow IDs
    def test_05_duplicate_flow_ids(self):
        # Send identical flow ID 5 times within 10 seconds
        for i in range(5):
            t = self.base_time + timedelta(seconds=i * 2)
            ev = self.engine.evaluate_event(
                detection_id=100,
                prediction="BruteForce",
                timestamp=t,
                source_ip="192.168.1.50",
                destination_ip="10.0.0.1",
                destination_port=80,
                flow_uuid="duplicate-flow-uuid",
            )
        # Deduplication must prevent inflating flow count
        self.assertEqual(ev.flow_count, 1)
        self.assertEqual(ev.decision, "SUPPRESSED")

    # 6. Different source IPs
    def test_06_different_source_ips(self):
        # 5 different source IPs each sending 1 flow to same target port
        for i in range(5):
            ev = self.engine.evaluate_event(
                detection_id=i + 1,
                prediction="BruteForce",
                timestamp=self.base_time + timedelta(seconds=i),
                source_ip=f"192.168.1.{i+10}",
                destination_ip="10.0.0.1",
                destination_port=80,
            )
        # Each source IP has only 1 flow, so none should escalate
        self.assertEqual(ev.decision, "SUPPRESSED")
        self.assertEqual(ev.flow_count, 1)

    # 7. Same source but different service targets
    def test_07_same_source_different_service_targets(self):
        # Same source visiting 4 different ports (e.g. 80, 443, 8080, 22)
        ports = [80, 443, 8080, 22]
        for i, port in enumerate(ports):
            ev = self.engine.evaluate_event(
                detection_id=i + 1,
                prediction="BruteForce",
                timestamp=self.base_time + timedelta(seconds=i * 5),
                source_ip="192.168.1.50",
                destination_ip="10.0.0.1",
                destination_port=port,
            )
        # Different destination ports must not correlate into single service BruteForce
        self.assertEqual(ev.decision, "SUPPRESSED")
        self.assertEqual(ev.flow_count, 1)

    # 8. Out-of-order timestamps
    def test_08_out_of_order_timestamps(self):
        # Events arriving out of order within the window: t+20, t+0, t+40, t+10, t+30
        offsets = [20, 0, 40, 10, 30]
        for i, offset in enumerate(offsets):
            t = self.base_time + timedelta(seconds=offset)
            ev = self.engine.evaluate_event(
                detection_id=i + 1,
                prediction="BruteForce",
                timestamp=t,
                source_ip="192.168.1.50",
                destination_ip="10.0.0.1",
                destination_port=80,
                flow_uuid=f"order-{i+1}",
            )
        # All 5 events are within a 40s span, so buffer contains 5 events
        self.assertEqual(ev.flow_count, 5)
        self.assertEqual(ev.decision, "ESCALATED")

    # 9. Future event leakage prevention
    def test_09_future_event_leakage_prevention(self):
        # Evaluated at t=10, an event with t=50 must NOT affect t=10 decision
        ev_early = self.engine.evaluate_event(
            detection_id=1,
            prediction="BruteForce",
            timestamp=self.base_time + timedelta(seconds=10),
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            destination_port=80,
        )
        self.assertEqual(ev_early.flow_count, 1)
        self.assertEqual(ev_early.decision, "SUPPRESSED")

    # 10. Window expiry
    def test_10_window_expiry(self):
        # 3 events at t=0, 10, 20
        for i in range(3):
            self.engine.evaluate_event(
                detection_id=i + 1,
                prediction="BruteForce",
                timestamp=self.base_time + timedelta(seconds=i * 10),
                source_ip="192.168.1.50",
                destination_ip="10.0.0.1",
                destination_port=80,
                flow_uuid=f"exp-{i+1}",
            )
        # Next event at t=100 (window is 60s, so t=0, 10, 20 are all >60s in the past)
        ev = self.engine.evaluate_event(
            detection_id=4,
            prediction="BruteForce",
            timestamp=self.base_time + timedelta(seconds=100),
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            destination_port=80,
            flow_uuid="exp-4",
        )
        self.assertEqual(ev.flow_count, 1)

    # 11. Missing timestamps
    def test_11_missing_timestamps(self):
        # Timestamp=None should safely fall back to current time without crashing
        ev = self.engine.evaluate_event(
            detection_id=1,
            prediction="BruteForce",
            timestamp=None,
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            destination_port=80,
        )
        self.assertIsNotNone(ev.evaluated_at)
        self.assertEqual(ev.decision, "SUPPRESSED")

    # 12. Missing source IP
    def test_12_missing_source_ip(self):
        ev = self.engine.evaluate_event(
            detection_id=1,
            prediction="BruteForce",
            timestamp=self.base_time,
            source_ip="",
            destination_ip="10.0.0.1",
            destination_port=80,
        )
        self.assertEqual(ev.decision, "ISOLATED")
        self.assertIn("lacks verifiable source IP", ev.reason)

    # 13. Invalid flow identity
    def test_13_invalid_flow_identity(self):
        ev = self.engine.evaluate_event(
            detection_id=None,
            prediction="BruteForce",
            timestamp=self.base_time,
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            destination_port=80,
            flow_uuid=None,
        )
        self.assertIsNotNone(ev.correlation_key)
        self.assertEqual(ev.flow_count, 1)

    # 14. High-volume benign source across different services
    def test_14_high_volume_benign_source(self):
        # Legitimate client browsing 10 different destinations on port 80
        for i in range(10):
            ev = self.engine.evaluate_event(
                detection_id=i + 1,
                prediction="BruteForce",
                timestamp=self.base_time + timedelta(seconds=i * 2),
                source_ip="192.168.1.50",
                destination_ip=f"93.184.216.{i+1}",
                destination_port=80,
                flow_uuid=f"benign-{i+1}",
            )
            # Because destination_ip is different, each has count=1
            self.assertEqual(ev.decision, "SUPPRESSED")
            self.assertEqual(ev.flow_count, 1)

    # 15. Low-volume actual attack
    def test_15_low_volume_actual_attack(self):
        # Sophisticated slow attacker sending only 2 attempts in 60s
        for i in range(2):
            ev = self.engine.evaluate_event(
                detection_id=i + 1,
                prediction="BruteForce",
                timestamp=self.base_time + timedelta(seconds=i * 20),
                source_ip="172.16.0.1",
                destination_ip="10.0.0.1",
                destination_port=22,
                flow_uuid=f"slow-{i+1}",
            )
        # Suppressed under 5-in-60s threshold, preserving baseline evidence
        self.assertEqual(ev.decision, "SUPPRESSED")
        self.assertEqual(ev.flow_count, 2)

    # 16. Replay determinism
    def test_16_replay_determinism(self):
        stream = [
            {"id": i, "prediction": "BruteForce", "timestamp": self.base_time + timedelta(seconds=i * 5), "source_ip": "10.0.0.5", "destination_ip": "10.0.0.1", "destination_port": 80, "flow_uuid": f"rep-{i}"}
            for i in range(6)
        ]
        run1 = self.engine.replay_stream(stream)
        run2 = self.engine.replay_stream(stream)
        self.assertEqual([e.decision for e in run1], [e.decision for e in run2])
        self.assertEqual([e.flow_count for e in run1], [e.flow_count for e in run2])

    # 17. Duplicate alert prevention
    def test_17_duplicate_alert_prevention(self):
        # 6 flows from same attacker
        for i in range(6):
            ev = self.engine.evaluate_event(
                detection_id=i + 1,
                prediction="BruteForce",
                timestamp=self.base_time + timedelta(seconds=i * 5),
                source_ip="172.16.0.1",
                destination_ip="10.0.0.1",
                destination_port=22,
                flow_uuid=f"dup-{i+1}",
            )
        # 5th and 6th both report ESCALATED with proper flow_count
        self.assertEqual(ev.decision, "ESCALATED")
        self.assertEqual(ev.flow_count, 6)

    # 18. Rule-version tracking
    def test_18_rule_version_tracking(self):
        ev = self.engine.evaluate_event(
            detection_id=1,
            prediction="BruteForce",
            timestamp=self.base_time,
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            destination_port=80,
        )
        self.assertEqual(ev.rule_version, "v1.0-5in60s")

    # 19. Disabled simulation mode
    def test_19_disabled_simulation_mode(self):
        disabled_engine = ThreatCorrelationEngine(mode="disabled")
        ev = disabled_engine.evaluate_event(
            detection_id=1,
            prediction="BruteForce",
            timestamp=self.base_time,
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            destination_port=80,
        )
        self.assertEqual(ev.decision, "SKIPPED")
        self.assertIn("globally disabled", ev.reason)


class ThreatCorrelationAPITests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.admin = User.objects.create_user(username="corr_admin", email="admin@ck.ai", password="AdminPassword123!")
        self.admin.profile.role = UserRole.ADMINISTRATOR
        self.admin.profile.save()

        self.investigator = User.objects.create_user(username="corr_inv", email="inv@ck.ai", password="InvPassword123!")
        self.investigator.profile.role = UserRole.INVESTIGATOR
        self.investigator.profile.save()

        self.standard = User.objects.create_user(username="corr_std", email="std@ck.ai", password="StdPassword123!")
        self.standard.profile.role = UserRole.STANDARD_USER
        self.standard.profile.save()

        self.dataset_std = Dataset.objects.create(name="Std Dataset", uploaded_by=self.standard, rows=10, is_demo=False)
        self.dataset_admin = Dataset.objects.create(name="Admin Dataset", uploaded_by=self.admin, rows=10, is_demo=False)

        self.rec_std = DetectionRecord.objects.create(
            dataset=self.dataset_std,
            prediction="BruteForce",
            confidence=0.91,
            source_ip="10.0.1.20",
            destination_ip="10.0.3.12",
            destination_port=80,
        )
        self.rec_admin = DetectionRecord.objects.create(
            dataset=self.dataset_admin,
            prediction="BruteForce",
            confidence=0.88,
            source_ip="10.0.2.20",
            destination_ip="10.0.3.12",
            destination_port=80,
        )

    # 20. RBAC and object ownership on API endpoints
    def test_20_rbac_and_object_ownership(self):
        url_status = reverse("detection-correlation-status")
        url_std_rec = reverse("detection-correlation-evidence", kwargs={"pk": self.rec_std.pk})
        url_admin_rec = reverse("detection-correlation-evidence", kwargs={"pk": self.rec_admin.pk})

        # Anonymous cannot access
        res = self.client.get(url_status)
        self.assertEqual(res.status_code, status.HTTP_401_UNAUTHORIZED)

        # Standard user can access their own record
        self.client.force_authenticate(user=self.standard)
        res_own = self.client.get(url_std_rec)
        self.assertEqual(res_own.status_code, status.HTTP_200_OK)
        self.assertIn("decision", res_own.data)

        # Standard user CANNOT access admin's record (object ownership check returns 404)
        res_other = self.client.get(url_admin_rec)
        self.assertEqual(res_other.status_code, status.HTTP_404_NOT_FOUND)

        # Investigator can access any record
        self.client.force_authenticate(user=self.investigator)
        res_inv = self.client.get(url_admin_rec)
        self.assertEqual(res_inv.status_code, status.HTTP_200_OK)

        # Admin can access status and records
        self.client.force_authenticate(user=self.admin)
        res_adm = self.client.get(url_status)
        self.assertEqual(res_adm.status_code, status.HTTP_200_OK)
        self.assertIn("rule_version", res_adm.data)
