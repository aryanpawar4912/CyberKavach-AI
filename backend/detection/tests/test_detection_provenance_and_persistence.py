"""
Unit and Integration Tests for Detection Record Source Provenance,
Correlation Evidence Persistence, and Multi-Tenant Identity Safety (Phase 0.9).

Covers all 20 required verification cases:
1. Dataset-batch provenance.
2. Flow-replay provenance.
3. Live-capture provenance.
4. Unknown provenance (legacy default).
5. Exact model association and fingerprint.
6. Missing artifact fingerprint handling.
7. Evidence persistence to CorrelationEvidenceRecord.
8. Evidence retrieval after process/worker restart.
9. Tenant isolation (cross-tenant prevention).
10. Sensor isolation (cross-sensor prevention).
11. Missing tenant ID fail-closed policy.
12. Missing sensor ID safe default fallback.
13. Concurrent correlation events thread safety.
14. Duplicate flow identities deduplication.
15. In-memory state watermark eviction.
16. Persisted historical evidence auditability.
17. Standard User dataset ownership enforcement.
18. Investigator authorized access.
19. Administrator read-only governance access.
20. Unsupported or provisional evidence handling.
"""

import threading
import uuid
from datetime import datetime, timedelta, timezone as dt_timezone
from django.test import TestCase, override_settings
from django.contrib.auth import get_user_model
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from detection.models import (
    DetectionRecord,
    CorrelationEvidenceRecord,
    DetectionSourceType,
    ProvenanceStatus,
)
from detection.services.threat_correlation import (
    ThreatCorrelationEngine,
    CorrelationEvidence,
)
from datasets.models import Dataset
from machine_learning.models import TrainedModel
from accounts.models import UserRole, UserProfile

User = get_user_model()


class DetectionProvenanceAndPersistenceTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        # Users & Roles
        cls.admin_user = User.objects.create_user(
            username="admin_prov", email="admin_prov@cyberkavach.ai", password="AdminPassword123!"
        )
        cls.admin_user.profile.role = UserRole.ADMINISTRATOR
        cls.admin_user.profile.save()

        cls.investigator_user = User.objects.create_user(
            username="investigator_prov", email="investigator_prov@cyberkavach.ai", password="InvPassword123!"
        )
        cls.investigator_user.profile.role = UserRole.INVESTIGATOR
        cls.investigator_user.profile.save()

        cls.standard_user1 = User.objects.create_user(
            username="user1_prov", email="user1_prov@cyberkavach.ai", password="UserPassword123!"
        )
        cls.standard_user1.profile.role = UserRole.STANDARD_USER
        cls.standard_user1.profile.save()

        cls.standard_user2 = User.objects.create_user(
            username="user2_prov", email="user2_prov@cyberkavach.ai", password="UserPassword123!"
        )
        cls.standard_user2.profile.role = UserRole.STANDARD_USER
        cls.standard_user2.profile.save()

        # Datasets
        cls.dataset1 = Dataset.objects.create(
            name="Batch_Telemetry_01",
            file="datasets/batch_01.csv",
            uploaded_by=cls.standard_user1,
            status="ready",
        )
        cls.dataset2 = Dataset.objects.create(
            name="Batch_Telemetry_02",
            file="datasets/batch_02.csv",
            uploaded_by=cls.standard_user2,
            status="ready",
        )

        # TrainedModel
        cls.trained_model = TrainedModel.objects.create(
            model_name="random_forest",
            dataset=cls.dataset1,
            artifact_path="trained_models/rf_benchmark.joblib",
            accuracy=0.992,
        )

    def setUp(self):
        self.client = APIClient()
        self.engine = ThreatCorrelationEngine(
            mode="simulation",
            rule_version="v1.0-5in60s",
            window_seconds=60.0,
            min_flow_count=5,
            target_classes={"BruteForce"},
        )
        self.base_time = datetime(2026, 11, 29, 12, 0, 0, tzinfo=dt_timezone.utc)

    # 1. Dataset-batch provenance
    def test_01_dataset_batch_provenance(self):
        rec = DetectionRecord.objects.create(
            dataset=self.dataset1,
            trained_model=self.trained_model,
            model_name="Random Forest",
            prediction="BruteForce",
            confidence=0.96,
            source_ip="192.168.1.100",
            destination_ip="10.0.0.5",
            destination_port=80,
            source_type=DetectionSourceType.DATASET_BATCH,
            provenance_status=ProvenanceStatus.VERIFIED,
            artifact_fingerprint="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(rec.source_type, "dataset_batch")
        self.assertEqual(rec.provenance_status, "verified")
        self.assertIsNotNone(rec.artifact_fingerprint)

    # 2. Flow-replay provenance
    def test_02_flow_replay_provenance(self):
        rec = DetectionRecord.objects.create(
            dataset=self.dataset1,
            prediction="DDoS",
            confidence=0.89,
            source_type=DetectionSourceType.FLOW_REPLAY,
            provenance_status=ProvenanceStatus.PROVISIONAL,
        )
        self.assertEqual(rec.source_type, "flow_replay")
        self.assertEqual(rec.provenance_status, "provisional")
        self.assertNotEqual(rec.source_type, "live_packet_capture")

    # 3. Live-capture provenance
    def test_03_live_capture_provenance(self):
        flow_id = str(uuid.uuid4())
        rec = DetectionRecord.objects.create(
            prediction="PortScan",
            confidence=0.98,
            source_ip="172.16.0.22",
            destination_ip="10.0.1.20",
            destination_port=443,
            protocol="TCP",
            flow_uuid=flow_id,
            sensor_id="sensor-edge-01",
            source_type=DetectionSourceType.LIVE_PACKET_CAPTURE,
            provenance_status=ProvenanceStatus.VERIFIED,
        )
        self.assertEqual(rec.source_type, "live_packet_capture")
        self.assertEqual(rec.provenance_status, "verified")
        self.assertEqual(rec.flow_uuid, flow_id)
        self.assertEqual(rec.sensor_id, "sensor-edge-01")

    # 4. Unknown provenance (legacy record default)
    def test_04_unknown_provenance(self):
        rec = DetectionRecord.objects.create(
            prediction="BENIGN",
        )
        self.assertEqual(rec.source_type, DetectionSourceType.UNVERIFIED)
        self.assertEqual(rec.provenance_status, ProvenanceStatus.UNVERIFIED)

    # 5. Exact model association and fingerprint
    def test_05_exact_model_association(self):
        fingerprint = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        rec = DetectionRecord.objects.create(
            trained_model=self.trained_model,
            model_name="random_forest",
            prediction="BruteForce",
            artifact_fingerprint=fingerprint,
        )
        self.assertEqual(rec.trained_model.id, self.trained_model.id)
        self.assertEqual(rec.artifact_fingerprint, fingerprint)

    # 6. Missing artifact fingerprint handling
    def test_06_missing_artifact_fingerprint(self):
        rec = DetectionRecord.objects.create(
            prediction="BruteForce",
            artifact_fingerprint=None,
        )
        self.assertIsNone(rec.artifact_fingerprint)
        self.assertEqual(rec.provenance_status, ProvenanceStatus.UNVERIFIED)

    # 7. Evidence persistence to CorrelationEvidenceRecord
    def test_07_evidence_persistence(self):
        rec = DetectionRecord.objects.create(
            dataset=self.dataset1,
            prediction="BruteForce",
            confidence=0.94,
            source_ip="10.0.1.50",
            destination_ip="10.0.3.10",
            destination_port=80,
            source_type=DetectionSourceType.LIVE_PACKET_CAPTURE,
            provenance_status=ProvenanceStatus.VERIFIED,
        )
        ev = self.engine.evaluate_event(
            detection_id=rec.id,
            prediction=rec.prediction,
            confidence=rec.confidence,
            timestamp=self.base_time,
            source_ip=rec.source_ip,
            destination_ip=rec.destination_ip,
            destination_port=rec.destination_port,
            persist=True,
        )
        self.assertEqual(ev.persistence_status, "persisted_in_database")
        db_record = CorrelationEvidenceRecord.objects.filter(detection_record=rec).first()
        self.assertIsNotNone(db_record)
        self.assertEqual(db_record.decision, "SUPPRESSED")
        self.assertEqual(db_record.flow_count, 1)
        self.assertEqual(db_record.correlation_key, ev.correlation_key)

    # 8. Evidence retrieval after process/worker restart
    def test_08_evidence_retrieval_after_process_restart(self):
        rec = DetectionRecord.objects.create(
            dataset=self.dataset1,
            prediction="BruteForce",
            confidence=0.91,
            source_ip="10.0.1.75",
            destination_ip="10.0.3.12",
            destination_port=443,
            source_type=DetectionSourceType.LIVE_PACKET_CAPTURE,
            provenance_status=ProvenanceStatus.VERIFIED,
        )
        # First engine evaluates and persists
        self.engine.evaluate_event(
            detection_id=rec.id,
            prediction=rec.prediction,
            confidence=rec.confidence,
            timestamp=self.base_time,
            source_ip=rec.source_ip,
            destination_ip=rec.destination_ip,
            destination_port=rec.destination_port,
            persist=True,
        )
        # Simulate worker restart by instantiating a completely empty engine and API client
        fresh_engine = ThreatCorrelationEngine()
        self.assertEqual(len(fresh_engine._buffers), 0)

        self.client.force_authenticate(user=self.investigator_user)
        url = reverse("detection-correlation-evidence", kwargs={"pk": rec.id})
        res = self.client.get(url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        data = res.json()
        self.assertEqual(data["persistence_status"], "persisted_in_database")
        self.assertEqual(data["decision"], "SUPPRESSED")
        self.assertEqual(data["detection_id"], rec.id)

    # 9. Tenant isolation (cross-tenant prevention)
    def test_09_tenant_isolation(self):
        key_tenant_a = self.engine.build_correlation_key(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            destination_port=80,
            tenant_id="tenant-alpha",
        )
        key_tenant_b = self.engine.build_correlation_key(
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            destination_port=80,
            tenant_id="tenant-beta",
        )
        self.assertNotEqual(key_tenant_a, key_tenant_b)
        self.assertIn("tenant-alpha", key_tenant_a)
        self.assertIn("tenant-beta", key_tenant_b)

        # 4 events for tenant alpha, 4 events for tenant beta -> neither reaches threshold 5!
        for i in range(4):
            t = self.base_time + timedelta(seconds=i * 5)
            self.engine.evaluate_event(
                detection_id=100 + i,
                prediction="BruteForce",
                timestamp=t,
                source_ip="192.168.1.50",
                destination_ip="10.0.0.1",
                destination_port=80,
                tenant_id="tenant-alpha",
            )
            self.engine.evaluate_event(
                detection_id=200 + i,
                prediction="BruteForce",
                timestamp=t,
                source_ip="192.168.1.50",
                destination_ip="10.0.0.1",
                destination_port=80,
                tenant_id="tenant-beta",
            )

        # Both remain SUPPRESSED (flow_count = 4)
        ev_a = self.engine.evaluate_event(
            detection_id=104,
            prediction="BruteForce",
            timestamp=self.base_time + timedelta(seconds=25),
            source_ip="192.168.1.50",
            destination_ip="10.0.0.1",
            destination_port=80,
            tenant_id="tenant-alpha",
        )
        # Flow 5 for tenant alpha alone escalates
        self.assertEqual(ev_a.decision, "ESCALATED")
        self.assertEqual(ev_a.flow_count, 5)

        # Tenant beta buffer still only has 4 flows!
        buf_b = self.engine._buffers[key_tenant_b]
        self.assertEqual(len(buf_b), 4)

    # 10. Sensor isolation (cross-sensor prevention)
    def test_10_sensor_isolation(self):
        key_s1 = self.engine.build_correlation_key(
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            destination_port=22,
            sensor_id="sensor-dmz-01",
        )
        key_s2 = self.engine.build_correlation_key(
            source_ip="10.0.0.5",
            destination_ip="10.0.0.1",
            destination_port=22,
            sensor_id="sensor-corp-02",
        )
        self.assertNotEqual(key_s1, key_s2)
        self.assertIn("sensor-dmz-01", key_s1)
        self.assertIn("sensor-corp-02", key_s2)

    # 11. Missing tenant ID fail-closed policy
    @override_settings(MULTI_TENANT_MODE=True)
    def test_11_missing_tenant_id_fail_closed(self):
        key = self.engine.build_correlation_key(
            source_ip="192.168.1.20",
            destination_ip="10.0.0.1",
            destination_port=80,
            tenant_id=None,
        )
        self.assertEqual(key, "ISOLATED_MISSING_TENANT")

        ev = self.engine.evaluate_event(
            detection_id=55,
            prediction="BruteForce",
            timestamp=self.base_time,
            source_ip="192.168.1.20",
            destination_ip="10.0.0.1",
            destination_port=80,
            tenant_id=None,
        )
        self.assertEqual(ev.decision, "ISOLATED")
        self.assertEqual(ev.correlation_key, "ISOLATED_MISSING_TENANT")
        self.assertIn("fails closed", ev.reason)

    # 12. Missing sensor ID safe default fallback
    def test_12_missing_sensor_id_default_fallback(self):
        key = self.engine.build_correlation_key(
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            destination_port=80,
            sensor_id=None,
            tenant_id="tenant-1",
        )
        self.assertIn("sensor-primary-lan", key)

    # 13. Concurrent correlation events thread safety
    def test_13_concurrent_correlation_events(self):
        threads = []
        errors = []

        def worker(idx):
            try:
                t = self.base_time + timedelta(seconds=idx * 0.1)
                self.engine.evaluate_event(
                    detection_id=1000 + idx,
                    prediction="BruteForce",
                    timestamp=t,
                    source_ip="192.168.200.1",
                    destination_ip="10.0.0.1",
                    destination_port=80,
                    flow_uuid=f"concurrent_flow_{idx}",
                )
            except Exception as e:
                errors.append(e)

        for i in range(20):
            t = threading.Thread(target=worker, args=(i,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

        self.assertEqual(len(errors), 0)
        key = self.engine.build_correlation_key("192.168.200.1", "10.0.0.1", 80)
        self.assertIn(key, self.engine._buffers)
        self.assertEqual(len(self.engine._buffers[key]), 20)

    # 14. Duplicate flow identities deduplication
    def test_14_duplicate_flow_identities(self):
        shared_uuid = "shared-duplicate-uuid-99"
        for i in range(5):
            ev = self.engine.evaluate_event(
                detection_id=99,
                prediction="BruteForce",
                timestamp=self.base_time + timedelta(seconds=i),
                source_ip="10.10.10.10",
                destination_ip="10.0.0.1",
                destination_port=80,
                flow_uuid=shared_uuid,
            )
        # Deduplication must ensure only 1 flow is counted
        self.assertEqual(ev.flow_count, 1)
        self.assertEqual(ev.decision, "SUPPRESSED")

    # 15. In-memory state watermark eviction
    def test_15_in_memory_state_eviction(self):
        # Event 1 at T=0
        self.engine.evaluate_event(
            detection_id=1,
            prediction="BruteForce",
            timestamp=self.base_time,
            source_ip="10.5.5.5",
            destination_ip="10.0.0.1",
            destination_port=80,
            flow_uuid="flow_1",
        )
        # Event 2 at T=70s (outside 60s window relative to T=70s)
        ev2 = self.engine.evaluate_event(
            detection_id=2,
            prediction="BruteForce",
            timestamp=self.base_time + timedelta(seconds=70),
            source_ip="10.5.5.5",
            destination_ip="10.0.0.1",
            destination_port=80,
            flow_uuid="flow_2",
        )
        # Event 1 must be evicted
        self.assertEqual(ev2.flow_count, 1)
        self.assertEqual(ev2.decision, "SUPPRESSED")

    # 16. Persisted historical evidence auditability
    def test_16_persisted_historical_evidence(self):
        rec = DetectionRecord.objects.create(
            prediction="BruteForce",
            source_ip="10.1.1.1",
            destination_ip="10.2.2.2",
            destination_port=22,
        )
        ev = self.engine.evaluate_event(
            detection_id=rec.id,
            prediction=rec.prediction,
            confidence=0.88,
            timestamp=self.base_time,
            source_ip=rec.source_ip,
            destination_ip=rec.destination_ip,
            destination_port=rec.destination_port,
            persist=True,
        )
        record = CorrelationEvidenceRecord.objects.get(detection_record=rec)
        d = record.to_dict()
        self.assertEqual(d["decision"], "SUPPRESSED")
        self.assertEqual(d["rule_version"], "v1.0-5in60s")
        self.assertEqual(d["window_seconds"], 60.0)
        self.assertEqual(d["persistence_status"], "persisted_in_database")

    # 17. Standard User dataset ownership enforcement
    def test_17_standard_user_ownership(self):
        # Record belonging to user1's dataset
        rec1 = DetectionRecord.objects.create(
            dataset=self.dataset1,
            prediction="BruteForce",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            destination_port=80,
        )
        # Record belonging to user2's dataset
        rec2 = DetectionRecord.objects.create(
            dataset=self.dataset2,
            prediction="BruteForce",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            destination_port=80,
        )

        self.client.force_authenticate(user=self.standard_user1)

        # Standard User 1 can view own record
        url1 = reverse("detection-correlation-evidence", kwargs={"pk": rec1.id})
        res1 = self.client.get(url1)
        self.assertEqual(res1.status_code, status.HTTP_200_OK)

        # Standard User 1 CANNOT view user 2's record
        url2 = reverse("detection-correlation-evidence", kwargs={"pk": rec2.id})
        res2 = self.client.get(url2)
        self.assertEqual(res2.status_code, status.HTTP_404_NOT_FOUND)

    # 18. Investigator authorized access
    def test_18_investigator_authorized_access(self):
        rec2 = DetectionRecord.objects.create(
            dataset=self.dataset2,
            prediction="BruteForce",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            destination_port=80,
        )
        self.client.force_authenticate(user=self.investigator_user)
        url = reverse("detection-correlation-evidence", kwargs={"pk": rec2.id})
        res = self.client.get(url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)

    # 19. Administrator read-only governance access
    def test_19_administrator_read_only_access(self):
        rec1 = DetectionRecord.objects.create(
            dataset=self.dataset1,
            prediction="BruteForce",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            destination_port=80,
        )
        self.client.force_authenticate(user=self.admin_user)
        url = reverse("detection-correlation-evidence", kwargs={"pk": rec1.id})
        res = self.client.get(url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)

        # Correlation status is also accessible
        status_url = reverse("detection-correlation-status")
        res_status = self.client.get(status_url)
        self.assertEqual(res_status.status_code, status.HTTP_200_OK)
        self.assertEqual(res_status.json()["mode"], "simulation")

    # 20. Unsupported or provisional evidence handling
    def test_20_unsupported_or_provisional_evidence(self):
        ev_benign = self.engine.evaluate_event(
            detection_id=999,
            prediction="BENIGN",
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            destination_port=80,
        )
        self.assertEqual(ev_benign.decision, "SKIPPED")
        self.assertIn("not governed by temporal correlation", ev_benign.reason)

        ev_unverified = self.engine.evaluate_event(
            detection_id=998,
            prediction="BruteForce",
            source_ip=None,
            destination_ip="10.0.0.2",
            destination_port=80,
        )
        self.assertEqual(ev_unverified.decision, "ISOLATED")
        self.assertEqual(ev_unverified.evidence_source, "unverified_telemetry")
        self.assertEqual(ev_unverified.provenance_status, "unverified")

    # 21. Synthetic lab injection provenance (Phase 1.0.1 Mode A)
    def test_21_synthetic_lab_injection_provenance(self):
        flow_id = str(uuid.uuid4())
        rec = DetectionRecord.objects.create(
            prediction="BruteForce",
            confidence=0.88,
            source_ip="192.168.1.185",
            destination_ip="10.0.0.10",
            destination_port=80,
            protocol="TCP",
            flow_uuid=flow_id,
            sensor_id="sensor-lab-synthetic-injector",
            source_type=DetectionSourceType.SYNTHETIC_LAB_INJECTION,
            provenance_status=ProvenanceStatus.PROVISIONAL,
        )
        self.assertEqual(rec.source_type, "synthetic_lab_injection")
        self.assertEqual(rec.provenance_status, "provisional")
        self.assertNotEqual(rec.source_type, "live_packet_capture")
        self.assertNotEqual(rec.provenance_status, "verified")

    # 22. Correlation evidence source synthetic injection serialization
    def test_22_correlation_evidence_source_synthetic_injection(self):
        rec = DetectionRecord.objects.create(
            prediction="BruteForce",
            confidence=0.88,
            source_ip="192.168.1.185",
            destination_ip="10.0.0.10",
            destination_port=80,
            source_type=DetectionSourceType.SYNTHETIC_LAB_INJECTION,
            provenance_status=ProvenanceStatus.PROVISIONAL,
        )
        evidence = CorrelationEvidenceRecord.objects.create(
            detection_record=rec,
            decision="ESCALATED",
            evidence_source=CorrelationEvidenceRecord.EvidenceSource.SYNTHETIC_LAB_INJECTION,
            flow_count=5,
            rule_window_seconds=60.0,
            rule_version="v1.0-5in60s",
            reason="Synthetic repeated TCP connection-flow test events",
        )
        self.client.force_authenticate(user=self.investigator_user)
        url = reverse("detection-correlation-evidence", kwargs={"pk": rec.id})
        res = self.client.get(url)
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        data = res.json()
        self.assertEqual(data["evidence_source"], "synthetic_lab_injection")
        self.assertEqual(data["provenance_status"], "provisional")
        self.assertIn("Synthetic repeated TCP", data["reason"])

    # 23. Provenance tripartite separation across modes
    def test_23_provenance_tripartite_separation(self):
        modes = [
            (DetectionSourceType.SYNTHETIC_LAB_INJECTION, ProvenanceStatus.PROVISIONAL),
            (DetectionSourceType.FLOW_REPLAY, ProvenanceStatus.PROVISIONAL),
            (DetectionSourceType.LIVE_PACKET_CAPTURE, ProvenanceStatus.VERIFIED),
        ]
        for src_type, expected_status in modes:
            rec = DetectionRecord.objects.create(
                prediction="BruteForce",
                source_type=src_type,
                provenance_status=expected_status,
            )
            self.assertEqual(rec.source_type, src_type)
            self.assertEqual(rec.provenance_status, expected_status)
