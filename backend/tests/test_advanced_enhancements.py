import io
import json
import os
import sqlite3
import tempfile
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient
from scapy.layers.inet import IP, TCP
from scapy.utils import wrpcap, wrpcapng

from accounts.models import UserProfile, UserRole
from alerts.models import SecurityAlert
from audit.backup_service import create_backup
from audit.models import AuditLog
from detection.models import LiveDetection, PredictedClass
from incidents.models import Incident
from network.models import BehavioralPortScanAlert, CaptureSession, PcapReplaySession
from network.pcap_replay_service import start_replay

User = get_user_model()


def _make_user(username, role):
    u = User.objects.create_user(username=username, email=f"{username}@ck.ai", password="Password123!")
    UserProfile.objects.update_or_create(user=u, defaults={"role": role})
    u.refresh_from_db()
    return u


def _build_syn_scan_packets(count=10):
    pkts = []
    base_ts = 1733600000.0
    for idx in range(count):
        pkt = IP(src="10.10.10.5", dst="10.10.10.99") / TCP(sport=40000 + idx, dport=20 + idx, flags="S")
        pkt.time = base_ts + idx * 0.1
        pkts.append(pkt)
    return pkts


class AuditCategoryFilterTests(TestCase):
    def setUp(self):
        self.admin = _make_user("aud_admin", UserRole.ADMINISTRATOR)
        AuditLog.objects.create(actor="aud_admin", action="User logged in", object_id="User-1", outcome="success")
        AuditLog.objects.create(actor="aud_admin", action="Created verified platform backup", object_id="cyberkavach_backup_20261208_010101", outcome="success")
        AuditLog.objects.create(actor="aud_admin", action="Deactivated user account 'x'", object_id="User-2", outcome="failure")
        self.client = APIClient()
        self.client.force_authenticate(user=self.admin)

    def test_category_filters_and_combined_outcome(self):
        auth_logs = self.client.get("/api/v1/audit/logs/?category=auth").json()
        self.assertEqual(len(auth_logs.get("results", auth_logs)), 1)

        bk_logs = self.client.get("/api/v1/audit/logs/?category=backups").json()
        self.assertEqual(len(bk_logs.get("results", bk_logs)), 1)

        gov_fail = self.client.get("/api/v1/audit/logs/?category=governance&outcome=failure").json()
        self.assertEqual(len(gov_fail.get("results", gov_fail)), 1)


class PcapReplayLabTests(TestCase):
    def setUp(self):
        self.inv1 = _make_user("replay_inv1", UserRole.INVESTIGATOR)
        self.inv2 = _make_user("replay_inv2", UserRole.INVESTIGATOR)
        self.std = _make_user("replay_std", UserRole.STANDARD_USER)
        self.client = APIClient()

    def test_standard_user_denied(self):
        self.client.force_authenticate(user=self.std)
        self.assertEqual(self.client.get("/api/v1/network/pcap-replay/sessions/").status_code, 403)

    def test_invalid_extension_and_malformed_capture_rejected(self):
        self.client.force_authenticate(user=self.inv1)
        bad_ext = SimpleUploadedFile("notes.txt", b"hello", content_type="text/plain")
        self.assertEqual(self.client.post("/api/v1/network/pcap-replay/upload/", {"file": bad_ext}).status_code, 400)

        malformed = SimpleUploadedFile("bad.pcap", b"NOT_A_VALID_PCAP_HEADER_1234567890", content_type="application/octet-stream")
        self.assertEqual(self.client.post("/api/v1/network/pcap-replay/upload/", {"file": malformed}).status_code, 400)

    def test_size_and_packet_limits_enforced(self):
        self.client.force_authenticate(user=self.inv1)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "scan.pcap"
            wrpcap(str(p), _build_syn_scan_packets(6))
            raw = p.read_bytes()

        with self.settings(PCAP_REPLAY_MAX_BYTES=50):
            f = SimpleUploadedFile("scan.pcap", raw)
            self.assertEqual(self.client.post("/api/v1/network/pcap-replay/upload/", {"file": f}).status_code, 400)

        with self.settings(PCAP_REPLAY_MAX_PACKETS=3):
            f = SimpleUploadedFile("scan.pcap", raw)
            self.assertEqual(self.client.post("/api/v1/network/pcap-replay/upload/", {"file": f}).status_code, 400)

    def test_valid_pcap_and_pcapng_replay_isolated_and_cleans_temp_file(self):
        self.client.force_authenticate(user=self.inv1)
        with tempfile.TemporaryDirectory() as tmp:
            pcap_path = Path(tmp) / "syn_scan.pcap"
            pcapng_path = Path(tmp) / "syn_scan.pcapng"
            pkts = _build_syn_scan_packets(10)
            wrpcap(str(pcap_path), pkts)
            wrpcapng(str(pcapng_path), pkts[:4])

            # 1. Upload PCAP
            up1 = self.client.post(
                "/api/v1/network/pcap-replay/upload/",
                {"file": SimpleUploadedFile("syn_scan.pcap", pcap_path.read_bytes())},
            )
            self.assertEqual(up1.status_code, 201)
            sid = up1.json()["session"]["session_id"]
            session_obj = PcapReplaySession.objects.get(session_id=sid)
            staged_path = Path(session_obj.temp_file_path)
            self.assertTrue(staged_path.is_file())

            # User isolation: inv2 cannot view or delete inv1's replay
            self.client.force_authenticate(user=self.inv2)
            self.assertEqual(self.client.get(f"/api/v1/network/pcap-replay/sessions/{sid}/").status_code, 404)

            # Run synchronous replay as inv1 and verify isolation
            live_before = LiveDetection.objects.count()
            beh_before = BehavioralPortScanAlert.objects.count()
            cap_before = CaptureSession.objects.count()

            finished = start_replay(session_obj, speed=0.0, synchronous=True)
            self.assertEqual(finished.status, "COMPLETED")
            self.assertEqual(finished.packets_processed, 10)
            self.assertEqual(finished.flows_generated, 10)
            self.assertEqual(finished.inference_success, 10)
            self.assertGreaterEqual(len(finished.behavioral_alerts), 1)
            self.assertFalse(staged_path.exists())  # temp file cleaned up

            # Production tables untouched!
            self.assertEqual(LiveDetection.objects.count(), live_before)
            self.assertEqual(BehavioralPortScanAlert.objects.count(), beh_before)
            self.assertEqual(CaptureSession.objects.count(), cap_before)

            # 2. Upload PCAPNG
            self.client.force_authenticate(user=self.inv1)
            up2 = self.client.post(
                "/api/v1/network/pcap-replay/upload/",
                {"file": SimpleUploadedFile("syn_scan.pcapng", pcapng_path.read_bytes())},
            )
            self.assertEqual(up2.status_code, 201)
            self.assertEqual(up2.json()["session"]["file_format"], "pcapng")
            self.client.delete(f"/api/v1/network/pcap-replay/sessions/{up2.json()['session']['session_id']}/")


class TimelineAndDossierTests(TestCase):
    def setUp(self):
        self.inv = _make_user("tl_inv", UserRole.INVESTIGATOR)
        self.std = _make_user("tl_std", UserRole.STANDARD_USER)
        self.alert = SecurityAlert.objects.create(
            severity="high",
            prediction="BruteForce",
            source_ip="192.168.50.10",
            model_name="Random Forest",
        )
        self.beh = BehavioralPortScanAlert.objects.create(
            source_ip="192.168.50.10",
            destination_ip="192.168.50.20",
            distinct_port_count=12,
            destination_ports=[22, 80, 443],
        )
        self.live_det = LiveDetection.objects.create(
            flow_uuid="11111111-1111-1111-1111-111111111111",
            predicted_class=PredictedClass.DDOS,
            predicted_class_probability=0.95,
            model_sha256="b" * 64,
            latency_ms=12.4,
        )
        self.incident = Incident.objects.create(
            title="SSH BruteForce & Scan <script>alert(1)</script>",
            description=f"Investigating Alert #{self.alert.id} from 192.168.50.10",
            severity="high",
            status="investigating",
            assigned_to="tl_inv",
            notes=[{"text": "Observed Alert #1 activity", "author": "tl_inv", "at": timezone.now().isoformat()}],
        )
        self.client = APIClient()

    def test_timeline_correlation_and_uncorrelated_separation(self):
        self.client.force_authenticate(user=self.std)
        self.assertEqual(self.client.get("/api/v1/alerts/timeline/").status_code, 403)

        self.client.force_authenticate(user=self.inv)
        resp = self.client.get("/api/v1/alerts/timeline/?source_ip=192.168.50.10")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["count"], 2)
        self.assertEqual(data["uncorrelated_count"], 0)  # filtered out when IP filter active

        all_resp = self.client.get("/api/v1/alerts/timeline/").json()
        self.assertGreaterEqual(all_resp["uncorrelated_count"], 2)  # LiveDetection + Incident

    def test_incident_dossier_json_html_escaping_and_audit(self):
        self.client.force_authenticate(user=self.std)
        self.assertEqual(self.client.get(f"/api/v1/incidents/{self.incident.id}/dossier/").status_code, 403)

        self.client.force_authenticate(user=self.inv)
        j_resp = self.client.get(f"/api/v1/incidents/{self.incident.id}/dossier/?export_format=json")
        self.assertEqual(j_resp.status_code, 200)
        dossier = json.loads(j_resp.content.decode("utf-8"))
        self.assertEqual(dossier["incident"]["case_id"], f"INC-{self.incident.id}")
        self.assertIn("192.168.50.10", dossier["observed_ips"]["source_ips"])
        self.assertEqual(len(dossier["observed_evidence"]["linked_alerts"]), 1)
        self.assertEqual(len(dossier["observed_evidence"]["linked_behavioral_alerts"]), 1)
        self.assertTrue(dossier["dossier_sha256"])

        h_resp = self.client.get(f"/api/v1/incidents/{self.incident.id}/dossier/?export_format=html")
        self.assertEqual(h_resp.status_code, 200)
        html_body = h_resp.content.decode("utf-8")
        self.assertNotIn("<script>alert(1)</script>", html_body)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_body)
        self.assertTrue(AuditLog.objects.filter(object_id=f"INC-{self.incident.id}", action__icontains="Exported case dossier").exists())


class BackupRetentionPruningTests(TestCase):
    def setUp(self):
        self.admin = _make_user("ret_admin", UserRole.ADMINISTRATOR)
        self.inv = _make_user("ret_inv", UserRole.INVESTIGATOR)
        self.client = APIClient()

    def test_retention_dry_run_pruning_and_unverified_preservation(self):
        self.client.force_authenticate(user=self.inv)
        self.assertEqual(self.client.get("/api/v1/admin/backups/retention/").status_code, 403)

        self.client.force_authenticate(user=self.admin)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "backups"
            src_db = Path(tmp).resolve() / "src.sqlite3"
            conn = sqlite3.connect(str(src_db))
            conn.execute("CREATE TABLE auth_user (id INTEGER PRIMARY KEY, username TEXT)")
            conn.execute("CREATE TABLE machine_learning_trainedmodel (id INTEGER PRIMARY KEY, model_name TEXT)")
            conn.execute("CREATE TABLE audit_auditlog (id INTEGER PRIMARY KEY, action TEXT)")
            conn.commit()
            conn.close()

            with self.settings(DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": str(src_db)}}), \
                 patch("audit.backup_views.get_default_backup_root", return_value=root), \
                 patch("audit.backup_service.get_default_backup_root", return_value=root):
                # Create 2 verified backups with distinct timestamps
                b1 = create_backup(output_dir=root, include_artifacts=False)
                b1_dir = Path(b1["backup_dir"])
                old_dir = root / "cyberkavach_backup_20250101_000000"
                b1_dir.rename(old_dir)

                b2 = create_backup(output_dir=root, include_artifacts=False)
                b2_dir = Path(b2["backup_dir"])
                new_dir = root / "cyberkavach_backup_20261208_120000"
                if b2_dir != new_dir:
                    b2_dir.rename(new_dir)

                # Create 1 unverified corrupt backup
                corrupt_dir = root / "cyberkavach_backup_20240101_000000"
                corrupt_dir.mkdir(parents=True, exist_ok=True)
                (corrupt_dir / "manifest.json").write_text("{bad json", encoding="utf-8")

                # Update policy: keep=1, min_age=0h
                upd = self.client.patch(
                    "/api/v1/admin/backups/retention/",
                    {"enabled": True, "keep_count": 1, "min_age_hours": 0},
                    format="json",
                )
                self.assertEqual(upd.status_code, 200)
                self.assertEqual(upd.json()["verified_count"], 2)
                self.assertEqual(upd.json()["unverified_count"], 1)
                self.assertEqual([d["backup_id"] for d in upd.json()["predicted_deletions"]], ["cyberkavach_backup_20250101_000000"])

                # Dry run must not delete
                dry = self.client.post("/api/v1/admin/backups/retention/prune/", {"dry_run": True}, format="json")
                self.assertEqual(dry.status_code, 200)
                self.assertTrue(old_dir.is_dir())
                self.assertTrue(corrupt_dir.is_dir())

                # Confirmed prune deletes only old_dir, keeps new_dir and corrupt_dir
                pruned = self.client.post(
                    "/api/v1/admin/backups/retention/prune/",
                    {"dry_run": False, "confirm_prune": True},
                    format="json",
                )
                self.assertEqual(pruned.status_code, 200)
                self.assertEqual(pruned.json()["deleted_count"], 1)
                self.assertFalse(old_dir.exists())
                self.assertTrue(new_dir.is_dir())
                self.assertTrue(corrupt_dir.is_dir())
                self.assertTrue(AuditLog.objects.filter(object_id="cyberkavach_backup_20250101_000000").exists())
