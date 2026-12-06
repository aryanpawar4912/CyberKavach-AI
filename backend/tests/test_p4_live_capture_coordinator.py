"""
Deterministic P4 Tests: Unified LiveCaptureCoordinator, Process/Session Ownership,
Npcap Permission/Device Failure Handling, Provenance Separation, REST Monitor API, and RBAC.
"""

import io
import json
import time
import uuid
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase, override_settings
from rest_framework.test import APIClient
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw

from detection.models import LiveDetection
from network.capture.packet_capture import (
    CapturePermissionError,
    InterfaceNotFoundError,
)
from network.live_capture_coordinator import (
    CoordinatorDeviceError,
    CoordinatorPermissionError,
    DuplicateCoordinatorError,
    LiveCaptureCoordinator,
    sanitize_client_error,
)
from network.models import CaptureLifecycleState, CaptureSession, CaptureSource

User = get_user_model()


class P4LiveCaptureCoordinatorTests(TestCase):
    def setUp(self):
        LiveCaptureCoordinator.clear_active_coordinator()

    def tearDown(self):
        coord = LiveCaptureCoordinator.get_active_coordinator()
        if coord is not None:
            try:
                coord.stop(shutdown_timeout=2.0)
            except Exception:
                pass
        LiveCaptureCoordinator.clear_active_coordinator()

    @override_settings(ML_INFERENCE_ENABLED=True, ML_LIVE_MODE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False)
    def test_synthetic_lab_lifecycle_idempotent_start_stop_and_e2e_inference(self):
        coord = LiveCaptureCoordinator(
            capture_source=CaptureSource.SYNTHETIC_LAB,
            interface="synthetic-lo",
            enable_live_worker=True,
            enable_shadow_worker=False,
        )
        snap1 = coord.start()
        self.assertEqual(snap1["status"], CaptureLifecycleState.RUNNING)
        self.assertEqual(snap1["capture_source"], CaptureSource.SYNTHETIC_LAB)
        self.assertTrue(snap1["running"])

        # Repeated start returns running state without duplicating worker
        worker_before = coord.live_worker
        snap2 = coord.start()
        self.assertEqual(snap2["session_id"], snap1["session_id"])
        self.assertIs(coord.live_worker, worker_before)

        # Inject synthetic TCP port-scan / SYN burst packets (with Raw payload stripped in-memory)
        pkts = [
            IP(src="10.10.0.5", dst="10.10.0.10") / TCP(sport=50000 + i, dport=22, flags="S", window=1024) / Raw(load=b"SECRET_PAYLOAD")
            for i in range(6)
        ]
        inj = coord.inject_synthetic_packets(pkts)
        self.assertEqual(inj["accepted"], 6)
        self.assertEqual(inj["rejected"], 0)
        self.assertEqual(len(coord.get_active_flows_metadata()), 6)

        # Graceful stop flushes flows, drains queue, and joins worker
        final_snap = coord.stop(shutdown_timeout=5.0)
        self.assertEqual(final_snap["status"], CaptureLifecycleState.STOPPED)
        self.assertFalse(final_snap["running"])
        self.assertEqual(final_snap["unprocessed_remaining"], 0)
        self.assertEqual(final_snap["flows_generated"], 6)

        # Repeated stop is a safe no-op
        repeat_stop = coord.stop(shutdown_timeout=2.0)
        self.assertEqual(repeat_stop["status"], CaptureLifecycleState.STOPPED)

        # Verify session persisted cleanly in DB
        sess = CaptureSession.objects.get(session_id=snap1["session_id"])
        self.assertEqual(sess.status, CaptureLifecycleState.STOPPED)
        self.assertFalse(sess.is_active)
        self.assertEqual(sess.capture_source, CaptureSource.SYNTHETIC_LAB)

    def test_native_permission_failure_sets_permission_required_no_synthetic_fallback(self):
        mock_engine_cls = MagicMock()
        mock_engine_cls.return_value.start.side_effect = CapturePermissionError(
            r"Permission denied on C:\Windows\System32\Npcap\driver"
        )

        coord = LiveCaptureCoordinator(
            capture_source=CaptureSource.NATIVE_NPCAP,
            interface="Loopback Pseudo-Interface 1",
            enable_live_worker=False,
            enable_shadow_worker=False,
            engine_cls=mock_engine_cls,
        )
        with self.assertRaises(CoordinatorPermissionError):
            coord.start()

        self.assertEqual(coord.status, CaptureLifecycleState.PERMISSION_REQUIRED)
        sess = CaptureSession.objects.get(session_id=coord._session_id)
        self.assertEqual(sess.status, CaptureLifecycleState.PERMISSION_REQUIRED)
        self.assertEqual(sess.capture_source, CaptureSource.NATIVE_NPCAP)
        self.assertFalse(sess.is_active)
        # Filesystem path must be sanitized out
        self.assertNotIn(r"C:\Windows\System32", sess.last_error)

    def test_device_unavailable_sets_device_unavailable(self):
        mock_engine_cls = MagicMock()
        mock_engine_cls.return_value.start.side_effect = InterfaceNotFoundError("No such interface 'eth99'")

        coord = LiveCaptureCoordinator(
            capture_source=CaptureSource.NATIVE_NPCAP,
            interface="eth99",
            enable_live_worker=False,
            enable_shadow_worker=False,
            engine_cls=mock_engine_cls,
        )
        with self.assertRaises(CoordinatorDeviceError):
            coord.start()
        self.assertEqual(coord.status, CaptureLifecycleState.DEVICE_UNAVAILABLE)

    def test_duplicate_coordinator_refused_and_synthetic_blocked_on_native(self):
        mock_engine_cls = MagicMock()
        mock_engine_cls.return_value.capture_running = False
        mock_engine_cls.return_value.housekeeping_running = False
        mock_engine_cls.return_value.capture_stop_confirmed = True

        c1 = LiveCaptureCoordinator(
            capture_source=CaptureSource.NATIVE_NPCAP,
            interface="eth0",
            enable_live_worker=False,
            enable_shadow_worker=False,
            engine_cls=mock_engine_cls,
        )
        c1.start()

        # Synthetic injection forbidden on native_npcap
        with self.assertRaisesMessage(RuntimeError, "forbidden"):
            c1.inject_synthetic_packets([])

        # Second coordinator refused
        c2 = LiveCaptureCoordinator(
            capture_source=CaptureSource.SYNTHETIC_LAB,
            enable_live_worker=False,
            enable_shadow_worker=False,
        )
        with self.assertRaises(DuplicateCoordinatorError):
            c2.start()

        c1.stop(shutdown_timeout=2.0)

    def test_sanitize_client_error_strips_paths(self):
        raw = r"Failed loading D:\Development\CyberKavachAI\secret.joblib or /etc/shadow/file"
        cleaned = sanitize_client_error(raw)
        self.assertNotIn(r"D:\Development", cleaned)
        self.assertNotIn("/etc/shadow", cleaned)


class P4MonitorAPIAndCommandTests(TestCase):
    def setUp(self):
        LiveCaptureCoordinator.clear_active_coordinator()
        self.inv = User.objects.create_user(username=f"inv_{uuid.uuid4().hex[:6]}", password="Password123!")
        self.inv.profile.role = "investigator"
        self.inv.profile.save()

        self.admin = User.objects.create_user(username=f"adm_{uuid.uuid4().hex[:6]}", password="Password123!")
        self.admin.profile.role = "administrator"
        self.admin.profile.save()

        self.std = User.objects.create_user(username=f"std_{uuid.uuid4().hex[:6]}", password="Password123!")
        self.std.profile.role = "standard_user"
        self.std.profile.save()

        self.inv_client = APIClient()
        self.inv_client.force_authenticate(user=self.inv)
        self.admin_client = APIClient()
        self.admin_client.force_authenticate(user=self.admin)
        self.std_client = APIClient()
        self.std_client.force_authenticate(user=self.std)

    def tearDown(self):
        coord = LiveCaptureCoordinator.get_active_coordinator()
        if coord is not None:
            try:
                coord.stop(shutdown_timeout=2.0)
            except Exception:
                pass
        LiveCaptureCoordinator.clear_active_coordinator()

    def test_monitor_api_rbac_and_synthetic_start_stop_flow(self):
        # Standard User blocked
        self.assertEqual(self.std_client.get("/api/v1/network/monitor/status/").status_code, 403)
        self.assertEqual(self.std_client.get("/api/v1/network/monitor/queue-metrics/").status_code, 403)

        # Administrator read-only allowed on status, blocked on start/stop
        st_adm = self.admin_client.get("/api/v1/network/monitor/status/")
        self.assertEqual(st_adm.status_code, 200)
        self.assertFalse(st_adm.json()["metrics_available"])
        self.assertEqual(st_adm.json()["status"], CaptureLifecycleState.STOPPED)
        self.assertEqual(
            self.admin_client.post("/api/v1/network/monitor/start/", {"capture_source": "synthetic_lab"}, format="json").status_code,
            403,
        )

        # Investigator starts synthetic_lab capture
        start_resp = self.inv_client.post(
            "/api/v1/network/monitor/start/",
            {"capture_source": "synthetic_lab", "interface": "lab-sim"},
            format="json",
        )
        self.assertEqual(start_resp.status_code, 200)
        self.assertEqual(start_resp.json()["status"], CaptureLifecycleState.RUNNING)
        self.assertEqual(start_resp.json()["capture_source"], CaptureSource.SYNTHETIC_LAB)

        # MonitorStatusView & MonitorFlowsView read active coordinator state
        st_inv = self.inv_client.get("/api/v1/network/monitor/status/")
        self.assertEqual(st_inv.status_code, 200)
        self.assertTrue(st_inv.json()["running"])
        self.assertTrue(st_inv.json()["metrics_available"])

        flows_resp = self.inv_client.get("/api/v1/network/monitor/flows/")
        self.assertEqual(flows_resp.status_code, 200)
        self.assertEqual(flows_resp.json()["status"], CaptureLifecycleState.RUNNING)

        # Investigator stops capture
        stop_resp = self.inv_client.post("/api/v1/network/monitor/stop/")
        self.assertEqual(stop_resp.status_code, 200)
        self.assertEqual(stop_resp.json()["status"], CaptureLifecycleState.STOPPED)

    def test_management_command_preflight_outputs_npcap_diagnostics(self):
        out = io.StringIO()
        call_command("run_live_detection", "--preflight", stdout=out)
        data = json.loads(out.getvalue())
        self.assertIn("npcap_status", data)
        self.assertIn("interface_count", data)
