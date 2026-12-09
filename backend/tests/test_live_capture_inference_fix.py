"""
Targeted regression tests for the Live Native Capture & ML Inference Activation Fix.

Covers:
1. ML_LIVE_MODE_ENABLED env parsing (defaults, true/false variants, invalid value rejection).
2. ML_INFERENCE_ENABLED=False and DEBUG=False fail-closed override of live mode.
3. run_live_detection native_npcap interface enforcement (missing, invalid, valid, synthetic_lab).
4. PacketCaptureEngine native last_packet_at timestamp updates only on actual packets.
5. Truthful QueueObservabilityView & MonitorStatusView for capture_only vs live vs cross-process.
6. BENIGN inference counter visibility without persisting LiveDetection rows.
7. Non-BENIGN detection persistence and pinned RF v2 SHA-256 preservation.
"""

import os
import time
import uuid
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient
from scapy.layers.inet import IP, TCP

from accounts.models import UserRole
from config.settings import _parse_bool_env
from detection.models import LiveDetection
from machine_learning.inference_service import PINNED_MODEL_SHA256, PredictionResult
from machine_learning.live_worker import (
    LiveInferenceWorker,
    unregister_active_worker,
)
from network.capture.flow_snapshot import FlowSnapshot
from network.capture.inference_queue import (
    InferenceQueue,
    unregister_active_queue,
)
from network.capture.packet_capture import PacketCaptureEngine
from network.live_capture_coordinator import LiveCaptureCoordinator
from network.models import CaptureInferenceMode, CaptureLifecycleState, CaptureSession, CaptureSource


User = get_user_model()


def _make_snapshot(port: int = 443) -> FlowSnapshot:
    return FlowSnapshot.from_copy(
        {
            "Destination Port": port,
            "Flow Duration": 50000.0,
            "Total Fwd Packets": 4,
            "Total Backward Packets": 3,
            "Total Length of Fwd Packets": 512.0,
            "Flow IAT Mean": 8000.0,
            "Init Win Bytes Fwd": 8192,
            "SYN Flag Count": 1,
        },
        flow_uuid=uuid.uuid4(),
    )


class LiveModeSettingsTests(TestCase):
    def test_default_disables_live_mode(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ML_LIVE_MODE_ENABLED", None)
            self.assertFalse(_parse_bool_env("ML_LIVE_MODE_ENABLED", default=False))

    def test_explicit_env_true_values(self):
        for raw in ("1", "true", "TRUE", "Yes", "on", " ON "):
            with mock.patch.dict(os.environ, {"ML_LIVE_MODE_ENABLED": raw}):
                self.assertTrue(_parse_bool_env("ML_LIVE_MODE_ENABLED", default=False))

    def test_explicit_env_false_values(self):
        for raw in ("0", "false", "FALSE", "No", "off", " "):
            with mock.patch.dict(os.environ, {"ML_LIVE_MODE_ENABLED": raw}):
                self.assertFalse(_parse_bool_env("ML_LIVE_MODE_ENABLED", default=False))

    def test_invalid_env_value_fails_safely(self):
        for raw in ("maybe", "2", "enable", "trueish"):
            with mock.patch.dict(os.environ, {"ML_LIVE_MODE_ENABLED": raw}):
                with self.assertRaises(ImproperlyConfigured):
                    _parse_bool_env("ML_LIVE_MODE_ENABLED", default=False)

    @override_settings(ML_INFERENCE_ENABLED=False, ML_LIVE_MODE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False)
    def test_global_inference_disabled_overrides_live_mode(self):
        coord = LiveCaptureCoordinator(capture_source=CaptureSource.SYNTHETIC_LAB)
        self.assertFalse(coord.enable_live)
        self.assertEqual(coord.inference_mode, CaptureInferenceMode.CAPTURE_ONLY)

    @override_settings(ML_INFERENCE_ENABLED=True, ML_LIVE_MODE_ENABLED=True, ML_SHADOW_MODE_ENABLED=False)
    def test_live_mode_enabled_when_both_flags_true(self):
        coord = LiveCaptureCoordinator(capture_source=CaptureSource.SYNTHETIC_LAB)
        self.assertTrue(coord.enable_live)
        self.assertEqual(coord.inference_mode, CaptureInferenceMode.LIVE)


class NativeInterfaceEnforcementTests(TestCase):
    def setUp(self):
        self.mock_ifaces = [
            {
                "name": "Wi-Fi",
                "description": "Intel(R) Wi-Fi 6 AX201",
                "win_name": r"\Device\NPF_{WIFI-GUID-1234}",
                "device": r"\Device\NPF_{WIFI-GUID-1234}",
                "guid": "{WIFI-GUID-1234}",
                "ips": ["192.168.1.50"],
                "is_loopback": False,
            }
        ]

    @override_settings(ML_INFERENCE_ENABLED=False, ML_LIVE_MODE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False)
    def test_native_capture_requires_nonempty_interface(self):
        for bad_iface in (None, "", "   "):
            with mock.patch("network.management.commands.run_live_detection.PacketCaptureEngine") as mock_eng:
                with self.assertRaises(CommandError):
                    call_command("run_live_detection", source="native_npcap", interface=bad_iface)
                self.assertFalse(mock_eng.called)

    @override_settings(ML_INFERENCE_ENABLED=False, ML_LIVE_MODE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False)
    def test_native_capture_rejects_unresolvable_interface(self):
        with mock.patch("network.management.commands.run_live_detection.PacketCaptureEngine") as mock_eng:
            mock_eng.list_interfaces.return_value = self.mock_ifaces
            with self.assertRaises(CommandError):
                call_command("run_live_detection", source="native_npcap", interface="NonExistentNIC")
            self.assertFalse(mock_eng.return_value.start.called)

    @override_settings(ML_INFERENCE_ENABLED=False, ML_LIVE_MODE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False)
    def test_native_capture_resolves_valid_interface_and_logs_device(self):
        cmd_mod = "network.management.commands.run_live_detection"
        with (
            mock.patch(f"{cmd_mod}.PacketCaptureEngine") as mock_eng,
            mock.patch(f"{cmd_mod}.time.sleep", side_effect=KeyboardInterrupt),
            mock.patch(f"{cmd_mod}.logger") as mock_logger,
        ):
            mock_eng.list_interfaces.return_value = self.mock_ifaces
            mock_eng.resolve_interface.return_value = r"\Device\NPF_{WIFI-GUID-1234}"
            inst = mock_eng.return_value
            inst.capture_running = False
            inst.housekeeping_running = False
            inst.capture_stop_confirmed = True
            inst.interface_used = r"\Device\NPF_{WIFI-GUID-1234}"
            inst.packets_captured = 0
            inst.packets_dropped = 0
            inst.bytes_captured = 0
            inst.last_packet_at = None

            call_command("run_live_detection", source="native_npcap", interface="Wi-Fi")

            inst.start.assert_called_once_with(
                interface=r"\Device\NPF_{WIFI-GUID-1234}",
                bpf_filter="ip or ip6",
                prn=None,
            )
            started_logs = [
                c for c in mock_logger.info.call_args_list
                if c[0] and "LiveCaptureCoordinator started" in str(c[0][0])
            ]
            self.assertTrue(started_logs)
            self.assertEqual(started_logs[0][0][3], r"\Device\NPF_{WIFI-GUID-1234}")

    @override_settings(ML_INFERENCE_ENABLED=False, ML_LIVE_MODE_ENABLED=False, ML_SHADOW_MODE_ENABLED=False)
    def test_synthetic_lab_preserves_optional_interface(self):
        cmd_mod = "network.management.commands.run_live_detection"
        with mock.patch(f"{cmd_mod}.time.sleep", side_effect=KeyboardInterrupt):
            call_command("run_live_detection", source="synthetic_lab")


class NativePacketTimestampTests(TestCase):
    def test_last_packet_at_none_until_packet_received(self):
        engine = PacketCaptureEngine()
        self.assertIsNone(engine.last_packet_at)

        pkt = IP(src="192.168.1.50", dst="8.8.8.8") / TCP(sport=50000, dport=443, flags="S")
        engine._packet_callback(pkt)

        self.assertEqual(engine.packets_captured, 1)
        self.assertIsNotNone(engine.last_packet_at)
        self.assertLessEqual(engine.last_packet_at, time.time())


class ObservabilityAndBenignVisibilityTests(TestCase):
    def setUp(self):
        unregister_active_queue("default")
        unregister_active_worker("default")
        LiveCaptureCoordinator.clear_active_coordinator()
        self.investigator = User.objects.create_user(
            username="obs_inv",
            password="Password123!",
            email="obs_inv@example.com",
        )
        self.investigator.profile.role = UserRole.INVESTIGATOR
        self.investigator.profile.save()
        self.client = APIClient()
        self.client.force_authenticate(user=self.investigator)

    def tearDown(self):
        unregister_active_queue("default")
        unregister_active_worker("default")
        coord = LiveCaptureCoordinator.get_active_coordinator()
        if coord is not None:
            try:
                coord.stop(shutdown_timeout=2.0)
            except Exception:
                pass
        LiveCaptureCoordinator.clear_active_coordinator()

    def test_capture_only_session_reports_no_active_queue_or_running_worker(self):
        CaptureSession.objects.create(
            session_id="sess-cap-only-1",
            capture_source=CaptureSource.NATIVE_NPCAP,
            status=CaptureLifecycleState.RUNNING,
            is_active=True,
            interface_name=r"\Device\NPF_{WIFI}",
            inference_mode=CaptureInferenceMode.CAPTURE_ONLY,
            queue_configured=False,
            queue_capacity=None,
            packets_received=42,
            packets_accepted=42,
            flows_generated=7,
            worker_running=False,
        )

        res = self.client.get(reverse("monitor-queue-metrics"))
        self.assertEqual(res.status_code, status.HTTP_200_OK)
        data = res.json()
        self.assertEqual(data["inference_mode"], CaptureInferenceMode.CAPTURE_ONLY)
        self.assertFalse(data["queue_configured"])
        self.assertIsNone(data["queue_capacity"])
        self.assertIsNone(data["current_queue_depth"])
        self.assertEqual(data["worker_health"], "not_configured")
        self.assertEqual(data["packets_received"], 42)
        self.assertEqual(data["flows_generated"], 7)

    def test_cross_process_live_session_reflects_persisted_metrics(self):
        CaptureSession.objects.create(
            session_id="sess-live-cross-1",
            capture_source=CaptureSource.NATIVE_NPCAP,
            status=CaptureLifecycleState.RUNNING,
            is_active=True,
            interface_name=r"\Device\NPF_{WIFI}",
            inference_mode=CaptureInferenceMode.LIVE,
            queue_configured=True,
            queue_capacity=5000,
            queue_depth=3,
            packets_received=120,
            packets_accepted=120,
            flows_generated=18,
            batches_processed=4,
            items_dequeued=15,
            inference_success=15,
            benign_skipped=14,
            detections_persisted=1,
            inference_failures=0,
            persistence_failures=0,
            dropped_count=0,
            retried_count=0,
            worker_running=True,
        )

        q_res = self.client.get(reverse("monitor-queue-metrics"))
        self.assertEqual(q_res.status_code, status.HTTP_200_OK)
        q_data = q_res.json()
        self.assertEqual(q_data["inference_mode"], CaptureInferenceMode.LIVE)
        self.assertTrue(q_data["queue_configured"])
        self.assertEqual(q_data["queue_capacity"], 5000)
        self.assertEqual(q_data["worker_health"], "running")
        self.assertEqual(q_data["items_dequeued"], 15)
        self.assertEqual(q_data["inference_success"], 15)
        self.assertEqual(q_data["benign_skipped"], 14)
        self.assertEqual(q_data["detections_persisted"], 1)
        self.assertEqual(q_data["packets_received"], 120)

        st_res = self.client.get(reverse("monitor-status"))
        self.assertEqual(st_res.status_code, status.HTTP_200_OK)
        st_data = st_res.json()
        self.assertEqual(st_data["inference_mode"], CaptureInferenceMode.LIVE)
        self.assertEqual(st_data["benign_skipped"], 14)
        self.assertEqual(st_data["inference_success"], 15)
        self.assertTrue(st_data["worker_running"])

    def test_stale_worker_heartbeat_reported_as_stale_degraded(self):
        from datetime import timedelta
        from django.utils import timezone

        CaptureSession.objects.create(
            session_id="sess-stale-hb-1",
            capture_source=CaptureSource.NATIVE_NPCAP,
            status=CaptureLifecycleState.RUNNING,
            is_active=True,
            interface_name=r"\Device\NPF_{WIFI}",
            inference_mode=CaptureInferenceMode.LIVE,
            queue_configured=True,
            queue_capacity=5000,
            worker_running=True,
            worker_last_heartbeat_at=timezone.now() - timedelta(seconds=30),
        )
        q_res = self.client.get(reverse("monitor-queue-metrics"))
        self.assertEqual(q_res.status_code, status.HTTP_200_OK)
        data = q_res.json()
        self.assertEqual(data["worker_health"], "stale")
        self.assertEqual(data["status"], "degraded")
        self.assertTrue(data["is_degraded"])

    def test_dashboard_summary_includes_real_live_telemetry(self):
        dash_res = self.client.get(reverse("dashboard-summary"))
        self.assertEqual(dash_res.status_code, status.HTTP_200_OK)
        data = dash_res.json()
        self.assertIn("live_telemetry", data)
        self.assertIn("live_detections_total", data["live_telemetry"])
        self.assertIn("behavioral_portscan_alerts_total", data["live_telemetry"])
        self.assertIn("active_live_model", data["live_telemetry"])

class LiveWorkerBenignAndPersistenceTests(TransactionTestCase):
    def test_benign_and_non_benign_counters_and_persistence(self):
        queue = InferenceQueue(maxsize=32)
        mock_svc = mock.MagicMock()
        mock_svc.predict_batch.side_effect = lambda items: [
            PredictionResult("BENIGN", {"BENIGN": 0.99}, 0.5, "rf", "v2")
            if item.destination_port == 443
            else PredictionResult("DDoS", {"DDoS": 0.92}, 0.8, "rf", "v2")
            for item in items
        ]
        worker = LiveInferenceWorker(
            queue=queue,
            max_batch_size=8,
            max_wait_seconds=0.02,
            adaptive_batching=True,
            inference_service=mock_svc,
        )
        worker.start()
        queue.enqueue(_make_snapshot(443))
        queue.enqueue(_make_snapshot(80))
        queue.close(discard_remaining=False)
        self.assertTrue(worker.join(timeout=3.0))

        m = worker.get_metrics()
        self.assertEqual(m.items_dequeued, 2)
        self.assertEqual(m.benign_skipped, 1)
        self.assertEqual(m.detections_persisted, 1)
        self.assertEqual(m.total_successful_inferences, 2)
        self.assertEqual(m.inference_failures, 0)
        self.assertIsNotNone(m.last_heartbeat_timestamp)

        rows = list(LiveDetection.objects.all())
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].predicted_class, "DDoS")
        self.assertEqual(rows[0].model_sha256, PINNED_MODEL_SHA256)
