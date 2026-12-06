"""
P6 Tests: Safe Threat Response, Human Approval, Synthetic-Only Isolation, TTL, Rollback, and LabPolicySimulator.
"""

import inspect
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from accounts.models import UserProfile, UserRole
from alerts.models import SecurityAlert
from audit.models import AuditLog
from detection.models import DetectionRecord, DetectionSourceType, ProvenanceStatus
from machine_learning.inference_service import InferenceService, PINNED_MODEL_SHA256
from network.models import CaptureSession, CaptureSource
from response import services as response_services
from response import simulator as response_simulator
from response.models import (
    LabSimulationEvent,
    ResponseLifecycleState,
    SimulationOutcome,
    SupportedResponseAction,
    ThreatResponseAction,
)
from response.services import (
    DEFAULT_TTL_SECONDS,
    ResponseApprovalService,
    ResponseExecutionService,
    ResponseExpiryService,
    ResponsePolicyEngine,
    ResponsePolicyError,
    ResponseProvenanceError,
    run_dry_run,
)
from response.simulator import LabPolicySimulator

User = get_user_model()


class P6SafeThreatResponseTests(TestCase):
    def _create_user(self, username: str, role: str):
        user = User.objects.create_user(
            username=username,
            password="Password123!",
            email=f"{username}@example.com",
            is_staff=(role == UserRole.ADMINISTRATOR),
        )
        UserProfile.objects.update_or_create(user=user, defaults={"role": role})
        user.refresh_from_db()
        return user

    def setUp(self):
        self.admin = self._create_user("p6_admin", UserRole.ADMINISTRATOR)
        self.investigator = self._create_user("p6_inv", UserRole.INVESTIGATOR)
        self.standard_user = self._create_user("p6_user", UserRole.STANDARD_USER)

        self.syn_session_a = CaptureSession.objects.create(
            session_id="syn-session-a",
            capture_source=CaptureSource.SYNTHETIC_LAB,
            status="RUNNING",
            is_active=True,
        )
        self.syn_session_b = CaptureSession.objects.create(
            session_id="syn-session-b",
            capture_source=CaptureSource.SYNTHETIC_LAB,
            status="RUNNING",
            is_active=False,
        )
        self.native_session = CaptureSession.objects.create(
            session_id="native-npcap-session",
            capture_source=CaptureSource.NATIVE_NPCAP,
            status="RUNNING",
            is_active=False,
        )

        self.portscan_det = DetectionRecord.objects.create(
            prediction="PortScan",
            confidence=0.95,
            source_ip="192.168.100.50",
            destination_ip="10.0.0.10",
            destination_port=22,
            flow_uuid="flow-portscan-1",
            source_type=DetectionSourceType.SYNTHETIC_LAB_INJECTION,
            provenance_status=ProvenanceStatus.PROVISIONAL,
            artifact_fingerprint=PINNED_MODEL_SHA256,
        )
        self.portscan_alert = SecurityAlert.objects.create(
            detection_record=self.portscan_det,
            severity="high",
            prediction="PortScan",
            source_ip="192.168.100.50",
        )
        self.benign_det = DetectionRecord.objects.create(
            prediction="BENIGN",
            confidence=0.99,
            source_ip="192.168.100.10",
            flow_uuid="flow-benign-1",
            source_type=DetectionSourceType.SYNTHETIC_LAB_INJECTION,
            provenance_status=ProvenanceStatus.PROVISIONAL,
        )
        self.bruteforce_det = DetectionRecord.objects.create(
            prediction="BruteForce",
            confidence=0.91,
            source_ip="192.168.100.60",
            flow_uuid="flow-bf-1",
            source_type=DetectionSourceType.SYNTHETIC_LAB_INJECTION,
            provenance_status=ProvenanceStatus.PROVISIONAL,
        )
        self.ddos_det = DetectionRecord.objects.create(
            prediction="DDoS",
            confidence=0.89,
            source_ip="192.168.100.70",
            flow_uuid="flow-ddos-1",
            source_type=DetectionSourceType.SYNTHETIC_LAB_INJECTION,
            provenance_status=ProvenanceStatus.PROVISIONAL,
        )

    def test_deterministic_recommendations_and_benign_never_blocked(self):
        rec_ps = ResponsePolicyEngine.recommend_for_detection(
            capture_session=self.syn_session_a,
            detection_record=self.portscan_det,
            alert=self.portscan_alert,
            actor=self.investigator,
        )
        self.assertEqual(rec_ps.recommended_action, SupportedResponseAction.SIMULATE_BLOCK_SOURCE)
        self.assertEqual(rec_ps.status, ResponseLifecycleState.RECOMMENDED)
        self.assertEqual(ThreatResponseAction.objects.count(), 0)

        rec_bf = ResponsePolicyEngine.recommend_for_detection(
            capture_session=self.syn_session_a,
            detection_record=self.bruteforce_det,
            actor=self.investigator,
        )
        self.assertEqual(rec_bf.recommended_action, SupportedResponseAction.SIMULATE_QUARANTINE_FLOW)

        rec_ddos = ResponsePolicyEngine.recommend_for_detection(
            capture_session=self.syn_session_a,
            detection_record=self.ddos_det,
            actor=self.investigator,
        )
        self.assertEqual(rec_ddos.recommended_action, SupportedResponseAction.SIMULATE_RATE_LIMIT_SOURCE)

        rec_benign = ResponsePolicyEngine.recommend_for_detection(
            capture_session=self.syn_session_a,
            detection_record=self.benign_det,
            actor=self.investigator,
        )
        self.assertEqual(rec_benign.recommended_action, SupportedResponseAction.SIMULATE_MONITOR_ONLY)

        # Dry run blocks SIMULATE_BLOCK_SOURCE on BENIGN
        dry = run_dry_run(
            recommendation=rec_benign,
            action_type=SupportedResponseAction.SIMULATE_BLOCK_SOURCE,
        )
        self.assertFalse(dry["permitted"])

    def test_dry_run_is_non_mutating_and_deterministic(self):
        rec = ResponsePolicyEngine.recommend_for_detection(
            capture_session=self.syn_session_a,
            detection_record=self.portscan_det,
            actor=self.investigator,
        )
        d1 = run_dry_run(recommendation=rec)
        d2 = run_dry_run(recommendation=rec)
        self.assertTrue(d1["permitted"])
        self.assertEqual(d1["proposed_action"], d2["proposed_action"])
        self.assertEqual(d1["capture_session_id"], self.syn_session_a.session_id)
        self.assertEqual(ThreatResponseAction.objects.count(), 0)
        self.assertEqual(LabSimulationEvent.objects.count(), 0)

    def test_synthetic_only_provenance_guard_and_native_rejection(self):
        with self.assertRaises(ResponseProvenanceError):
            ResponsePolicyEngine.recommend_for_detection(
                capture_session=self.native_session,
                detection_record=self.portscan_det,
                actor=self.investigator,
            )

        with self.assertRaises(ResponseProvenanceError):
            ResponsePolicyEngine.recommend_for_detection(
                capture_session=None,
                detection_record=self.portscan_det,
                actor=self.investigator,
            )

        native_det = DetectionRecord.objects.create(
            prediction="PortScan",
            confidence=0.9,
            source_ip="10.0.0.99",
            source_type=DetectionSourceType.LIVE_PACKET_CAPTURE,
        )
        with self.assertRaises(ResponseProvenanceError):
            ResponsePolicyEngine.recommend_for_detection(
                capture_session=self.syn_session_a,
                detection_record=native_det,
                actor=self.investigator,
            )

        with self.assertRaises(ResponseProvenanceError):
            LabPolicySimulator.evaluate_event(self.native_session, source_ip="192.168.100.50")

    def test_ttl_bounds_synchronous_expiry_and_idempotent_rollback(self):
        rec = ResponsePolicyEngine.recommend_for_detection(
            capture_session=self.syn_session_a,
            detection_record=self.portscan_det,
            actor=self.investigator,
        )
        # Max TTL enforced (> 900s rejected)
        with self.assertRaises(ResponsePolicyError):
            ResponseApprovalService.create_action_from_recommendation(
                recommendation=rec,
                actor=self.investigator,
                ttl_seconds=1200,
            )

        action = ResponseApprovalService.create_action_from_recommendation(
            recommendation=rec,
            actor=self.investigator,
            idempotency_key="idem-ttl-1",
        )
        self.assertEqual(action.ttl_seconds, DEFAULT_TTL_SECONDS)

        # Unapproved cannot execute
        with self.assertRaises(ResponsePolicyError):
            ResponseExecutionService.execute_action(action=action, actor=self.admin)

        # Blank approval reason rejected
        with self.assertRaises(ResponsePolicyError):
            ResponseApprovalService.approve_action(action=action, actor=self.admin, reason="   ")

        approved = ResponseApprovalService.approve_action(
            action=action,
            actor=self.admin,
            reason="Verified lab simulation",
            ttl_seconds=120,
        )
        executed = ResponseExecutionService.execute_action(action=approved, actor=self.admin)
        # Duplicate execution is idempotent
        executed_again = ResponseExecutionService.execute_action(action=executed, actor=self.admin)
        self.assertEqual(executed_again.id, executed.id)

        # Session A blocks source_ip, Session B does not
        res_a = LabPolicySimulator.evaluate_event(
            self.syn_session_a, source_ip="192.168.100.50", event_ref="pkt-1"
        )
        self.assertEqual(res_a["simulated_outcome"], SimulationOutcome.SIMULATED_BLOCKED)

        res_b = LabPolicySimulator.evaluate_event(
            self.syn_session_b, source_ip="192.168.100.50", event_ref="pkt-2"
        )
        self.assertEqual(res_b["simulated_outcome"], SimulationOutcome.ALLOWED)

        # Synchronous expiry without background cleanup task
        ThreatResponseAction.objects.filter(pk=executed.pk).update(
            expires_at=timezone.now() - timedelta(seconds=5)
        )
        res_expired = LabPolicySimulator.evaluate_event(
            self.syn_session_a, source_ip="192.168.100.50", event_ref="pkt-3"
        )
        self.assertEqual(res_expired["simulated_outcome"], SimulationOutcome.ALLOWED)
        executed.refresh_from_db()
        self.assertEqual(executed.state, ResponseLifecycleState.EXPIRED)

    def test_quarantine_rate_limit_monitor_and_rollback(self):
        # 1. Quarantine flow + rollback
        rec_bf = ResponsePolicyEngine.recommend_for_detection(
            capture_session=self.syn_session_a,
            detection_record=self.bruteforce_det,
            actor=self.investigator,
        )
        act_bf = ResponseApprovalService.create_action_from_recommendation(
            recommendation=rec_bf, actor=self.investigator, idempotency_key="idem-bf-1"
        )
        ResponseApprovalService.approve_action(action=act_bf, actor=self.admin, reason="Approve quarantine")
        ResponseExecutionService.execute_action(action=act_bf, actor=self.admin)

        q_res = LabPolicySimulator.evaluate_event(
            self.syn_session_a, flow_uuid="flow-bf-1", event_ref="flow-1"
        )
        self.assertEqual(q_res["simulated_outcome"], SimulationOutcome.SIMULATED_QUARANTINED)

        rb = ResponseExpiryService.rollback_action(action=act_bf, actor=self.admin, reason="Test complete")
        self.assertEqual(rb.state, ResponseLifecycleState.ROLLED_BACK)
        # Idempotent rollback
        rb2 = ResponseExpiryService.rollback_action(action=rb, actor=self.admin, reason="Test complete")
        self.assertEqual(rb2.state, ResponseLifecycleState.ROLLED_BACK)

        # After rollback, flow is ALLOWED
        q_after = LabPolicySimulator.evaluate_event(
            self.syn_session_a, flow_uuid="flow-bf-1", event_ref="flow-2"
        )
        self.assertEqual(q_after["simulated_outcome"], SimulationOutcome.ALLOWED)

        # 2. Deterministic rate limit
        rec_ddos = ResponsePolicyEngine.recommend_for_detection(
            capture_session=self.syn_session_a,
            detection_record=self.ddos_det,
            actor=self.investigator,
        )
        act_ddos = ResponseApprovalService.create_action_from_recommendation(
            recommendation=rec_ddos, actor=self.investigator, idempotency_key="idem-ddos-1"
        )
        act_ddos.rate_limit_max_events = 2
        act_ddos.save(update_fields=["rate_limit_max_events"])
        ResponseApprovalService.approve_action(action=act_ddos, actor=self.admin, reason="Approve rate limit")
        ResponseExecutionService.execute_action(action=act_ddos, actor=self.admin)

        self.assertEqual(
            LabPolicySimulator.evaluate_event(self.syn_session_a, source_ip="192.168.100.70")["simulated_outcome"],
            SimulationOutcome.ALLOWED,
        )
        self.assertEqual(
            LabPolicySimulator.evaluate_event(self.syn_session_a, source_ip="192.168.100.70")["simulated_outcome"],
            SimulationOutcome.ALLOWED,
        )
        self.assertEqual(
            LabPolicySimulator.evaluate_event(self.syn_session_a, source_ip="192.168.100.70")["simulated_outcome"],
            SimulationOutcome.SIMULATED_RATE_LIMITED,
        )

    def test_rbac_api_workflow_and_no_os_firewall_calls(self):
        # Verify no OS/firewall/subprocess imports or calls in response services/simulator
        for mod in (response_services, response_simulator):
            src = inspect.getsource(mod)
            for forbidden in ("import subprocess", "subprocess.", "New-NetFirewallRule", "os.system(", "Popen(", "netsh "):
                self.assertNotIn(forbidden, src)

        client = APIClient()
        # Unauthenticated -> 401
        self.assertEqual(client.get("/api/v1/response/recommendations/").status_code, status.HTTP_401_UNAUTHORIZED)

        # Standard user -> 403
        client.force_authenticate(user=self.standard_user)
        self.assertEqual(client.get("/api/v1/response/recommendations/").status_code, status.HTTP_403_FORBIDDEN)

        # Investigator -> can recommend & dry-run, cannot approve/execute
        client.force_authenticate(user=self.investigator)
        rec_resp = client.post(
            "/api/v1/response/recommendations/",
            {"detection_id": self.portscan_det.id, "capture_session_id": self.syn_session_a.id},
            format="json",
        )
        self.assertEqual(rec_resp.status_code, status.HTTP_201_CREATED)
        rec_id = rec_resp.data["id"]

        dry_resp = client.post(
            "/api/v1/response/dry-run/",
            {"recommendation_id": rec_id, "queue_for_approval": True, "idempotency_key": "api-idem-1"},
            format="json",
        )
        self.assertEqual(dry_resp.status_code, status.HTTP_200_OK)
        act_id = dry_resp.data["action"]["id"]

        self.assertEqual(
            client.post(f"/api/v1/response/actions/{act_id}/approve/", {"reason": "Inv cannot"}, format="json").status_code,
            status.HTTP_403_FORBIDDEN,
        )

        # Admin -> approve, execute, simulate event, rollback
        client.force_authenticate(user=self.admin)
        self.assertEqual(
            client.post(f"/api/v1/response/actions/{act_id}/approve/", {"reason": "Admin approved"}, format="json").status_code,
            status.HTTP_200_OK,
        )
        self.assertEqual(
            client.post(f"/api/v1/response/actions/{act_id}/execute/", {}, format="json").status_code,
            status.HTTP_200_OK,
        )
        sim_resp = client.post(
            f"/api/v1/response/sessions/{self.syn_session_a.session_id}/simulate-event/",
            {"source_ip": "192.168.100.50", "event_ref": "api-ev-1"},
            format="json",
        )
        self.assertEqual(sim_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(sim_resp.data["simulated_outcome"], SimulationOutcome.SIMULATED_BLOCKED)

        rb_resp = client.post(
            f"/api/v1/response/actions/{act_id}/rollback/",
            {"reason": "API rollback"},
            format="json",
        )
        self.assertEqual(rb_resp.status_code, status.HTTP_200_OK)
        self.assertEqual(rb_resp.data["state"], ResponseLifecycleState.ROLLED_BACK)

        # Audit log immutable & pinned model unaffected
        self.assertEqual(client.delete("/api/v1/audit/").status_code, status.HTTP_405_METHOD_NOT_ALLOWED)
        self.assertTrue(AuditLog.objects.filter(action__icontains="P6 response action").exists())
        svc = InferenceService.get_instance()
        self.assertEqual(svc._expected_sha256, PINNED_MODEL_SHA256)
