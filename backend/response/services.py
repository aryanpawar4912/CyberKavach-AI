"""
P6 Safe Threat Response Services.

Implements:
- ResponsePolicyEngine (deterministic, versioned recommendation & synthetic-only provenance guard)
- Dry-Run Engine (deterministic, non-mutating simulation preview)
- ResponseApprovalService (human-in-the-loop administrator approval/rejection)
- ResponseExecutionService (idempotent, synthetic-lab-only virtual execution)
- ResponseExpiryService (synchronous TTL enforcement, cleanup, and idempotent rollback)

Security Guarantee:
- All enforcement is virtual and scoped exclusively to `capture_source = 'synthetic_lab'`.
- Never executes OS, Windows Firewall, netsh, PowerShell, Npcap, or network-blocking commands.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any, Dict, List, Optional

from django.db import transaction
from django.utils import timezone

from audit.models import AuditLog
from network.models import CaptureSession, CaptureSource
from .models import (
    ResponseLifecycleState,
    SupportedResponseAction,
    ThreatResponseAction,
    ThreatResponseRecommendation,
)

RESPONSE_POLICY_VERSION = "p6-v1.0"
DEFAULT_TTL_SECONDS = 300
MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 900
SIMULATION_DISCLAIMER = "SIMULATED RESPONSE — NO REAL NETWORK BLOCKING"


class ResponseError(ValueError):
    """Base error for P6 threat response workflow."""


class ResponseProvenanceError(ResponseError):
    """Raised when capture provenance is missing, native_npcap, or mismatched."""


class ResponsePolicyError(ResponseError):
    """Raised when policy gates, action schemas, TTL bounds, or lifecycle transitions fail."""


def _bound_ttl(ttl_seconds: Optional[int]) -> int:
    if ttl_seconds is None:
        return DEFAULT_TTL_SECONDS
    try:
        val = int(ttl_seconds)
    except (TypeError, ValueError) as exc:
        raise ResponsePolicyError("ttl_seconds must be an integer.") from exc
    if val < MIN_TTL_SECONDS or val > MAX_TTL_SECONDS:
        raise ResponsePolicyError(
            f"ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS} seconds."
        )
    return val


def _audit(actor, action_text: str, object_id: str, outcome: str = "success") -> None:
    actor_name = actor.username if (actor and getattr(actor, "is_authenticated", False)) else "system"
    AuditLog.objects.create(
        actor=actor_name,
        action=action_text,
        object_id=object_id,
        outcome=outcome,
    )


class ResponsePolicyEngine:
    """Deterministic recommendation and strict synthetic-only provenance guard."""

    @staticmethod
    def validate_synthetic_provenance(
        capture_session: Optional[CaptureSession],
        *,
        detection_record=None,
        recommendation: Optional[ThreatResponseRecommendation] = None,
        target_type: Optional[str] = None,
        target_value: Optional[str] = None,
    ) -> None:
        if capture_session is None:
            raise ResponseProvenanceError("A verified CaptureSession is required.")
        if capture_session.capture_source != CaptureSource.SYNTHETIC_LAB:
            raise ResponseProvenanceError(
                f"Capture source '{capture_session.capture_source}' is not eligible for P6 simulation; "
                "only 'synthetic_lab' sessions are permitted."
            )
        if detection_record is not None:
            if getattr(detection_record, "source_type", None) == "live_packet_capture":
                raise ResponseProvenanceError(
                    "Native live_packet_capture detections cannot be targeted by P6 simulation."
                )
            if target_type == "source_ip" and detection_record.source_ip and target_value:
                if str(target_value).strip() != str(detection_record.source_ip).strip():
                    raise ResponseProvenanceError(
                        "Target source_ip does not match the referenced detection_record."
                    )
            if target_type == "flow_uuid" and detection_record.flow_uuid and target_value:
                if str(target_value).strip() != str(detection_record.flow_uuid).strip():
                    raise ResponseProvenanceError(
                        "Target flow_uuid does not match the referenced detection_record."
                    )
        if recommendation is not None and recommendation.capture_session_id is not None:
            if recommendation.capture_session_id != capture_session.pk:
                raise ResponseProvenanceError(
                    "CaptureSession does not match the recommendation's bound CaptureSession."
                )

    @staticmethod
    def validate_action_schema(
        action_type: str,
        target_type: str,
        target_value: str,
        prediction: Optional[str] = None,
    ) -> None:
        if action_type not in dict(SupportedResponseAction.choices):
            raise ResponsePolicyError(f"Unsupported response action_type: '{action_type}'.")
        if target_type not in ("source_ip", "flow_uuid"):
            raise ResponsePolicyError(f"Unsupported target_type: '{target_type}'.")
        if not str(target_value or "").strip():
            raise ResponsePolicyError("A nonblank target_value is required.")
        if prediction and str(prediction).strip().upper() == "BENIGN":
            if action_type != SupportedResponseAction.SIMULATE_MONITOR_ONLY:
                raise ResponsePolicyError(
                    "BENIGN detections cannot be recommended or targeted for blocking/quarantine/rate-limiting."
                )

    @classmethod
    def recommend_for_detection(
        cls,
        *,
        capture_session: Optional[CaptureSession],
        detection_record=None,
        alert=None,
        actor=None,
    ) -> ThreatResponseRecommendation:
        if detection_record is None and alert is not None:
            detection_record = alert.detection_record

        cls.validate_synthetic_provenance(capture_session, detection_record=detection_record)

        prediction = ""
        confidence = None
        source_ip = ""
        flow_uuid = ""
        model_version = ""
        artifact_fp = ""

        if detection_record is not None:
            prediction = str(detection_record.prediction or "").strip()
            confidence = detection_record.confidence
            source_ip = str(detection_record.source_ip or "").strip()
            flow_uuid = str(detection_record.flow_uuid or "").strip()
            model_version = str(detection_record.model_name or "").strip()
            artifact_fp = str(detection_record.artifact_fingerprint or "").strip()
        elif alert is not None:
            prediction = str(alert.prediction or "").strip()
            source_ip = str(alert.source_ip or "").strip()
            model_version = str(alert.model_name or "").strip()
        else:
            raise ResponsePolicyError("Either detection_record or alert must be provided.")

        pred_lower = prediction.lower()
        conf_val = float(confidence) if isinstance(confidence, (int, float)) else None

        if pred_lower == "benign":
            rec_action = SupportedResponseAction.SIMULATE_MONITOR_ONLY
            target_type = "source_ip" if source_ip else "flow_uuid"
            target_value = source_ip or flow_uuid or "unknown"
            rationale = (
                "BENIGN classification: blocking or quarantine is prohibited by P6 policy; "
                "monitoring-only visibility recommended."
            )
        elif conf_val is not None and conf_val < 0.50:
            rec_action = SupportedResponseAction.SIMULATE_MONITOR_ONLY
            target_type = "source_ip" if source_ip else "flow_uuid"
            target_value = source_ip or flow_uuid or "unknown"
            rationale = (
                f"Low confidence ({conf_val:.2f} < 0.50) for '{prediction}': "
                "defaulting to non-blocking SIMULATE_MONITOR_ONLY."
            )
        elif pred_lower == "portscan":
            rec_action = (
                SupportedResponseAction.SIMULATE_BLOCK_SOURCE
                if (source_ip and (conf_val is None or conf_val >= 0.70))
                else SupportedResponseAction.SIMULATE_MONITOR_ONLY
            )
            target_type = "source_ip" if source_ip else "flow_uuid"
            target_value = source_ip or flow_uuid or "unknown"
            rationale = (
                f"Deterministic policy {RESPONSE_POLICY_VERSION}: PortScan detected; "
                "recommending lab-only source block simulation after human review."
            )
        elif pred_lower == "bruteforce":
            if flow_uuid:
                rec_action = SupportedResponseAction.SIMULATE_QUARANTINE_FLOW
                target_type = "flow_uuid"
                target_value = flow_uuid
            elif source_ip:
                rec_action = SupportedResponseAction.SIMULATE_BLOCK_SOURCE
                target_type = "source_ip"
                target_value = source_ip
            else:
                rec_action = SupportedResponseAction.SIMULATE_MONITOR_ONLY
                target_type = "source_ip"
                target_value = "unknown"
            rationale = (
                f"Deterministic policy {RESPONSE_POLICY_VERSION}: BruteForce detected; "
                "recommending lab-only flow quarantine or source containment simulation."
            )
        elif pred_lower == "ddos":
            rec_action = (
                SupportedResponseAction.SIMULATE_RATE_LIMIT_SOURCE
                if source_ip
                else SupportedResponseAction.SIMULATE_MONITOR_ONLY
            )
            target_type = "source_ip" if source_ip else "flow_uuid"
            target_value = source_ip or flow_uuid or "unknown"
            rationale = (
                f"Deterministic policy {RESPONSE_POLICY_VERSION}: DDoS detected; "
                "recommending bounded lab-only source rate-limit simulation."
            )
        else:
            rec_action = SupportedResponseAction.SIMULATE_MONITOR_ONLY
            target_type = "source_ip" if source_ip else "flow_uuid"
            target_value = source_ip or flow_uuid or "unknown"
            rationale = (
                f"Unsupported or unknown prediction class '{prediction}': "
                "restricting recommendation to SIMULATE_MONITOR_ONLY."
            )

        rec = ThreatResponseRecommendation.objects.create(
            detection_record=detection_record,
            alert=alert,
            capture_session=capture_session,
            recommended_action=rec_action,
            target_type=target_type,
            target_value=target_value,
            rationale=rationale,
            policy_version=RESPONSE_POLICY_VERSION,
            status=ResponseLifecycleState.RECOMMENDED,
            capture_source_snapshot=capture_session.capture_source,
            model_version_snapshot=model_version,
            artifact_fingerprint_snapshot=artifact_fp,
            created_by=actor if (actor and getattr(actor, "is_authenticated", False)) else None,
        )
        _audit(
            actor,
            f"P6 recommendation created ({rec_action}) for {target_type}={target_value} "
            f"[session={capture_session.session_id}]",
            f"ResponseRec-{rec.id}",
        )
        return rec


def run_dry_run(
    *,
    recommendation: ThreatResponseRecommendation,
    capture_session: Optional[CaptureSession] = None,
    action_type: Optional[str] = None,
    ttl_seconds: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Deterministic, non-mutating dry-run evaluation.
    Never creates an active virtual policy rule, modifies capture state, or alters inference/firewall.
    """
    session = capture_session or recommendation.capture_session
    chosen_action = action_type or recommendation.recommended_action
    rejection_reasons: List[str] = []

    try:
        bounded_ttl = _bound_ttl(ttl_seconds)
    except ResponsePolicyError as exc:
        bounded_ttl = DEFAULT_TTL_SECONDS
        rejection_reasons.append(str(exc))

    try:
        ResponsePolicyEngine.validate_synthetic_provenance(
            session,
            detection_record=recommendation.detection_record,
            recommendation=recommendation,
            target_type=recommendation.target_type,
            target_value=recommendation.target_value,
        )
    except ResponseProvenanceError as exc:
        rejection_reasons.append(str(exc))

    prediction = (
        recommendation.detection_record.prediction
        if recommendation.detection_record is not None
        else (recommendation.alert.prediction if recommendation.alert is not None else "")
    )
    try:
        ResponsePolicyEngine.validate_action_schema(
            chosen_action,
            recommendation.target_type,
            recommendation.target_value,
            prediction=prediction,
        )
    except ResponsePolicyError as exc:
        rejection_reasons.append(str(exc))

    overlapping = 0
    if session is not None:
        overlapping = ThreatResponseAction.objects.filter(
            capture_session=session,
            target_value=recommendation.target_value,
            state=ResponseLifecycleState.SIMULATED,
            expires_at__gt=timezone.now(),
        ).count()

    now = timezone.now()
    effect_map = {
        SupportedResponseAction.SIMULATE_BLOCK_SOURCE: f"Mark synthetic events from {recommendation.target_value} as SIMULATED_BLOCKED",
        SupportedResponseAction.SIMULATE_QUARANTINE_FLOW: f"Mark synthetic flow {recommendation.target_value} as SIMULATED_QUARANTINED",
        SupportedResponseAction.SIMULATE_RATE_LIMIT_SOURCE: f"Apply deterministic virtual rate limit to {recommendation.target_value}",
        SupportedResponseAction.SIMULATE_MONITOR_ONLY: f"Record MONITORED events for {recommendation.target_value} without blocking",
    }

    return {
        "disclaimer": SIMULATION_DISCLAIMER,
        "policy_version": RESPONSE_POLICY_VERSION,
        "recommendation_id": recommendation.id,
        "proposed_action": chosen_action,
        "detection_id": recommendation.detection_record_id,
        "alert_id": recommendation.alert_id,
        "capture_session_id": session.session_id if session else None,
        "capture_source": session.capture_source if session else None,
        "target_type": recommendation.target_type,
        "target_value": recommendation.target_value,
        "intended_virtual_effect": effect_map.get(chosen_action, "Unsupported action"),
        "ttl_seconds": bounded_ttl,
        "projected_expires_at": (now + timedelta(seconds=bounded_ttl)).isoformat(),
        "overlapping_active_policies": overlapping,
        "permitted": len(rejection_reasons) == 0,
        "rejection_reasons": rejection_reasons,
    }


class ResponseApprovalService:
    """Human-in-the-loop administrator approval and rejection workflow."""

    @staticmethod
    def create_action_from_recommendation(
        *,
        recommendation: ThreatResponseRecommendation,
        actor,
        capture_session: Optional[CaptureSession] = None,
        action_type: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
        idempotency_key: Optional[str] = None,
    ) -> ThreatResponseAction:
        key = str(idempotency_key or uuid.uuid4())
        existing = ThreatResponseAction.objects.filter(idempotency_key=key).first()
        if existing is not None:
            return existing

        session = capture_session or recommendation.capture_session
        dry_run = run_dry_run(
            recommendation=recommendation,
            capture_session=session,
            action_type=action_type,
            ttl_seconds=ttl_seconds,
        )
        if not dry_run["permitted"]:
            raise ResponsePolicyError("; ".join(dry_run["rejection_reasons"]))

        bounded_ttl = dry_run["ttl_seconds"]
        chosen_action = dry_run["proposed_action"]

        action = ThreatResponseAction.objects.create(
            recommendation=recommendation,
            action_type=chosen_action,
            target_type=recommendation.target_type,
            target_value=recommendation.target_value,
            capture_session=session,
            capture_source_snapshot=session.capture_source,
            state=ResponseLifecycleState.PENDING_APPROVAL,
            policy_version=RESPONSE_POLICY_VERSION,
            dry_run_summary=dry_run,
            dry_run_passed=True,
            ttl_seconds=bounded_ttl,
            idempotency_key=key,
            created_by=actor if (actor and getattr(actor, "is_authenticated", False)) else None,
        )
        _audit(
            actor,
            f"P6 response action queued for approval ({chosen_action}) [session={session.session_id}]",
            f"ResponseAction-{action.id}",
        )
        return action

    @staticmethod
    def approve_action(
        *,
        action: ThreatResponseAction,
        actor,
        reason: str,
        ttl_seconds: Optional[int] = None,
    ) -> ThreatResponseAction:
        clean_reason = str(reason or "").strip()
        if not clean_reason:
            raise ResponsePolicyError("A nonblank administrator approval reason is required.")

        with transaction.atomic():
            locked = ThreatResponseAction.objects.select_for_update().select_related(
                "capture_session", "recommendation", "recommendation__detection_record"
            ).get(pk=action.pk)

            if locked.state == ResponseLifecycleState.APPROVED:
                return locked
            if locked.state != ResponseLifecycleState.PENDING_APPROVAL:
                raise ResponsePolicyError(
                    f"Only PENDING_APPROVAL actions can be approved (current: '{locked.state}')."
                )
            if not locked.dry_run_passed:
                raise ResponsePolicyError("Successful dry-run evaluation is required before approval.")

            ResponsePolicyEngine.validate_synthetic_provenance(
                locked.capture_session,
                detection_record=locked.recommendation.detection_record,
                recommendation=locked.recommendation,
                target_type=locked.target_type,
                target_value=locked.target_value,
            )

            bounded_ttl = _bound_ttl(ttl_seconds if ttl_seconds is not None else locked.ttl_seconds)
            now = timezone.now()
            locked.state = ResponseLifecycleState.APPROVED
            locked.ttl_seconds = bounded_ttl
            locked.reason = clean_reason
            locked.approved_by = actor
            locked.approved_at = now
            locked.expires_at = now + timedelta(seconds=bounded_ttl)
            locked.save(
                update_fields=[
                    "state",
                    "ttl_seconds",
                    "reason",
                    "approved_by",
                    "approved_at",
                    "expires_at",
                ]
            )
            _audit(
                actor,
                f"P6 response action APPROVED ({locked.action_type}) [session={locked.capture_session.session_id}]",
                f"ResponseAction-{locked.id}",
            )
            return locked

    @staticmethod
    def reject_action(*, action: ThreatResponseAction, actor, reason: str) -> ThreatResponseAction:
        clean_reason = str(reason or "").strip()
        if not clean_reason:
            raise ResponsePolicyError("A nonblank rejection reason is required.")

        with transaction.atomic():
            locked = ThreatResponseAction.objects.select_for_update().select_related("capture_session").get(pk=action.pk)
            if locked.state == ResponseLifecycleState.REJECTED:
                return locked
            if locked.state not in (
                ResponseLifecycleState.PENDING_APPROVAL,
                ResponseLifecycleState.APPROVED,
            ):
                raise ResponsePolicyError(
                    f"Cannot reject action in state '{locked.state}'."
                )
            locked.state = ResponseLifecycleState.REJECTED
            locked.rejection_reason = clean_reason
            locked.save(update_fields=["state", "rejection_reason"])
            _audit(
                actor,
                f"P6 response action REJECTED ({locked.action_type}): {clean_reason}",
                f"ResponseAction-{locked.id}",
            )
            return locked


class ResponseExecutionService:
    """Executes only explicitly approved, non-expired, synthetic-lab actions."""

    @staticmethod
    def execute_action(*, action: ThreatResponseAction, actor) -> ThreatResponseAction:
        with transaction.atomic():
            locked = ThreatResponseAction.objects.select_for_update().select_related(
                "capture_session", "recommendation", "recommendation__detection_record"
            ).get(pk=action.pk)

            now = timezone.now()
            if locked.state == ResponseLifecycleState.SIMULATED:
                if locked.expires_at and now >= locked.expires_at:
                    locked.state = ResponseLifecycleState.EXPIRED
                    locked.expired_at = now
                    locked.save(update_fields=["state", "expired_at"])
                    raise ResponsePolicyError("Simulated action has expired.")
                return locked

            if locked.state != ResponseLifecycleState.APPROVED:
                raise ResponsePolicyError(
                    f"Only APPROVED actions can be executed (current: '{locked.state}')."
                )

            if locked.expires_at and now >= locked.expires_at:
                locked.state = ResponseLifecycleState.EXPIRED
                locked.expired_at = now
                locked.save(update_fields=["state", "expired_at"])
                raise ResponsePolicyError("Approval window has expired before execution.")

            ResponsePolicyEngine.validate_synthetic_provenance(
                locked.capture_session,
                detection_record=locked.recommendation.detection_record,
                recommendation=locked.recommendation,
                target_type=locked.target_type,
                target_value=locked.target_value,
            )

            locked.state = ResponseLifecycleState.SIMULATED
            locked.executed_by = actor
            locked.executed_at = now
            locked.expires_at = now + timedelta(seconds=locked.ttl_seconds)
            locked.save(update_fields=["state", "executed_by", "executed_at", "expires_at"])

            _audit(
                actor,
                f"P6 response action SIMULATED ({locked.action_type}) "
                f"[session={locked.capture_session.session_id}, ttl={locked.ttl_seconds}s]",
                f"ResponseAction-{locked.id}",
            )
            return locked


class ResponseExpiryService:
    """Synchronous TTL expiration and idempotent session-scoped rollback."""

    @staticmethod
    def expire_due_actions() -> int:
        now = timezone.now()
        return ThreatResponseAction.objects.filter(
            state__in=(ResponseLifecycleState.APPROVED, ResponseLifecycleState.SIMULATED),
            expires_at__lte=now,
        ).update(state=ResponseLifecycleState.EXPIRED, expired_at=now)

    @staticmethod
    def rollback_action(*, action: ThreatResponseAction, actor, reason: str) -> ThreatResponseAction:
        clean_reason = str(reason or "").strip()
        if not clean_reason:
            raise ResponsePolicyError("A nonblank rollback reason is required.")

        with transaction.atomic():
            locked = ThreatResponseAction.objects.select_for_update().select_related("capture_session").get(pk=action.pk)
            if locked.state == ResponseLifecycleState.ROLLED_BACK:
                return locked
            if locked.state not in (
                ResponseLifecycleState.SIMULATED,
                ResponseLifecycleState.APPROVED,
            ):
                raise ResponsePolicyError(
                    f"Cannot roll back action in state '{locked.state}'."
                )

            locked.state = ResponseLifecycleState.ROLLED_BACK
            locked.rolled_back_by = actor
            locked.rolled_back_at = timezone.now()
            locked.rollback_reason = clean_reason
            locked.save(
                update_fields=["state", "rolled_back_by", "rolled_back_at", "rollback_reason"]
            )
            _audit(
                actor,
                f"P6 response action ROLLED_BACK ({locked.action_type}) "
                f"[session={locked.capture_session.session_id}]: {clean_reason}",
                f"ResponseAction-{locked.id}",
            )
            return locked
