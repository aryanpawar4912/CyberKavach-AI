"""
P7-D: Configurable Data Retention and Safe Cleanup Service.

Design Guarantees:
- Dry-run is the safe default; execution requires explicit `execute=True`.
- Per-category configurable retention periods via `settings.CYBERKAVACH_RETENTION_DAYS`.
- Protects active investigations, unresolved alerts/incidents, active capture sessions,
  approved/active/deployed models, and immutable audit history.
- Preserves relational integrity and logs cleanup operations to AuditLog.
"""

from __future__ import annotations

import json
import os
from datetime import timedelta
from typing import Any, Dict, List, Optional

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from alerts.models import SecurityAlert
from audit.models import AuditLog
from detection.models import DetectionRecord, LiveDetection
from incidents.models import Incident
from machine_learning.models import ModelDeploymentHistory, ModelDeploymentTarget, ModelLifecycleState, TrainedModel
from network.models import CaptureSession
from response.models import ResponseLifecycleState, ThreatResponseAction


DEFAULT_RETENTION_DAYS: Dict[str, int] = {
    "detection_records": 90,
    "live_detections": 30,
    "resolved_alerts": 180,
    "closed_incidents": 365,
    "capture_sessions": 90,
    "response_actions": 180,
    "audit_logs": 0,          # 0 = retained indefinitely (protected)
    "unpromoted_models": 0,   # 0 = retained indefinitely unless configured
}


ENV_VAR_CATEGORY_MAP = {
    "RETENTION_DAYS_DETECTIONS": "detection_records",
    "RETENTION_DAYS_LIVE_DETECTIONS": "live_detections",
    "RETENTION_DAYS_RESOLVED_ALERTS": "resolved_alerts",
    "RETENTION_DAYS_CLOSED_INCIDENTS": "closed_incidents",
    "RETENTION_DAYS_CAPTURE_SESSIONS": "capture_sessions",
    "RETENTION_DAYS_RESPONSE_ACTIONS": "response_actions",
    "RETENTION_DAYS_AUDIT_LOGS": "audit_logs",
    "RETENTION_DAYS_UNPROMOTED_MODELS": "unpromoted_models",
}


class RetentionPolicyError(ValueError):
    """Raised when retention configuration contains invalid or negative values."""


def _parse_non_negative_int(val: Any, name: str) -> int:
    if val is None or isinstance(val, bool):
        raise RetentionPolicyError(f"Invalid retention value for '{name}': {val!r}")
    try:
        parsed = int(val)
    except (TypeError, ValueError) as exc:
        raise RetentionPolicyError(f"Retention value for '{name}' must be an integer, got {val!r}.") from exc
    if parsed < 0:
        raise RetentionPolicyError(f"Retention value for '{name}' must be >= 0, got {parsed}.")
    return parsed


def get_retention_policy(overrides: Optional[Dict[str, int]] = None) -> Dict[str, int]:
    policy = dict(DEFAULT_RETENTION_DAYS)
    configured = getattr(settings, "CYBERKAVACH_RETENTION_DAYS", None)
    if isinstance(configured, dict):
        for k, v in configured.items():
            if k in policy:
                policy[k] = _parse_non_negative_int(v, k)

    env_json = os.getenv("CYBERKAVACH_RETENTION_DAYS", "").strip()
    if env_json:
        try:
            parsed_json = json.loads(env_json)
        except Exception as exc:
            raise RetentionPolicyError(f"CYBERKAVACH_RETENTION_DAYS must be valid JSON: {exc}") from exc
        if not isinstance(parsed_json, dict):
            raise RetentionPolicyError("CYBERKAVACH_RETENTION_DAYS JSON must be an object.")
        for k, v in parsed_json.items():
            if k in policy:
                policy[k] = _parse_non_negative_int(v, k)

    for env_name, cat in ENV_VAR_CATEGORY_MAP.items():
        raw = os.getenv(env_name)
        if raw is not None and raw.strip() != "":
            policy[cat] = _parse_non_negative_int(raw.strip(), env_name)

    if overrides:
        for k, v in overrides.items():
            if k in policy:
                policy[k] = _parse_non_negative_int(v, k)
    return policy


def run_retention(
    *,
    execute: bool = False,
    policy_overrides: Optional[Dict[str, int]] = None,
    actor_username: str = "system",
) -> Dict[str, Any]:
    """
    Evaluate (dry-run) or execute configurable data retention across categories.
    """
    policy = get_retention_policy(policy_overrides)
    now = timezone.now()
    categories: List[Dict[str, Any]] = []
    total_deleted = 0

    def _cutoff(days: int):
        return now - timedelta(days=days)

    # 1. LiveDetection
    days = policy["live_detections"]
    total_live = LiveDetection.objects.count()
    if days > 0:
        qs = LiveDetection.objects.filter(detected_at__lt=_cutoff(days), alert__isnull=True)
        elig = qs.count()
        prot = total_live - elig
        deleted = qs.delete()[0] if execute and elig else 0
    else:
        elig, prot, deleted = 0, total_live, 0
    total_deleted += deleted
    categories.append({
        "category": "live_detections",
        "retention_days": days,
        "eligible": elig,
        "protected": prot,
        "deleted": deleted,
        "estimated_bytes": elig * 256,
    })

    # 2. Resolved/dismissed/false_positive SecurityAlert (never 'new' or 'investigating')
    days = policy["resolved_alerts"]
    total_alerts = SecurityAlert.objects.count()
    if days > 0:
        qs = SecurityAlert.objects.filter(
            updated_at__lt=_cutoff(days),
            status__in=("resolved", "dismissed", "false_positive"),
            audit_history__isnull=True,
            response_recommendations__isnull=True,
        )
        elig = qs.count()
        prot = total_alerts - elig
        deleted = qs.delete()[0] if execute and elig else 0
    else:
        elig, prot, deleted = 0, total_alerts, 0
    total_deleted += deleted
    categories.append({
        "category": "resolved_alerts",
        "retention_days": days,
        "eligible": elig,
        "protected": prot,
        "deleted": deleted,
        "estimated_bytes": elig * 512,
    })

    # 3. Closed Incidents (never open/active investigations)
    days = policy["closed_incidents"]
    total_inc = Incident.objects.count()
    if days > 0:
        qs = Incident.objects.filter(
            updated_at__lt=_cutoff(days),
            status__in=("resolved", "closed"),
        )
        elig = qs.count()
        prot = total_inc - elig
        deleted = qs.delete()[0] if execute and elig else 0
    else:
        elig, prot, deleted = 0, total_inc, 0
    total_deleted += deleted
    categories.append({
        "category": "closed_incidents",
        "retention_days": days,
        "eligible": elig,
        "protected": prot,
        "deleted": deleted,
        "estimated_bytes": elig * 768,
    })

    # 4. DetectionRecord (protect records linked to alerts or response recommendations)
    days = policy["detection_records"]
    total_det = DetectionRecord.objects.count()
    if days > 0:
        qs = DetectionRecord.objects.filter(
            timestamp__lt=_cutoff(days),
            alerts__isnull=True,
            response_recommendations__isnull=True,
        )
        elig = qs.count()
        prot = total_det - elig
        deleted = qs.delete()[0] if execute and elig else 0
    else:
        elig, prot, deleted = 0, total_det, 0
    total_deleted += deleted
    categories.append({
        "category": "detection_records",
        "retention_days": days,
        "eligible": elig,
        "protected": prot,
        "deleted": deleted,
        "estimated_bytes": elig * 512,
    })

    # 5. Terminal ThreatResponseAction (protect PENDING_APPROVAL, APPROVED, SIMULATED)
    days = policy["response_actions"]
    total_resp = ThreatResponseAction.objects.count()
    if days > 0:
        qs = ThreatResponseAction.objects.filter(
            created_at__lt=_cutoff(days),
            state__in=(
                ResponseLifecycleState.EXPIRED,
                ResponseLifecycleState.ROLLED_BACK,
                ResponseLifecycleState.REJECTED,
            ),
            simulation_events__isnull=True,
        )
        elig = qs.count()
        prot = total_resp - elig
        deleted = qs.delete()[0] if execute and elig else 0
    else:
        elig, prot, deleted = 0, total_resp, 0
    total_deleted += deleted
    categories.append({
        "category": "response_actions",
        "retention_days": days,
        "eligible": elig,
        "protected": prot,
        "deleted": deleted,
        "estimated_bytes": elig * 512,
    })

    # 6. Inactive CaptureSession (protect active sessions and sessions with response actions/recs)
    days = policy["capture_sessions"]
    total_sess = CaptureSession.objects.count()
    if days > 0:
        qs = CaptureSession.objects.filter(
            last_health_check_at__lt=_cutoff(days),
            is_active=False,
            response_actions__isnull=True,
            response_recommendations__isnull=True,
        )
        elig = qs.count()
        prot = total_sess - elig
        deleted = qs.delete()[0] if execute and elig else 0
    else:
        elig, prot, deleted = 0, total_sess, 0
    total_deleted += deleted
    categories.append({
        "category": "capture_sessions",
        "retention_days": days,
        "eligible": elig,
        "protected": prot,
        "deleted": deleted,
        "estimated_bytes": elig * 512,
    })

    # 7. Unpromoted / Rejected / Failed TrainedModel (NEVER delete APPROVED, ACTIVE, RETIRED, or deployed)
    days = policy["unpromoted_models"]
    total_models = TrainedModel.objects.count()
    if days > 0:
        protected_ids = set(
            ModelDeploymentTarget.objects.exclude(active_trained_model__isnull=True).values_list(
                "active_trained_model_id", flat=True
            )
        ) | set(
            ModelDeploymentHistory.objects.exclude(trained_model__isnull=True).values_list(
                "trained_model_id", flat=True
            )
        )
        qs = TrainedModel.objects.filter(
            trained_at__lt=_cutoff(days),
            lifecycle_state__in=(
                ModelLifecycleState.DRAFT,
                ModelLifecycleState.TRAINING_FAILED,
                ModelLifecycleState.REJECTED,
            ),
        ).exclude(pk__in=protected_ids)
        elig = qs.count()
        prot = total_models - elig
        deleted = qs.delete()[0] if execute and elig else 0
    else:
        elig, prot, deleted = 0, total_models, 0
    total_deleted += deleted
    categories.append({
        "category": "unpromoted_models",
        "retention_days": days,
        "eligible": elig,
        "protected": prot,
        "deleted": deleted,
        "estimated_bytes": elig * 4096,
    })

    # 8. AuditLog (protected by default; 0 = never auto-deleted)
    total_audit = AuditLog.objects.count()
    categories.append({
        "category": "audit_logs",
        "retention_days": policy["audit_logs"],
        "eligible": 0,
        "protected": total_audit,
        "deleted": 0,
        "estimated_bytes": 0,
    })

    if execute:
        with transaction.atomic():
            AuditLog.objects.create(
                actor=actor_username,
                action=f"P7 retention cleanup executed (deleted={total_deleted} records)",
                object_id="RetentionPolicy",
                outcome="success",
            )

    return {
        "mode": "execute" if execute else "dry_run",
        "evaluated_at": now.isoformat(),
        "total_eligible": sum(c["eligible"] for c in categories),
        "total_protected": sum(c["protected"] for c in categories),
        "total_deleted": total_deleted,
        "estimated_reclaimable_bytes": sum(c["estimated_bytes"] for c in categories),
        "categories": categories,
    }
