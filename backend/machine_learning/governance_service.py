"""
Governed Supervised Model Lifecycle Service for CyberKavach AI (P5).

Implements:
- Immutable SHA-256 artifact verification
- Deployment-target schema & taxonomy compatibility checks
- Versioned evaluation policy gates (critical failures vs overridable warnings)
- Explicit administrative approval / rejection (separate from activation)
- Transactional, single-active-per-target activation & verified rollback
- Immutable ModelDeploymentHistory & AuditLog recording

Design Guarantees:
- Training, evaluation, and approval NEVER automatically activate a model.
- ExperimentalAnomalyModel (P3) is completely excluded from supervised deployment.
- The pinned Random Forest v2 baseline remains the default until an approved,
  compatible, SHA-verified candidate is explicitly activated.
"""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from audit.models import AuditLog
from .inference_service import (
    BENCHMARK_8_FEATURES,
    EXPECTED_CLASSES,
    PINNED_MODEL_SHA256,
    InferenceService,
    resolve_default_model_path,
)
from .models import (
    ModelDeploymentHistory,
    ModelDeploymentTarget,
    ModelLifecycleState,
    TrainedModel,
)

APPROVAL_POLICY_VERSION = "v1.0-cicids8"
LIVE_DEPLOYMENT_TARGET = "live_cicids2017_8feat"


class GovernanceError(ValueError):
    """Base error for model governance & lifecycle transitions."""


class GovernanceIntegrityError(GovernanceError):
    """Raised when artifact file is missing, corrupt, or fails SHA-256 verification."""


class GovernanceCompatibilityError(GovernanceError):
    """Raised when model schema, features, or classes do not match the deployment target."""


class GovernancePolicyError(GovernanceError):
    """Raised when evaluation evidence or approval policy gates fail."""


def _compute_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest().lower()


from .path_guard import (
    ArtifactPathError,
    get_approved_artifact_roots,
    validate_approved_artifact_path as _validate_path_raw,
)


def validate_approved_artifact_path(
    artifact_path: Optional[str],
    *,
    allow_temp_in_tests: bool = True,
) -> Path:
    """Reject path traversal, null bytes, and artifacts outside approved storage locations."""
    try:
        return _validate_path_raw(artifact_path, allow_temp_in_tests=allow_temp_in_tests)
    except ArtifactPathError as exc:
        raise GovernanceIntegrityError(str(exc)) from exc


def verify_artifact_file(artifact_path: Optional[str], expected_sha256: Optional[str]) -> Dict[str, Any]:
    """Verify artifact path allowlist, existence, SHA-256 checksum, and joblib bundle structure."""
    resolved_path = validate_approved_artifact_path(artifact_path)
    if not resolved_path.is_file():
        raise GovernanceIntegrityError("Model artifact file is missing on disk.")
    if not expected_sha256:
        raise GovernanceIntegrityError("Model artifact SHA-256 fingerprint is missing.")

    actual_sha = _compute_sha256(str(resolved_path))
    if actual_sha != str(expected_sha256).strip().lower():
        raise GovernanceIntegrityError(
            f"Artifact SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}."
        )

    try:
        bundle = joblib.load(str(resolved_path))
    except Exception as exc:
        raise GovernanceIntegrityError(f"Corrupt or unreadable model artifact: {exc}") from exc

    if not isinstance(bundle, dict) or "model" not in bundle or "features" not in bundle or "classes" not in bundle:
        raise GovernanceIntegrityError("Model artifact bundle is missing required keys.")

    return {"verified": True, "sha256": actual_sha, "bundle": bundle}


def verify_all_registered_artifacts() -> Dict[str, Any]:
    """Verify the pinned RF v2 baseline and all non-demo TrainedModel records."""
    results: List[Dict[str, Any]] = []
    pinned_path = str(resolve_default_model_path())
    try:
        verify_artifact_file(pinned_path, PINNED_MODEL_SHA256)
        results.append({
            "identifier": "pinned_baseline_v2_validated",
            "relative_path": "phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib",
            "sha256": PINNED_MODEL_SHA256,
            "lifecycle_state": "PINNED_BASELINE",
            "verified": True,
            "error": "",
        })
    except GovernanceIntegrityError as exc:
        results.append({
            "identifier": "pinned_baseline_v2_validated",
            "relative_path": "phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib",
            "sha256": PINNED_MODEL_SHA256,
            "lifecycle_state": "PINNED_BASELINE",
            "verified": False,
            "error": str(exc),
        })

    for tm in TrainedModel.objects.exclude(dataset__is_demo=True).select_related("dataset").order_by("id"):
        try:
            ver = verify_artifact_file(tm.artifact_path, tm.artifact_sha256)
            results.append({
                "identifier": f"trained_model_{tm.id}",
                "model_version": tm.model_version,
                "sha256": ver["sha256"],
                "lifecycle_state": tm.lifecycle_state,
                "verified": True,
                "error": "",
            })
        except GovernanceIntegrityError as exc:
            results.append({
                "identifier": f"trained_model_{tm.id}",
                "model_version": tm.model_version,
                "sha256": tm.artifact_sha256,
                "lifecycle_state": tm.lifecycle_state,
                "verified": False,
                "error": str(exc),
            })

    all_ok = all(item["verified"] for item in results)
    return {"all_verified": all_ok, "checked_at": timezone.now().isoformat(), "artifacts": results}


def check_deployment_compatibility(
    trained_model: TrainedModel,
    target_key: str = LIVE_DEPLOYMENT_TARGET,
    bundle: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Verify whether `trained_model` satisfies the specified deployment target contract."""
    if target_key != LIVE_DEPLOYMENT_TARGET:
        raise GovernanceCompatibilityError(f"Unsupported deployment target '{target_key}'.")

    reasons: List[str] = []
    schema_type = getattr(trained_model.dataset, "schema_type", None) if trained_model.dataset else None
    if schema_type != "cicids2017":
        reasons.append(
            f"Dataset schema '{schema_type}' is incompatible with '{LIVE_DEPLOYMENT_TARGET}' (requires 'cicids2017')."
        )

    features = [str(f).strip() for f in (trained_model.features_used or [])]
    if features != BENCHMARK_8_FEATURES:
        reasons.append("Ordered feature list does not match the 8-feature CICIDS2017 live contract.")

    classes_sorted = sorted(str(c).strip() for c in (trained_model.target_classes or []))
    expected_classes_sorted = sorted(str(c).strip() for c in EXPECTED_CLASSES)
    if classes_sorted != expected_classes_sorted:
        reasons.append(
            f"Class taxonomy {classes_sorted} does not match expected {expected_classes_sorted}."
        )

    if bundle is not None:
        est = bundle.get("model")
        if est is None or not hasattr(est, "predict") or not hasattr(est, "predict_proba"):
            reasons.append("Estimator lacks required predict() and predict_proba() methods.")
        bundle_features = [str(f).strip() for f in (bundle.get("features") or [])]
        if bundle_features != BENCHMARK_8_FEATURES:
            reasons.append("Artifact bundle features do not match the 8-feature contract.")

    compatible = len(reasons) == 0
    return {
        "compatible": compatible,
        "target_key": target_key,
        "reasons": reasons,
    }


def evaluate_approval_policy(
    trained_model: TrainedModel,
    target_key: str = LIVE_DEPLOYMENT_TARGET,
    min_balanced_accuracy: float = 0.70,
    max_benign_fpr: float = 0.10,
) -> Dict[str, Any]:
    """
    Evaluate required evidence, integrity, compatibility, and configurable performance gates.
    Critical failures CANNOT be overridden; performance warnings CAN be overridden with justification.
    """
    critical_failures: List[str] = []
    performance_warnings: List[str] = []

    if trained_model.lifecycle_state == ModelLifecycleState.TRAINING_FAILED:
        critical_failures.append("Model training failed.")

    if trained_model.evaluation_type != "held_out_test" or trained_model.evaluation_timestamp is None:
        critical_failures.append("Model has not completed held-out test evaluation.")

    if not trained_model.confusion_matrix or not trained_model.per_class_metrics:
        critical_failures.append("Evaluation evidence is missing confusion_matrix or per_class_metrics.")

    bundle = None
    try:
        ver = verify_artifact_file(trained_model.artifact_path, trained_model.artifact_sha256)
        bundle = ver["bundle"]
    except GovernanceIntegrityError as exc:
        critical_failures.append(str(exc))

    compat = check_deployment_compatibility(trained_model, target_key=target_key, bundle=bundle)
    if not compat["compatible"]:
        critical_failures.extend(compat["reasons"])

    meta = trained_model.training_metadata or {}
    bal_acc = meta.get("balanced_accuracy")
    benign_fpr = meta.get("benign_false_positive_rate")
    converged = meta.get("converged")

    if isinstance(bal_acc, (int, float)) and bal_acc < min_balanced_accuracy:
        performance_warnings.append(
            f"Balanced accuracy {bal_acc:.3f} is below policy advisory threshold {min_balanced_accuracy:.3f}."
        )
    if isinstance(benign_fpr, (int, float)) and benign_fpr > max_benign_fpr:
        performance_warnings.append(
            f"Benign false-positive rate {benign_fpr:.3f} exceeds advisory threshold {max_benign_fpr:.3f}."
        )
    if converged is False:
        performance_warnings.append("Model training reported incomplete convergence.")

    return {
        "policy_version": APPROVAL_POLICY_VERSION,
        "passed_critical": len(critical_failures) == 0,
        "passed_all": len(critical_failures) == 0 and len(performance_warnings) == 0,
        "critical_failures": critical_failures,
        "performance_warnings": performance_warnings,
        "compatible_with_live_target": compat["compatible"],
    }


def _record_history_and_audit(
    *,
    target_key: str,
    event_type: str,
    trained_model: Optional[TrainedModel],
    model_version: str,
    artifact_sha256: str,
    actor,
    reason: str = "",
    previous_model_version: str = "",
    previous_artifact_sha256: str = "",
    is_active_deployment: bool = False,
) -> ModelDeploymentHistory:
    actor_name = actor.username if (actor and getattr(actor, "is_authenticated", False)) else "system"
    hist = ModelDeploymentHistory.objects.create(
        target_key=target_key,
        event_type=event_type,
        trained_model=trained_model,
        model_version=model_version,
        artifact_sha256=artifact_sha256,
        previous_model_version=previous_model_version,
        previous_artifact_sha256=previous_artifact_sha256,
        actor=actor if (actor and getattr(actor, "is_authenticated", False)) else None,
        actor_username=actor_name,
        policy_version=APPROVAL_POLICY_VERSION,
        reason=reason,
        is_active_deployment=is_active_deployment,
    )
    AuditLog.objects.create(
        actor=actor_name,
        action=f"Model governance {event_type}: {model_version} ({target_key})",
        object_id=f"Model-{trained_model.id}" if trained_model else f"Target-{target_key}",
        outcome="failure" if "FAILED" in event_type else "success",
    )
    return hist


def submit_for_approval(trained_model: TrainedModel, actor) -> TrainedModel:
    if trained_model.lifecycle_state not in (
        ModelLifecycleState.CANDIDATE,
        ModelLifecycleState.EVALUATED,
    ):
        raise GovernanceError(
            f"Cannot submit model in state '{trained_model.lifecycle_state}' for approval."
        )
    policy = evaluate_approval_policy(trained_model)
    if not policy["passed_critical"]:
        _record_history_and_audit(
            target_key=LIVE_DEPLOYMENT_TARGET,
            event_type="COMPATIBILITY_FAILED",
            trained_model=trained_model,
            model_version=trained_model.model_version,
            artifact_sha256=trained_model.artifact_sha256,
            actor=actor,
            reason="; ".join(policy["critical_failures"]),
        )
        raise GovernancePolicyError("; ".join(policy["critical_failures"]))

    trained_model.lifecycle_state = ModelLifecycleState.EVALUATED
    trained_model.policy_version = APPROVAL_POLICY_VERSION
    trained_model.deployment_target = LIVE_DEPLOYMENT_TARGET
    trained_model.save(update_fields=["lifecycle_state", "policy_version", "deployment_target"])
    _record_history_and_audit(
        target_key=LIVE_DEPLOYMENT_TARGET,
        event_type="SUBMITTED",
        trained_model=trained_model,
        model_version=trained_model.model_version,
        artifact_sha256=trained_model.artifact_sha256,
        actor=actor,
        reason="Submitted for administrator approval.",
    )
    return trained_model


def approve_model(
    trained_model: TrainedModel,
    actor,
    justification: str = "",
    override_justification: str = "",
) -> TrainedModel:
    if trained_model.lifecycle_state not in (
        ModelLifecycleState.EVALUATED,
        ModelLifecycleState.CANDIDATE,
    ):
        raise GovernanceError(
            f"Only EVALUATED or CANDIDATE models can be approved (current: '{trained_model.lifecycle_state}')."
        )

    policy = evaluate_approval_policy(trained_model)
    if not policy["passed_critical"]:
        _record_history_and_audit(
            target_key=LIVE_DEPLOYMENT_TARGET,
            event_type="INTEGRITY_FAILED",
            trained_model=trained_model,
            model_version=trained_model.model_version,
            artifact_sha256=trained_model.artifact_sha256,
            actor=actor,
            reason="; ".join(policy["critical_failures"]),
        )
        raise GovernancePolicyError("; ".join(policy["critical_failures"]))

    if policy["performance_warnings"] and not str(override_justification or "").strip():
        raise GovernancePolicyError(
            "Policy performance warnings present; nonblank override_justification is required: "
            + "; ".join(policy["performance_warnings"])
        )

    if policy["performance_warnings"]:
        _record_history_and_audit(
            target_key=LIVE_DEPLOYMENT_TARGET,
            event_type="POLICY_OVERRIDE",
            trained_model=trained_model,
            model_version=trained_model.model_version,
            artifact_sha256=trained_model.artifact_sha256,
            actor=actor,
            reason=str(override_justification).strip(),
        )

    trained_model.lifecycle_state = ModelLifecycleState.APPROVED
    trained_model.approved_by = actor
    trained_model.approved_at = timezone.now()
    trained_model.approval_notes = str(justification or override_justification or "Approved by administrator.").strip()
    trained_model.policy_version = APPROVAL_POLICY_VERSION
    trained_model.deployment_target = LIVE_DEPLOYMENT_TARGET
    trained_model.save(
        update_fields=[
            "lifecycle_state",
            "approved_by",
            "approved_at",
            "approval_notes",
            "policy_version",
            "deployment_target",
        ]
    )
    _record_history_and_audit(
        target_key=LIVE_DEPLOYMENT_TARGET,
        event_type="APPROVED",
        trained_model=trained_model,
        model_version=trained_model.model_version,
        artifact_sha256=trained_model.artifact_sha256,
        actor=actor,
        reason=trained_model.approval_notes,
    )
    return trained_model


def reject_model(trained_model: TrainedModel, actor, reason: str) -> TrainedModel:
    clean_reason = str(reason or "").strip()
    if not clean_reason:
        raise GovernanceError("A nonblank rejection reason is required.")
    if trained_model.lifecycle_state == ModelLifecycleState.ACTIVE:
        raise GovernanceError("Cannot reject an currently ACTIVE deployment; roll back or retire it first.")

    trained_model.lifecycle_state = ModelLifecycleState.REJECTED
    trained_model.rejection_reason = clean_reason
    trained_model.save(update_fields=["lifecycle_state", "rejection_reason"])
    _record_history_and_audit(
        target_key=trained_model.deployment_target or LIVE_DEPLOYMENT_TARGET,
        event_type="REJECTED",
        trained_model=trained_model,
        model_version=trained_model.model_version,
        artifact_sha256=trained_model.artifact_sha256,
        actor=actor,
        reason=clean_reason,
    )
    return trained_model


def get_or_init_deployment_target(target_key: str = LIVE_DEPLOYMENT_TARGET) -> ModelDeploymentTarget:
    default_path = str(resolve_default_model_path())
    target, _ = ModelDeploymentTarget.objects.get_or_create(
        target_key=target_key,
        defaults={
            "description": "CICIDS2017 8-feature live network intrusion detection target",
            "active_trained_model": None,
            "active_artifact_path": default_path,
            "active_artifact_sha256": PINNED_MODEL_SHA256,
            "active_model_version": "v2_validated",
            "is_pinned_baseline": True,
        },
    )
    return target


def resolve_active_deployment(target_key: str = LIVE_DEPLOYMENT_TARGET) -> Dict[str, Any]:
    """Return authoritative active artifact path, SHA-256, version, and baseline status."""
    target = ModelDeploymentTarget.objects.filter(target_key=target_key).select_related("active_trained_model").first()
    if target is None or target.is_pinned_baseline or not target.active_artifact_path:
        return {
            "target_key": target_key,
            "artifact_path": str(resolve_default_model_path()),
            "artifact_sha256": PINNED_MODEL_SHA256,
            "model_version": "v2_validated",
            "trained_model_id": None,
            "is_pinned_baseline": True,
        }
    if (
        target.active_trained_model is not None
        and target.active_trained_model.lifecycle_state != ModelLifecycleState.ACTIVE
    ):
        raise GovernanceIntegrityError(
            f"Deployment target '{target_key}' points to non-ACTIVE model "
            f"('{target.active_trained_model.lifecycle_state}')."
        )
    return {
        "target_key": target_key,
        "artifact_path": target.active_artifact_path,
        "artifact_sha256": target.active_artifact_sha256,
        "model_version": target.active_model_version,
        "trained_model_id": target.active_trained_model_id,
        "is_pinned_baseline": False,
    }


def activate_model(
    trained_model: TrainedModel,
    actor,
    target_key: str = LIVE_DEPLOYMENT_TARGET,
    reason: str = "",
) -> ModelDeploymentTarget:
    """Transactionally activate an APPROVED, SHA-verified, compatible model."""
    failed_reason = None
    failed_model_version = trained_model.model_version
    failed_sha = trained_model.artifact_sha256

    with transaction.atomic():
        locked_model = TrainedModel.objects.select_for_update().select_related("dataset").get(pk=trained_model.pk)
        if locked_model.lifecycle_state != ModelLifecycleState.APPROVED:
            raise GovernanceError(
                f"Only APPROVED models can be activated (current: '{locked_model.lifecycle_state}')."
            )

        policy = evaluate_approval_policy(locked_model, target_key=target_key)
        if not policy["passed_critical"]:
            failed_reason = "; ".join(policy["critical_failures"])
            failed_model_version = locked_model.model_version
            failed_sha = locked_model.artifact_sha256
        else:
            get_or_init_deployment_target(target_key)
            target = ModelDeploymentTarget.objects.select_for_update().get(target_key=target_key)

            prev_version = target.active_model_version
            prev_sha = target.active_artifact_sha256
            prev_model = target.active_trained_model

            if prev_model is not None and prev_model.pk != locked_model.pk:
                prev_model.lifecycle_state = ModelLifecycleState.RETIRED
                prev_model.save(update_fields=["lifecycle_state"])
                _record_history_and_audit(
                    target_key=target_key,
                    event_type="RETIRED",
                    trained_model=prev_model,
                    model_version=prev_model.model_version,
                    artifact_sha256=prev_model.artifact_sha256,
                    actor=actor,
                    reason=f"Superseded by {locked_model.model_version}.",
                )

            ModelDeploymentHistory.objects.filter(
                target_key=target_key, is_active_deployment=True
            ).update(is_active_deployment=False)

            locked_model.lifecycle_state = ModelLifecycleState.ACTIVE
            locked_model.deployment_target = target_key
            locked_model.save(update_fields=["lifecycle_state", "deployment_target"])

            target.active_trained_model = locked_model
            target.active_artifact_path = locked_model.artifact_path
            target.active_artifact_sha256 = locked_model.artifact_sha256
            target.active_model_version = locked_model.model_version
            target.is_pinned_baseline = False
            target.updated_by = actor
            target.save()

            _record_history_and_audit(
                target_key=target_key,
                event_type="ACTIVATED",
                trained_model=locked_model,
                model_version=locked_model.model_version,
                artifact_sha256=locked_model.artifact_sha256,
                previous_model_version=prev_version,
                previous_artifact_sha256=prev_sha,
                actor=actor,
                reason=str(reason or "Explicit administrator activation.").strip(),
                is_active_deployment=True,
            )

    if failed_reason is not None:
        _record_history_and_audit(
            target_key=target_key,
            event_type="INTEGRITY_FAILED",
            trained_model=trained_model,
            model_version=failed_model_version,
            artifact_sha256=failed_sha,
            actor=actor,
            reason=failed_reason,
        )
        raise GovernancePolicyError(failed_reason)

    InferenceService.refresh_from_active_deployment(
        artifact_path=target.active_artifact_path,
        expected_sha256=target.active_artifact_sha256,
    )
    return target


def rollback_deployment(
    *,
    actor,
    reason: str,
    target_key: str = LIVE_DEPLOYMENT_TARGET,
    history_id: Optional[int] = None,
    to_pinned_baseline: bool = False,
) -> ModelDeploymentTarget:
    """
    Atomically roll back to a previously verified deployment (or pinned RF v2 baseline).
    Fails closed if the target rollback artifact is missing or fails SHA-256 verification.
    """
    clean_reason = str(reason or "").strip()
    if not clean_reason:
        raise GovernanceError("A nonblank rollback reason is required.")

    with transaction.atomic():
        get_or_init_deployment_target(target_key)
        target = ModelDeploymentTarget.objects.select_for_update().get(target_key=target_key)

        prev_active_version = target.active_model_version
        prev_active_sha = target.active_artifact_sha256
        prev_active_model = target.active_trained_model

        rollback_model: Optional[TrainedModel] = None
        rollback_path: str
        rollback_sha: str
        rollback_version: str
        rollback_is_baseline = False

        if to_pinned_baseline:
            rollback_path = str(resolve_default_model_path())
            rollback_sha = PINNED_MODEL_SHA256
            rollback_version = "v2_validated"
            rollback_is_baseline = True
            verify_artifact_file(rollback_path, rollback_sha)
        else:
            if history_id is not None:
                hist = ModelDeploymentHistory.objects.filter(
                    pk=history_id,
                    target_key=target_key,
                    event_type__in=("ACTIVATED", "ROLLBACK"),
                ).select_related("trained_model").first()
            else:
                hist = (
                    ModelDeploymentHistory.objects.filter(
                        target_key=target_key,
                        event_type__in=("ACTIVATED", "ROLLBACK"),
                        is_active_deployment=False,
                    )
                    .select_related("trained_model")
                    .order_by("-created_at", "-id")
                    .first()
                )

            if hist is None:
                # Fall back to pinned baseline ONLY if explicitly rolling back from first non-baseline activation
                rollback_path = str(resolve_default_model_path())
                rollback_sha = PINNED_MODEL_SHA256
                rollback_version = "v2_validated"
                rollback_is_baseline = True
                verify_artifact_file(rollback_path, rollback_sha)
            elif hist.trained_model is None:
                rollback_path = str(resolve_default_model_path())
                rollback_sha = PINNED_MODEL_SHA256
                rollback_version = "v2_validated"
                rollback_is_baseline = True
                verify_artifact_file(rollback_path, rollback_sha)
            else:
                rollback_model = TrainedModel.objects.select_for_update().get(pk=hist.trained_model_id)
                ver = verify_artifact_file(rollback_model.artifact_path, rollback_model.artifact_sha256)
                compat = check_deployment_compatibility(rollback_model, target_key=target_key, bundle=ver["bundle"])
                if not compat["compatible"]:
                    raise GovernanceCompatibilityError("; ".join(compat["reasons"]))
                rollback_path = rollback_model.artifact_path
                rollback_sha = rollback_model.artifact_sha256
                rollback_version = rollback_model.model_version

        if prev_active_model is not None and (rollback_model is None or prev_active_model.pk != rollback_model.pk):
            prev_active_model.lifecycle_state = ModelLifecycleState.RETIRED
            prev_active_model.save(update_fields=["lifecycle_state"])

        ModelDeploymentHistory.objects.filter(
            target_key=target_key, is_active_deployment=True
        ).update(is_active_deployment=False)

        if rollback_model is not None:
            rollback_model.lifecycle_state = ModelLifecycleState.ACTIVE
            rollback_model.save(update_fields=["lifecycle_state"])

        target.active_trained_model = rollback_model
        target.active_artifact_path = rollback_path
        target.active_artifact_sha256 = rollback_sha
        target.active_model_version = rollback_version
        target.is_pinned_baseline = rollback_is_baseline
        target.updated_by = actor
        target.save()

        _record_history_and_audit(
            target_key=target_key,
            event_type="ROLLBACK",
            trained_model=rollback_model,
            model_version=rollback_version,
            artifact_sha256=rollback_sha,
            previous_model_version=prev_active_version,
            previous_artifact_sha256=prev_active_sha,
            actor=actor,
            reason=clean_reason,
            is_active_deployment=True,
        )

    InferenceService.refresh_from_active_deployment(
        artifact_path=target.active_artifact_path,
        expected_sha256=target.active_artifact_sha256,
    )
    return target
