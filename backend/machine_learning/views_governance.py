"""
REST API Views for P5 Governed Supervised Model Lifecycle, Approval, Activation, and Rollback.

Mounted at /api/v1/model-governance/:
- GET  models/                  (IsInvestigator)            List supervised models + policy/compat status
- GET  models/<id>/             (IsInvestigator)            Retrieve detailed governance & eval evidence
- POST models/<id>/verify/      (IsApplicationAdministrator) Verify SHA-256 & live compatibility
- POST models/<id>/submit/      (IsApplicationAdministrator) Submit candidate for approval
- POST models/<id>/approve/     (IsApplicationAdministrator) Approve candidate (separate from activation)
- POST models/<id>/reject/      (IsApplicationAdministrator) Reject candidate with required reason
- POST models/<id>/activate/    (IsApplicationAdministrator) Transactionally activate approved model
- GET  deployment/              (IsInvestigator)            Retrieve active deployment pointer
- GET  history/                 (IsInvestigator)            Immutable deployment & governance history
- POST rollback/                (IsApplicationAdministrator) Roll back to previous verified deployment
"""

from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsApplicationAdministrator, IsInvestigator
from .governance_service import (
    APPROVAL_POLICY_VERSION,
    GovernanceCompatibilityError,
    GovernanceError,
    GovernanceIntegrityError,
    GovernancePolicyError,
    LIVE_DEPLOYMENT_TARGET,
    activate_model,
    approve_model,
    check_deployment_compatibility,
    evaluate_approval_policy,
    reject_model,
    resolve_active_deployment,
    rollback_deployment,
    submit_for_approval,
    verify_artifact_file,
)
from .models import ModelDeploymentHistory, TrainedModel
from .serializers import TrainedModelSerializer


def _serialize_governed_model(obj: TrainedModel) -> dict:
    data = dict(TrainedModelSerializer(obj).data)
    policy = evaluate_approval_policy(obj)
    data["governance_policy"] = policy
    data["compatible_with_live_target"] = policy["compatible_with_live_target"]
    return data


def _serialize_history(h: ModelDeploymentHistory) -> dict:
    return {
        "id": h.id,
        "target_key": h.target_key,
        "event_type": h.event_type,
        "trained_model_id": h.trained_model_id,
        "model_version": h.model_version,
        "artifact_sha256": h.artifact_sha256,
        "previous_model_version": h.previous_model_version,
        "previous_artifact_sha256": h.previous_artifact_sha256,
        "actor_username": h.actor_username,
        "policy_version": h.policy_version,
        "reason": h.reason,
        "is_active_deployment": h.is_active_deployment,
        "created_at": h.created_at.isoformat() if h.created_at else None,
    }


class GovernanceModelListView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request):
        qs = TrainedModel.objects.exclude(
            dataset__is_demo=True
        ).select_related("dataset", "approved_by").order_by("-trained_at")
        return Response({
            "policy_version": APPROVAL_POLICY_VERSION,
            "deployment_target": LIVE_DEPLOYMENT_TARGET,
            "models": [_serialize_governed_model(m) for m in qs],
        })


class GovernanceModelDetailView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request, pk):
        try:
            obj = TrainedModel.objects.exclude(
                dataset__is_demo=True
            ).select_related("dataset", "approved_by").get(pk=pk)
        except TrainedModel.DoesNotExist:
            return Response({"error": "Model not found."}, status=status.HTTP_404_NOT_FOUND)
        return Response(_serialize_governed_model(obj))


class GovernanceModelVerifyView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, pk):
        try:
            obj = TrainedModel.objects.select_related("dataset").get(pk=pk)
        except TrainedModel.DoesNotExist:
            return Response({"error": "Model not found."}, status=status.HTTP_404_NOT_FOUND)
        try:
            ver = verify_artifact_file(obj.artifact_path, obj.artifact_sha256)
            compat = check_deployment_compatibility(obj, bundle=ver["bundle"])
            policy = evaluate_approval_policy(obj)
            return Response({
                "verified": True,
                "sha256": ver["sha256"],
                "compatibility": compat,
                "governance_policy": policy,
            })
        except GovernanceIntegrityError as exc:
            return Response({"verified": False, "error": str(exc)}, status=status.HTTP_409_CONFLICT)


class GovernanceModelSubmitView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, pk):
        try:
            obj = TrainedModel.objects.select_related("dataset").get(pk=pk)
        except TrainedModel.DoesNotExist:
            return Response({"error": "Model not found."}, status=status.HTTP_404_NOT_FOUND)
        try:
            updated = submit_for_approval(obj, request.user)
            return Response(_serialize_governed_model(updated))
        except (GovernanceError, GovernancePolicyError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class GovernanceModelApproveView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, pk):
        try:
            obj = TrainedModel.objects.select_related("dataset").get(pk=pk)
        except TrainedModel.DoesNotExist:
            return Response({"error": "Model not found."}, status=status.HTTP_404_NOT_FOUND)
        justification = request.data.get("justification", "")
        override_justification = request.data.get("override_justification", "")
        try:
            updated = approve_model(
                obj,
                request.user,
                justification=justification,
                override_justification=override_justification,
            )
            return Response(_serialize_governed_model(updated))
        except (GovernanceError, GovernancePolicyError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class GovernanceModelRejectView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, pk):
        try:
            obj = TrainedModel.objects.select_related("dataset").get(pk=pk)
        except TrainedModel.DoesNotExist:
            return Response({"error": "Model not found."}, status=status.HTTP_404_NOT_FOUND)
        reason = request.data.get("reason", "")
        try:
            updated = reject_model(obj, request.user, reason=reason)
            return Response(_serialize_governed_model(updated))
        except GovernanceError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class GovernanceModelActivateView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, pk):
        try:
            obj = TrainedModel.objects.select_related("dataset").get(pk=pk)
        except TrainedModel.DoesNotExist:
            return Response({"error": "Model not found."}, status=status.HTTP_404_NOT_FOUND)
        reason = request.data.get("reason", "")
        target_key = request.data.get("target_key") or LIVE_DEPLOYMENT_TARGET
        try:
            target = activate_model(obj, request.user, target_key=target_key, reason=reason)
            return Response({
                "target_key": target.target_key,
                "active_model_version": target.active_model_version,
                "active_artifact_sha256": target.active_artifact_sha256,
                "active_trained_model_id": target.active_trained_model_id,
                "is_pinned_baseline": target.is_pinned_baseline,
                "updated_at": target.updated_at.isoformat() if target.updated_at else None,
            })
        except GovernanceIntegrityError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_409_CONFLICT)
        except (GovernanceCompatibilityError, GovernancePolicyError, GovernanceError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class GovernanceActiveDeploymentView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request):
        target_key = request.query_params.get("target_key") or LIVE_DEPLOYMENT_TARGET
        dep = resolve_active_deployment(target_key=target_key)
        return Response({
            "target_key": dep["target_key"],
            "model_version": dep["model_version"],
            "artifact_sha256": dep["artifact_sha256"],
            "trained_model_id": dep["trained_model_id"],
            "is_pinned_baseline": dep["is_pinned_baseline"],
        })


class GovernanceDeploymentHistoryView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request):
        target_key = request.query_params.get("target_key") or LIVE_DEPLOYMENT_TARGET
        qs = ModelDeploymentHistory.objects.filter(target_key=target_key)[:50]
        return Response({
            "target_key": target_key,
            "history": [_serialize_history(h) for h in qs],
        })


class GovernanceRollbackView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request):
        reason = request.data.get("reason", "")
        history_id = request.data.get("history_id")
        to_pinned_baseline = bool(request.data.get("to_pinned_baseline", False))
        target_key = request.data.get("target_key") or LIVE_DEPLOYMENT_TARGET

        if history_id is not None and not str(history_id).isdigit():
            return Response({"error": "history_id must be a positive integer."}, status=status.HTTP_400_BAD_REQUEST)

        try:
            target = rollback_deployment(
                actor=request.user,
                reason=reason,
                target_key=target_key,
                history_id=int(history_id) if history_id is not None else None,
                to_pinned_baseline=to_pinned_baseline,
            )
            return Response({
                "target_key": target.target_key,
                "active_model_version": target.active_model_version,
                "active_artifact_sha256": target.active_artifact_sha256,
                "active_trained_model_id": target.active_trained_model_id,
                "is_pinned_baseline": target.is_pinned_baseline,
                "updated_at": target.updated_at.isoformat() if target.updated_at else None,
            })
        except GovernanceIntegrityError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_409_CONFLICT)
        except (GovernanceCompatibilityError, GovernanceError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
