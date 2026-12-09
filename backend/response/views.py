from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.permissions import IsApplicationAdministrator, IsInvestigator
from alerts.models import SecurityAlert
from detection.models import DetectionRecord
from network.models import CaptureSession
from .models import LabSimulationEvent, ThreatResponseAction, ThreatResponseRecommendation
from .serializers import (
    LabSimulationEventSerializer,
    ThreatResponseActionSerializer,
    ThreatResponseRecommendationSerializer,
)
from .services import (
    ResponseApprovalService,
    ResponseError,
    ResponseExecutionService,
    ResponseExpiryService,
    ResponsePolicyEngine,
    ResponsePolicyError,
    ResponseProvenanceError,
    SIMULATION_DISCLAIMER,
    run_dry_run,
)
from .simulator import LabPolicySimulator


def _resolve_session(session_ref):
    if session_ref is None:
        return None
    if str(session_ref).isdigit():
        return CaptureSession.objects.filter(pk=int(session_ref)).first()
    return CaptureSession.objects.filter(session_id=str(session_ref)).first()


class ResponseRecommendationListCreateView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request):
        qs = ThreatResponseRecommendation.objects.select_related(
            "capture_session", "detection_record", "alert", "created_by"
        )[:100]
        return Response({
            "disclaimer": SIMULATION_DISCLAIMER,
            "recommendations": ThreatResponseRecommendationSerializer(qs, many=True).data,
        })

    def post(self, request):
        det_id = request.data.get("detection_id")
        alert_id = request.data.get("alert_id")
        session_ref = request.data.get("capture_session_id")

        detection_record = None
        alert = None
        if det_id is not None:
            if not str(det_id).isdigit():
                return Response({"error": "detection_id must be a positive integer."}, status=status.HTTP_400_BAD_REQUEST)
            detection_record = DetectionRecord.objects.filter(pk=int(det_id)).first()
            if detection_record is None:
                return Response({"error": "DetectionRecord not found."}, status=status.HTTP_404_NOT_FOUND)
        if alert_id is not None:
            if not str(alert_id).isdigit():
                return Response({"error": "alert_id must be a positive integer."}, status=status.HTTP_400_BAD_REQUEST)
            alert = SecurityAlert.objects.select_related("detection_record").filter(pk=int(alert_id)).first()
            if alert is None:
                return Response({"error": "SecurityAlert not found."}, status=status.HTTP_404_NOT_FOUND)

        session = _resolve_session(session_ref)
        try:
            rec = ResponsePolicyEngine.recommend_for_detection(
                capture_session=session,
                detection_record=detection_record,
                alert=alert,
                actor=request.user,
            )
            return Response(ThreatResponseRecommendationSerializer(rec).data, status=status.HTTP_201_CREATED)
        except ResponseProvenanceError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_403_FORBIDDEN)
        except (ResponsePolicyError, ResponseError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class ResponseRecommendationDetailView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request, pk):
        rec = ThreatResponseRecommendation.objects.select_related(
            "capture_session", "detection_record", "alert", "created_by"
        ).filter(pk=pk).first()
        if rec is None:
            return Response({"error": "Recommendation not found."}, status=status.HTTP_404_NOT_FOUND)
        return Response(ThreatResponseRecommendationSerializer(rec).data)


class ResponseDryRunView(APIView):
    permission_classes = [IsInvestigator]

    def post(self, request):
        rec_id = request.data.get("recommendation_id")
        if not rec_id or not str(rec_id).isdigit():
            return Response({"error": "Valid recommendation_id is required."}, status=status.HTTP_400_BAD_REQUEST)
        rec = ThreatResponseRecommendation.objects.select_related(
            "capture_session", "detection_record", "alert"
        ).filter(pk=int(rec_id)).first()
        if rec is None:
            return Response({"error": "Recommendation not found."}, status=status.HTTP_404_NOT_FOUND)

        session = _resolve_session(request.data.get("capture_session_id")) or rec.capture_session
        action_type = request.data.get("action_type")
        ttl_seconds = request.data.get("ttl_seconds")
        queue_for_approval = bool(request.data.get("queue_for_approval", False))
        idempotency_key = request.data.get("idempotency_key")

        dry_run_result = run_dry_run(
            recommendation=rec,
            capture_session=session,
            action_type=action_type,
            ttl_seconds=ttl_seconds,
        )

        action_payload = None
        if queue_for_approval:
            if not dry_run_result["permitted"]:
                return Response(
                    {"error": "; ".join(dry_run_result["rejection_reasons"]), "dry_run": dry_run_result},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            try:
                action = ResponseApprovalService.create_action_from_recommendation(
                    recommendation=rec,
                    actor=request.user,
                    capture_session=session,
                    action_type=action_type,
                    ttl_seconds=ttl_seconds,
                    idempotency_key=idempotency_key,
                )
                action_payload = ThreatResponseActionSerializer(action).data
            except (ResponseProvenanceError, ResponsePolicyError, ResponseError) as exc:
                return Response({"error": str(exc), "dry_run": dry_run_result}, status=status.HTTP_400_BAD_REQUEST)

        return Response({"dry_run": dry_run_result, "action": action_payload})


class ResponseActionListView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request):
        ResponseExpiryService.expire_due_actions()
        qs = ThreatResponseAction.objects.select_related(
            "capture_session", "recommendation", "approved_by", "executed_by", "rolled_back_by", "created_by"
        )[:100]
        return Response({
            "disclaimer": SIMULATION_DISCLAIMER,
            "actions": ThreatResponseActionSerializer(qs, many=True).data,
        })


class ResponseActionDetailView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request, pk):
        ResponseExpiryService.expire_due_actions()
        action = ThreatResponseAction.objects.select_related(
            "capture_session", "recommendation", "approved_by", "executed_by", "rolled_back_by", "created_by"
        ).filter(pk=pk).first()
        if action is None:
            return Response({"error": "Response action not found."}, status=status.HTTP_404_NOT_FOUND)
        return Response(ThreatResponseActionSerializer(action).data)


class ResponseActionApproveView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, pk):
        action = ThreatResponseAction.objects.filter(pk=pk).first()
        if action is None:
            return Response({"error": "Response action not found."}, status=status.HTTP_404_NOT_FOUND)
        reason = request.data.get("reason", "")
        ttl_seconds = request.data.get("ttl_seconds")
        try:
            updated = ResponseApprovalService.approve_action(
                action=action,
                actor=request.user,
                reason=reason,
                ttl_seconds=ttl_seconds,
            )
            return Response(ThreatResponseActionSerializer(updated).data)
        except ResponseProvenanceError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_403_FORBIDDEN)
        except (ResponsePolicyError, ResponseError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class ResponseActionRejectView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, pk):
        action = ThreatResponseAction.objects.filter(pk=pk).first()
        if action is None:
            return Response({"error": "Response action not found."}, status=status.HTTP_404_NOT_FOUND)
        reason = request.data.get("reason", "")
        try:
            updated = ResponseApprovalService.reject_action(
                action=action,
                actor=request.user,
                reason=reason,
            )
            return Response(ThreatResponseActionSerializer(updated).data)
        except (ResponsePolicyError, ResponseError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class ResponseActionExecuteView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, pk):
        action = ThreatResponseAction.objects.filter(pk=pk).first()
        if action is None:
            return Response({"error": "Response action not found."}, status=status.HTTP_404_NOT_FOUND)
        try:
            updated = ResponseExecutionService.execute_action(action=action, actor=request.user)
            return Response(ThreatResponseActionSerializer(updated).data)
        except ResponseProvenanceError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_403_FORBIDDEN)
        except (ResponsePolicyError, ResponseError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class ResponseActionRollbackView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, pk):
        action = ThreatResponseAction.objects.filter(pk=pk).first()
        if action is None:
            return Response({"error": "Response action not found."}, status=status.HTTP_404_NOT_FOUND)
        reason = request.data.get("reason", "")
        try:
            updated = ResponseExpiryService.rollback_action(
                action=action,
                actor=request.user,
                reason=reason,
            )
            return Response(ThreatResponseActionSerializer(updated).data)
        except (ResponsePolicyError, ResponseError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class SessionSimulationResultsView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request, session_id):
        session = _resolve_session(session_id)
        if session is None:
            return Response({"error": "CaptureSession not found."}, status=status.HTTP_404_NOT_FOUND)
        events = LabSimulationEvent.objects.select_related("response_action").filter(
            session_id=session.session_id
        )[:100]
        return Response({
            "disclaimer": SIMULATION_DISCLAIMER,
            "session_id": session.session_id,
            "capture_source": session.capture_source,
            "events": LabSimulationEventSerializer(events, many=True).data,
        })


class SessionSimulateEventView(APIView):
    permission_classes = [IsApplicationAdministrator]

    def post(self, request, session_id):
        session = _resolve_session(session_id)
        if session is None:
            return Response({"error": "CaptureSession not found."}, status=status.HTTP_404_NOT_FOUND)
        try:
            result = LabPolicySimulator.evaluate_event(
                session,
                source_ip=request.data.get("source_ip", ""),
                flow_uuid=request.data.get("flow_uuid", ""),
                event_ref=request.data.get("event_ref", ""),
            )
            return Response(result)
        except ResponseProvenanceError as exc:
            return Response({"error": str(exc)}, status=status.HTTP_403_FORBIDDEN)
        except (ResponsePolicyError, ResponseError) as exc:
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
