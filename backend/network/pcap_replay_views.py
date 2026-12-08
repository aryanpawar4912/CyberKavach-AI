from rest_framework import status
from rest_framework.parsers import MultiPartParser, FormParser
from rest_framework.response import Response
from rest_framework.views import APIView

from accounts.models import UserRole
from accounts.permissions import IsInvestigator
from audit.models import AuditLog
from network.models import PcapReplaySession, PcapReplayStatus
from network.pcap_replay_service import (
    ReplayValidationError,
    cleanup_temp_file,
    get_replay_limits,
    pause_replay,
    resume_replay,
    start_replay,
    stop_replay,
    validate_and_stage_capture,
)


def _serialize_session(s: PcapReplaySession) -> dict:
    return {
        "session_id": str(s.session_id),
        "created_by": s.created_by.username,
        "original_filename": s.original_filename,
        "file_format": s.file_format,
        "file_size_bytes": s.file_size_bytes,
        "file_sha256": s.file_sha256,
        "provenance_label": s.provenance_label,
        "status": s.status,
        "speed_multiplier": s.speed_multiplier,
        "total_packets_in_file": s.total_packets_in_file,
        "packets_processed": s.packets_processed,
        "flows_generated": s.flows_generated,
        "inference_success": s.inference_success,
        "inference_failures": s.inference_failures,
        "benign_skipped": s.benign_skipped,
        "capture_start_at": s.capture_start_at.isoformat() if s.capture_start_at else None,
        "capture_end_at": s.capture_end_at.isoformat() if s.capture_end_at else None,
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "class_distribution": s.class_distribution or {},
        "ml_detections": s.ml_detections or [],
        "behavioral_alerts": s.behavioral_alerts or [],
        "error_message": s.error_message,
    }


def _get_accessible_session(request, session_id):
    qs = PcapReplaySession.objects.select_related("created_by").filter(session_id=session_id)
    role = getattr(getattr(request.user, "profile", None), "role", None)
    if role != UserRole.ADMINISTRATOR:
        qs = qs.filter(created_by=request.user)
    return qs.first()


def _log_replay_audit(request, action: str, session_id, outcome: str = "success") -> None:
    try:
        AuditLog.objects.create(
            actor=request.user.username if request.user.is_authenticated else "system",
            action=action[:255],
            object_id=str(session_id)[:100],
            outcome=outcome,
            is_demo=False,
            ip_address=request.META.get("REMOTE_ADDR"),
        )
    except Exception:
        pass


class PcapReplaySessionListView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request):
        role = getattr(getattr(request.user, "profile", None), "role", None)
        qs = PcapReplaySession.objects.select_related("created_by").order_by("-created_at")
        if role != UserRole.ADMINISTRATOR:
            qs = qs.filter(created_by=request.user)
        sessions = [_serialize_session(s) for s in qs[:25]]
        return Response({
            "provenance": "OFFLINE PCAP REPLAY — NOT NATIVE LIVE TRAFFIC",
            "limits": get_replay_limits(),
            "sessions": sessions,
        })


class PcapReplayUploadView(APIView):
    permission_classes = [IsInvestigator]
    parser_classes = [MultiPartParser, FormParser]

    def post(self, request):
        upload = request.FILES.get("file")
        if not upload:
            return Response({"error": "No capture file provided."}, status=status.HTTP_400_BAD_REQUEST)
        try:
            session = validate_and_stage_capture(upload, request.user)
            _log_replay_audit(
                request,
                f"Uploaded offline capture '{session.original_filename}' ({session.file_format})",
                session.session_id,
            )
            return Response({"session": _serialize_session(session)}, status=status.HTTP_201_CREATED)
        except ReplayValidationError as exc:
            _log_replay_audit(request, f"Rejected offline capture upload: {exc}", "upload_rejected", outcome="failure")
            return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


class PcapReplayDetailView(APIView):
    permission_classes = [IsInvestigator]

    def get(self, request, session_id):
        session = _get_accessible_session(request, session_id)
        if not session:
            return Response({"error": "Replay session not found."}, status=status.HTTP_404_NOT_FOUND)
        return Response({"session": _serialize_session(session)})

    def delete(self, request, session_id):
        session = _get_accessible_session(request, session_id)
        if not session:
            return Response({"error": "Replay session not found."}, status=status.HTTP_404_NOT_FOUND)
        if session.status == PcapReplayStatus.RUNNING:
            stop_replay(session)
        cleanup_temp_file(session)
        sid = str(session.session_id)
        session.delete()
        _log_replay_audit(request, "Deleted offline PCAP replay session", sid)
        return Response({"deleted": True, "session_id": sid})


class PcapReplayControlView(APIView):
    permission_classes = [IsInvestigator]
    action_type = "start"

    def post(self, request, session_id):
        session = _get_accessible_session(request, session_id)
        if not session:
            return Response({"error": "Replay session not found."}, status=status.HTTP_404_NOT_FOUND)

        if self.action_type == "start":
            if session.status in (PcapReplayStatus.COMPLETED, PcapReplayStatus.STOPPED, PcapReplayStatus.FAILED):
                return Response(
                    {"error": f"Replay session is already {session.status}. Upload a new capture to replay again."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            try:
                speed = float(request.data.get("speed", 1.0))
            except (TypeError, ValueError):
                speed = 1.0
            updated = start_replay(session, speed=speed)
            _log_replay_audit(request, f"Started offline PCAP replay (speed={updated.speed_multiplier}x)", session.session_id)
            return Response({"session": _serialize_session(updated)})

        if self.action_type == "pause":
            updated = pause_replay(session)
            return Response({"session": _serialize_session(updated)})

        if self.action_type == "resume":
            updated = resume_replay(session)
            return Response({"session": _serialize_session(updated)})

        if self.action_type == "stop":
            updated = stop_replay(session)
            _log_replay_audit(request, "Stopped offline PCAP replay", session.session_id)
            return Response({"session": _serialize_session(updated)})

        return Response({"error": "Unsupported replay control action."}, status=status.HTTP_400_BAD_REQUEST)
