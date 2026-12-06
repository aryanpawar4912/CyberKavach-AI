"""Live monitoring API backed by the unified LiveCaptureCoordinator and CaptureSession.

Provides endpoints:
  GET    /api/v1/network/monitor/status/        – capture status, provenance, and statistics
  POST   /api/v1/network/monitor/start/         – start capture via LiveCaptureCoordinator
  POST   /api/v1/network/monitor/stop/          – stop active capture or signal external owner
  GET    /api/v1/network/monitor/interfaces/    – list available interfaces
  GET    /api/v1/network/monitor/flows/         – current flow table (metadata only, no payloads)
  GET    /api/v1/network/monitor/queue-metrics/ – queue & worker observability metrics
"""

from rest_framework import status, views
from rest_framework.response import Response

from accounts.permissions import IsInvestigatorOnly, IsInvestigatorOrReadOnlyAdministrator
from .capture import PacketCaptureEngine
from .live_capture_coordinator import (
    CoordinatorDeviceError,
    CoordinatorError,
    CoordinatorPermissionError,
    DuplicateCoordinatorError,
    LiveCaptureCoordinator,
    sanitize_client_error,
)
from network.models import CaptureLifecycleState, CaptureSession, CaptureSource

# Backward-compatible non-starting reference for legacy import checks;
# all monitoring endpoints delegate to LiveCaptureCoordinator and CaptureSession.
engine = PacketCaptureEngine()


def _session_to_status_payload(session: CaptureSession) -> dict:
    return {
        "session_id": session.session_id,
        "capture_source": session.capture_source,
        "status": session.status,
        "running": session.status == CaptureLifecycleState.RUNNING,
        "interface": session.interface_name or None,
        "started_at": session.started_at.isoformat() if session.started_at else None,
        "stopped_at": session.stopped_at.isoformat() if session.stopped_at else None,
        "last_packet_at": session.last_packet_at.isoformat() if session.last_packet_at else None,
        "last_health_check_at": session.last_health_check_at.isoformat() if session.last_health_check_at else None,
        "captured_packets": session.packets_received,
        "packets_received": session.packets_received,
        "packets_accepted": session.packets_accepted,
        "packets_rejected": session.packets_rejected,
        "captured_bytes": 0,
        "flows_generated": session.flows_generated,
        "flows_expired": session.flows_expired,
        "active_flows": 0,
        "queue_depth": session.queue_depth,
        "queue_high_water_mark": session.queue_high_water_mark,
        "batches_processed": session.batches_processed,
        "detections_persisted": session.detections_persisted,
        "failures_count": session.failures_count,
        "dropped_count": session.dropped_count,
        "retried_count": session.retried_count,
        "last_error": sanitize_client_error(session.last_error),
        "npcap_status": session.npcap_status or LiveCaptureCoordinator.preflight_native_capture()["npcap_status"],
        "metrics_available": True,
    }


class MonitorStatusView(views.APIView):
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        coord = LiveCaptureCoordinator.get_active_coordinator()
        if coord is not None:
            return Response(coord.get_status_snapshot())

        latest = CaptureSession.objects.order_by("-last_health_check_at").first()
        if latest is not None:
            return Response(_session_to_status_payload(latest))

        preflight = LiveCaptureCoordinator.preflight_native_capture()
        return Response({
            "session_id": None,
            "capture_source": None,
            "status": CaptureLifecycleState.STOPPED,
            "running": False,
            "interface": None,
            "started_at": None,
            "stopped_at": None,
            "last_packet_at": None,
            "last_health_check_at": None,
            "captured_packets": 0,
            "packets_received": 0,
            "packets_accepted": 0,
            "packets_rejected": 0,
            "captured_bytes": 0,
            "flows_generated": 0,
            "flows_expired": 0,
            "active_flows": 0,
            "queue_depth": 0,
            "queue_high_water_mark": 0,
            "batches_processed": 0,
            "detections_persisted": 0,
            "failures_count": 0,
            "dropped_count": 0,
            "retried_count": 0,
            "last_error": "",
            "npcap_status": preflight["npcap_status"],
            "metrics_available": False,
        })


class MonitorStartView(views.APIView):
    permission_classes = [IsInvestigatorOnly]

    def post(self, request):
        capture_source = (request.data.get("capture_source") or CaptureSource.NATIVE_NPCAP).strip()
        iface = request.data.get("interface")
        bpf_filter = request.data.get("bpf_filter") or "ip or ip6"

        if capture_source not in (
            CaptureSource.NATIVE_NPCAP,
            CaptureSource.SYNTHETIC_LAB,
            CaptureSource.FLOW_REPLAY,
        ):
            return Response({"error": "Unsupported capture_source."}, status=status.HTTP_400_BAD_REQUEST)

        if capture_source == CaptureSource.NATIVE_NPCAP and not iface:
            return Response({"error": "Interface name required for native_npcap capture."}, status=status.HTTP_400_BAD_REQUEST)

        try:
            coord = LiveCaptureCoordinator(
                capture_source=capture_source,
                interface=iface,
                bpf_filter=bpf_filter,
            )
            snapshot = coord.start()
            return Response(snapshot, status=status.HTTP_200_OK)
        except DuplicateCoordinatorError as e:
            return Response({"error": str(e)}, status=status.HTTP_409_CONFLICT)
        except CoordinatorPermissionError as e:
            return Response({"error": str(e), "status": CaptureLifecycleState.PERMISSION_REQUIRED}, status=status.HTTP_403_FORBIDDEN)
        except CoordinatorDeviceError as e:
            return Response({"error": str(e), "status": CaptureLifecycleState.DEVICE_UNAVAILABLE}, status=status.HTTP_404_NOT_FOUND)
        except CoordinatorError as e:
            return Response({"error": str(e), "status": CaptureLifecycleState.ERROR}, status=status.HTTP_400_BAD_REQUEST)


class MonitorStopView(views.APIView):
    permission_classes = [IsInvestigatorOnly]

    def post(self, request):
        coord = LiveCaptureCoordinator.get_active_coordinator()
        if coord is not None and coord.status == CaptureLifecycleState.RUNNING:
            snapshot = coord.stop()
            return Response(snapshot, status=status.HTTP_200_OK)

        external_active = CaptureSession.objects.filter(
            is_active=True,
            status=CaptureLifecycleState.RUNNING,
        ).first()
        if external_active is not None:
            external_active.stop_requested = True
            external_active.save(update_fields=["stop_requested"])
            return Response(
                {
                    "status": CaptureLifecycleState.STOPPING,
                    "session_id": external_active.session_id,
                    "stop_requested": True,
                },
                status=status.HTTP_202_ACCEPTED,
            )

        return Response({"error": "Capture not running."}, status=status.HTTP_400_BAD_REQUEST)


class MonitorInterfacesView(views.APIView):
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        interfaces = PacketCaptureEngine.list_interfaces()
        return Response({"interfaces": interfaces})


class MonitorFlowsView(views.APIView):
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        coord = LiveCaptureCoordinator.get_active_coordinator()
        if coord is None:
            return Response({"flows": [], "status": CaptureLifecycleState.STOPPED})
        return Response({"flows": coord.get_active_flows_metadata(), "status": coord.status})


class QueueObservabilityView(views.APIView):
    """
    GET /api/v1/network/monitor/queue-metrics/
    Returns truthful, real-time operational observability metrics for the
    inference queue, worker health, overload state, and latency percentiles.
    """
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        from .capture.inference_queue import get_active_queue
        from machine_learning.live_worker import get_active_worker

        coord = LiveCaptureCoordinator.get_active_coordinator()
        queue_inst = get_active_queue("default") or (coord.live_queue if coord else None)
        worker_inst = get_active_worker("default") or (coord.live_worker if coord else None)

        if queue_inst is None:
            active_session = CaptureSession.objects.filter(is_active=True).order_by("-last_health_check_at").first()
            if active_session is not None:
                is_deg = active_session.dropped_count > 0
                return Response({
                    "status": "degraded" if is_deg else ("healthy" if active_session.status == CaptureLifecycleState.RUNNING else "idle"),
                    "queue_configured": True,
                    "queue_capacity": 5000,
                    "current_queue_depth": active_session.queue_depth,
                    "oldest_event_age_seconds": None,
                    "total_processed": active_session.detections_persisted,
                    "total_rejected": active_session.dropped_count,
                    "total_failed": active_session.failures_count,
                    "total_retried": active_session.retried_count,
                    "current_inference_throughput_fps": None,
                    "current_average_latency_ms": None,
                    "recent_p95_latency_ms": None,
                    "worker_health": "running" if active_session.status == CaptureLifecycleState.RUNNING else "stopped",
                    "last_successfully_processed_timestamp": None,
                    "last_successfully_processed_event": None,
                    "recent_dropped_events": [],
                    "is_degraded": is_deg,
                })

            return Response({
                "status": "idle",
                "queue_configured": False,
                "queue_capacity": None,
                "current_queue_depth": None,
                "oldest_event_age_seconds": None,
                "total_processed": None,
                "total_rejected": None,
                "total_failed": None,
                "total_retried": None,
                "current_inference_throughput_fps": None,
                "current_average_latency_ms": None,
                "recent_p95_latency_ms": None,
                "worker_health": "idle",
                "last_successfully_processed_timestamp": None,
                "last_successfully_processed_event": None,
                "recent_dropped_events": [],
                "is_degraded": False,
            })

        q_m = queue_inst.get_metrics()
        w_m = worker_inst.get_metrics() if worker_inst else None
        worker_health = "running" if (worker_inst and worker_inst.is_alive()) else ("stopped" if worker_inst else "idle")

        is_degraded = q_m.is_degraded or (q_m.dropped_count > 0)
        overall_status = "degraded" if is_degraded else ("healthy" if worker_health == "running" else "idle")

        last_flow_uuid = getattr(w_m, "last_processed_flow_uuid", None) if w_m else None
        last_ts = getattr(w_m, "last_processed_timestamp", None) if w_m else None
        last_event = {"flow_uuid": last_flow_uuid, "timestamp": last_ts} if last_flow_uuid else None

        return Response({
            "status": overall_status,
            "queue_configured": True,
            "queue_capacity": queue_inst.maxsize,
            "current_queue_depth": q_m.current_depth,
            "oldest_event_age_seconds": q_m.oldest_event_age_seconds,
            "total_processed": getattr(w_m, "items_dequeued", q_m.dequeued_count) if w_m else q_m.dequeued_count,
            "total_rejected": q_m.dropped_count,
            "total_failed": (getattr(w_m, "inference_failures", 0) + getattr(w_m, "persistence_failures", 0)) if w_m else None,
            "total_retried": getattr(w_m, "total_retried", 0) if w_m else None,
            "current_inference_throughput_fps": getattr(w_m, "throughput_fps", None) if w_m else None,
            "current_average_latency_ms": getattr(w_m, "latency_average_ms", None) if w_m else None,
            "recent_p95_latency_ms": getattr(w_m, "p95_latency_ms", None) if w_m else None,
            "worker_health": worker_health,
            "last_successfully_processed_timestamp": last_ts,
            "last_successfully_processed_event": last_event,
            "recent_dropped_events": queue_inst.get_dropped_events(limit=10),
            "is_degraded": is_degraded,
        })
