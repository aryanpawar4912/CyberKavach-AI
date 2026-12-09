"""Live monitoring API backed by the unified LiveCaptureCoordinator and CaptureSession.

Provides endpoints:
  GET    /api/v1/network/monitor/status/        – capture status, provenance, and statistics
  POST   /api/v1/network/monitor/start/         – start capture via LiveCaptureCoordinator
  POST   /api/v1/network/monitor/stop/          – stop active capture or signal external owner
  GET    /api/v1/network/monitor/interfaces/    – list available interfaces
  GET    /api/v1/network/monitor/flows/         – current flow table (metadata only, no payloads)
  GET    /api/v1/network/monitor/queue-metrics/ – queue & worker observability metrics
"""

from datetime import datetime, timedelta, timezone as dt_timezone
from django.utils import timezone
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
from network.models import (
    BehavioralPortScanAlert,
    CaptureInferenceMode,
    CaptureLifecycleState,
    CaptureSession,
    CaptureSource,
)

# Backward-compatible non-starting reference for legacy import checks;
# all monitoring endpoints delegate to LiveCaptureCoordinator and CaptureSession.
engine = PacketCaptureEngine()


def _session_to_status_payload(session: CaptureSession) -> dict:
    return {
        "session_id": session.session_id,
        "capture_source": session.capture_source,
        "inference_mode": session.inference_mode,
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
        "queue_configured": session.queue_configured,
        "queue_capacity": session.queue_capacity,
        "queue_depth": session.queue_depth,
        "queue_high_water_mark": session.queue_high_water_mark,
        "batches_processed": session.batches_processed,
        "items_dequeued": session.items_dequeued,
        "inference_success": session.inference_success,
        "inference_failures": session.inference_failures,
        "persistence_failures": session.persistence_failures,
        "benign_skipped": session.benign_skipped,
        "detections_persisted": session.detections_persisted,
        "failures_count": session.failures_count,
        "dropped_count": session.dropped_count,
        "retried_count": session.retried_count,
        "worker_running": session.worker_running,
        "worker_last_heartbeat_at": (
            session.worker_last_heartbeat_at.isoformat()
            if session.worker_last_heartbeat_at
            else None
        ),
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
            "inference_mode": CaptureInferenceMode.CAPTURE_ONLY,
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
            "queue_configured": False,
            "queue_capacity": None,
            "queue_depth": 0,
            "queue_high_water_mark": 0,
            "batches_processed": 0,
            "items_dequeued": 0,
            "inference_success": 0,
            "inference_failures": 0,
            "persistence_failures": 0,
            "benign_skipped": 0,
            "detections_persisted": 0,
            "failures_count": 0,
            "dropped_count": 0,
            "retried_count": 0,
            "worker_running": False,
            "worker_last_heartbeat_at": None,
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
                # Capture-only or shadow-only sessions do NOT have an active live inference queue
                if not active_session.queue_configured or active_session.inference_mode in (
                    CaptureInferenceMode.CAPTURE_ONLY,
                    CaptureInferenceMode.SHADOW,
                ):
                    worker_health = (
                        "not_configured"
                        if active_session.inference_mode == CaptureInferenceMode.CAPTURE_ONLY
                        else "not_observable"
                    )
                    return Response({
                        "status": active_session.inference_mode,
                        "inference_mode": active_session.inference_mode,
                        "queue_configured": False,
                        "queue_capacity": None,
                        "current_queue_depth": None,
                        "oldest_event_age_seconds": None,
                        "total_processed": None,
                        "total_rejected": None,
                        "total_failed": None,
                        "total_retried": None,
                        "packets_received": active_session.packets_received,
                        "packets_accepted": active_session.packets_accepted,
                        "flows_generated": active_session.flows_generated,
                        "batches_processed": None,
                        "items_dequeued": None,
                        "inference_success": None,
                        "benign_skipped": None,
                        "detections_persisted": None,
                        "inference_failures": None,
                        "persistence_failures": None,
                        "current_inference_throughput_fps": None,
                        "current_average_latency_ms": None,
                        "recent_p95_latency_ms": None,
                        "worker_health": worker_health,
                        "worker_last_heartbeat_at": None,
                        "last_packet_at": (
                            active_session.last_packet_at.isoformat()
                            if active_session.last_packet_at
                            else None
                        ),
                        "last_successfully_processed_timestamp": None,
                        "last_successfully_processed_event": None,
                        "recent_dropped_events": [],
                        "is_degraded": False,
                    })

                is_deg = active_session.dropped_count > 0
                hb_stale = False
                if active_session.worker_running and active_session.worker_last_heartbeat_at:
                    hb_stale = (timezone.now() - active_session.worker_last_heartbeat_at).total_seconds() > 15.0

                if active_session.worker_running and hb_stale:
                    worker_health = "stale"
                    is_deg = True
                elif active_session.worker_running:
                    worker_health = "running"
                elif active_session.status == CaptureLifecycleState.STOPPED:
                    worker_health = "stopped"
                else:
                    worker_health = "not_observable"

                overall_status = (
                    "degraded"
                    if is_deg
                    else ("healthy" if worker_health == "running" else "not_observable")
                )
                return Response({
                    "status": overall_status,
                    "inference_mode": active_session.inference_mode,
                    "queue_configured": True,
                    "queue_capacity": active_session.queue_capacity,
                    "current_queue_depth": active_session.queue_depth,
                    "oldest_event_age_seconds": None,
                    "total_processed": active_session.items_dequeued,
                    "total_rejected": active_session.dropped_count,
                    "total_failed": active_session.failures_count,
                    "total_retried": active_session.retried_count,
                    "packets_received": active_session.packets_received,
                    "packets_accepted": active_session.packets_accepted,
                    "flows_generated": active_session.flows_generated,
                    "batches_processed": active_session.batches_processed,
                    "items_dequeued": active_session.items_dequeued,
                    "inference_success": active_session.inference_success,
                    "benign_skipped": active_session.benign_skipped,
                    "detections_persisted": active_session.detections_persisted,
                    "inference_failures": active_session.inference_failures,
                    "persistence_failures": active_session.persistence_failures,
                    "current_inference_throughput_fps": None,
                    "current_average_latency_ms": None,
                    "recent_p95_latency_ms": None,
                    "worker_health": worker_health,
                    "worker_last_heartbeat_at": (
                        active_session.worker_last_heartbeat_at.isoformat()
                        if active_session.worker_last_heartbeat_at
                        else None
                    ),
                    "last_packet_at": (
                        active_session.last_packet_at.isoformat()
                        if active_session.last_packet_at
                        else None
                    ),
                    "last_successfully_processed_timestamp": None,
                    "last_successfully_processed_event": None,
                    "recent_dropped_events": [],
                    "is_degraded": is_deg,
                })

            return Response({
                "status": "idle",
                "inference_mode": CaptureInferenceMode.CAPTURE_ONLY,
                "queue_configured": False,
                "queue_capacity": None,
                "current_queue_depth": None,
                "oldest_event_age_seconds": None,
                "total_processed": None,
                "total_rejected": None,
                "total_failed": None,
                "total_retried": None,
                "packets_received": None,
                "packets_accepted": None,
                "flows_generated": None,
                "batches_processed": None,
                "items_dequeued": None,
                "inference_success": None,
                "benign_skipped": None,
                "detections_persisted": None,
                "inference_failures": None,
                "persistence_failures": None,
                "current_inference_throughput_fps": None,
                "current_average_latency_ms": None,
                "recent_p95_latency_ms": None,
                "worker_health": "idle",
                "worker_last_heartbeat_at": None,
                "last_packet_at": None,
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

        hb_ts = getattr(w_m, "last_heartbeat_timestamp", None) if w_m else None
        hb_iso = (
            datetime.fromtimestamp(float(hb_ts), tz=dt_timezone.utc).isoformat()
            if isinstance(hb_ts, (int, float))
            else None
        )
        coord_snap = coord.get_status_snapshot() if coord is not None else None
        inf_success = (
            (int(getattr(w_m, "inference_success", 0)) + int(getattr(w_m, "benign_skipped", 0)))
            if w_m
            else None
        )

        return Response({
            "status": overall_status,
            "inference_mode": coord.inference_mode if coord is not None else (CaptureInferenceMode.LIVE if worker_inst else "unknown"),
            "queue_configured": True,
            "queue_capacity": queue_inst.maxsize,
            "current_queue_depth": q_m.current_depth,
            "oldest_event_age_seconds": q_m.oldest_event_age_seconds,
            "total_processed": getattr(w_m, "items_dequeued", q_m.dequeued_count) if w_m else q_m.dequeued_count,
            "total_rejected": q_m.dropped_count,
            "total_failed": (getattr(w_m, "inference_failures", 0) + getattr(w_m, "persistence_failures", 0)) if w_m else None,
            "total_retried": getattr(w_m, "total_retried", 0) if w_m else None,
            "packets_received": coord_snap.get("packets_received") if coord_snap else None,
            "packets_accepted": coord_snap.get("packets_accepted") if coord_snap else None,
            "flows_generated": coord_snap.get("flows_generated") if coord_snap else None,
            "batches_processed": getattr(w_m, "batches_processed", None) if w_m else None,
            "items_dequeued": getattr(w_m, "items_dequeued", None) if w_m else None,
            "inference_success": inf_success,
            "benign_skipped": getattr(w_m, "benign_skipped", None) if w_m else None,
            "detections_persisted": getattr(w_m, "detections_persisted", None) if w_m else None,
            "inference_failures": getattr(w_m, "inference_failures", None) if w_m else None,
            "persistence_failures": getattr(w_m, "persistence_failures", None) if w_m else None,
            "current_inference_throughput_fps": getattr(w_m, "throughput_fps", None) if w_m else None,
            "current_average_latency_ms": getattr(w_m, "latency_average_ms", None) if w_m else None,
            "recent_p95_latency_ms": getattr(w_m, "p95_latency_ms", None) if w_m else None,
            "worker_health": worker_health,
            "worker_last_heartbeat_at": hb_iso,
            "last_packet_at": coord_snap.get("last_packet_at") if coord_snap else None,
            "last_successfully_processed_timestamp": last_ts,
            "last_successfully_processed_event": last_event,
            "recent_dropped_events": queue_inst.get_dropped_events(limit=10),
            "is_degraded": is_degraded,
        })


class BehavioralPortScanAlertListView(views.APIView):
    """
    GET /api/v1/network/behavioral-alerts/
    Read-only listing of non-ML behavioral TCP SYN PortScan heuristic alerts.
    Strictly separated from ML LiveDetection records.
    """

    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        raw_window = request.query_params.get("window_minutes", "60")
        try:
            window_minutes = int(raw_window)
            if not (1 <= window_minutes <= 1440):
                raise ValueError
        except (TypeError, ValueError):
            return Response(
                {"error": "window_minutes must be an integer between 1 and 1440."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        cutoff = timezone.now() - timedelta(minutes=window_minutes)
        qs = BehavioralPortScanAlert.objects.filter(detected_at__gte=cutoff).order_by("-detected_at")
        total_count = qs.count()
        rows = list(qs[:100])

        return Response({
            "window_minutes": window_minutes,
            "provenance": "behavioral_portscan_heuristic",
            "total_count": total_count,
            "results": [
                {
                    "event_uuid": str(r.event_uuid),
                    "provenance": r.provenance,
                    "category": r.category,
                    "source_ip": r.source_ip,
                    "destination_ip": r.destination_ip,
                    "distinct_port_count": r.distinct_port_count,
                    "destination_ports": r.destination_ports,
                    "window_seconds": r.window_seconds,
                    "threshold": r.threshold,
                    "detected_at": r.detected_at.isoformat(),
                    "session_id": r.capture_session.session_id if r.capture_session else None,
                }
                for r in rows
            ],
        })
