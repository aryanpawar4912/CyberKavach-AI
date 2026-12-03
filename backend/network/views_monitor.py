'''Live monitoring API for PacketCaptureEngine.

Provides endpoints:
  GET    /api/monitor/status/    – capture status and statistics
  POST   /api/monitor/start/     – start capture on a given interface
  POST   /api/monitor/stop/      – stop current capture
  GET    /api/monitor/interfaces/ – list available interfaces
  GET    /api/monitor/flows/      – current flow table (metadata only)

All endpoints require JWT authentication (IsAuthenticated).
'''

from rest_framework import status, views
from rest_framework.response import Response
from accounts.permissions import IsInvestigatorOrReadOnlyAdministrator, IsInvestigatorOnly

from .capture import (
    PacketCaptureEngine,
    CapturePermissionError,
    InterfaceNotFoundError,
    NpcapNotAvailableError,
    PacketCaptureError,
)

# Singleton engine shared across requests
engine = PacketCaptureEngine()


class MonitorStatusView(views.APIView):
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        return Response({
            "running": engine._is_running,
            "interface": engine.interface_used,
            "captured_packets": engine.packets_captured,
            "captured_bytes": engine.bytes_captured,
        })


class MonitorStartView(views.APIView):
    permission_classes = [IsInvestigatorOnly]

    def post(self, request):
        iface = request.data.get("interface")
        if not iface:
            return Response(
                {"error": "Interface name required."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        try:
            engine.start(interface=iface)
        except CapturePermissionError as e:
            return Response({"error": str(e)}, status=status.HTTP_403_FORBIDDEN)
        except InterfaceNotFoundError as e:
            return Response({"error": str(e)}, status=status.HTTP_404_NOT_FOUND)
        except NpcapNotAvailableError as e:
            return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        except PacketCaptureError as e:
            return Response({"error": str(e)}, status=status.HTTP_400_BAD_REQUEST)
        except RuntimeError as e:  # duplicate start or other runtime issues
            return Response({"error": str(e)}, status=status.HTTP_409_CONFLICT)
        return Response({"status": "started", "interface": iface}, status=status.HTTP_200_OK)


class MonitorStopView(views.APIView):
    permission_classes = [IsInvestigatorOnly]

    def post(self, request):
        if not engine._is_running:
            return Response({"error": "Capture not running."}, status=status.HTTP_400_BAD_REQUEST)
        engine.stop()
        return Response({"status": "stopped"}, status=status.HTTP_200_OK)


class MonitorInterfacesView(views.APIView):
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        interfaces = PacketCaptureEngine.list_interfaces()
        return Response({"interfaces": interfaces})


class MonitorFlowsView(views.APIView):
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        # Return flow metadata only – no raw packet payloads.
        try:
            flows = engine.flow_table.as_dict()  # as_dict() is a helper that returns a serialisable dict
        except Exception:
            # In case as_dict is not defined, fall back to a simple representation
            flows = [
                {
                    "src": f.src_ip,
                    "dst": f.dst_ip,
                    "src_port": f.src_port,
                    "dst_port": f.dst_port,
                    "protocol": f.protocol,
                    "direction": f.direction,
                    "packets": f.packet_count,
                    "bytes": f.byte_count,
                }
                for f in engine.flow_table.flows.values()
            ]
        return Response({"flows": flows})


class QueueObservabilityView(views.APIView):
    """
    GET /api/network/monitor/queue-metrics/
    Returns truthful, real-time operational observability metrics for the
    inference queue, worker health, overload state, and latency percentiles.
    """
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        from .capture.inference_queue import get_active_queue
        from machine_learning.live_worker import get_active_worker

        queue_inst = get_active_queue("default") or getattr(engine, "inference_queue", None)
        worker_inst = get_active_worker("default") or getattr(engine, "shadow_worker", None)

        if queue_inst is None:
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
