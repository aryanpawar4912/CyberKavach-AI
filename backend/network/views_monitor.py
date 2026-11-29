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
