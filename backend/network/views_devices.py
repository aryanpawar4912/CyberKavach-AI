"""
Authenticated REST API views for Local Network Device Discovery.

Endpoints:
  GET  /api/v1/network/devices/interfaces/ – list eligible local private IPv4 interfaces
  POST /api/v1/network/devices/discover/   – run bounded local ARP + neighbor discovery
  GET  /api/v1/network/devices/status/     – return latest discovery status & devices
"""

from rest_framework import status, views
from rest_framework.response import Response

from accounts.permissions import IsInvestigatorOnly, IsInvestigatorOrReadOnlyAdministrator
from .capture.packet_capture import PacketCaptureEngine
from .device_discovery import (
    DiscoveryConcurrencyError,
    DiscoveryCooldownError,
    DiscoveryValidationError,
    LocalNetworkDiscoveryService,
    get_discovery_service,
)
from .live_capture_coordinator import sanitize_client_error

_FORBIDDEN_CLIENT_KEYS = frozenset(
    {"subnet", "cidr", "target", "targets", "ip", "ip_range", "device", "device_path"}
)


class DeviceInterfacesView(views.APIView):
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        svc = get_discovery_service()
        eligible = svc.list_eligible_interfaces()
        sanitized = [LocalNetworkDiscoveryService.sanitize_interface_for_api(i) for i in eligible]
        default_iface = next((i["name"] for i in sanitized if i["is_default"]), None)
        npcap = PacketCaptureEngine.check_npcap_status()
        return Response({
            "interfaces": sanitized,
            "default_interface": default_iface,
            "npcap_available": bool(npcap.get("npcap_installed") and npcap.get("pcap_provider") == "Npcap/WinPcap"),
        })


class DeviceDiscoverView(views.APIView):
    permission_classes = [IsInvestigatorOnly]

    def post(self, request):
        data = request.data if isinstance(request.data, dict) else {}
        forbidden_present = sorted(_FORBIDDEN_CLIENT_KEYS.intersection(data.keys()))
        if forbidden_present:
            return Response(
                {
                    "error": (
                        "Client-supplied target ranges, CIDRs, IPs, or device paths are not permitted. "
                        "Select an eligible interface by name only."
                    )
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        interface_name = data.get("interface")
        if interface_name is not None:
            interface_name = str(interface_name).strip() or None

        svc = get_discovery_service()
        try:
            result = svc.discover(interface_name=interface_name)
            return Response(result, status=status.HTTP_200_OK)
        except DiscoveryConcurrencyError as exc:
            return Response({"error": sanitize_client_error(str(exc))}, status=status.HTTP_409_CONFLICT)
        except DiscoveryCooldownError as exc:
            return Response(
                {
                    "error": sanitize_client_error(str(exc)),
                    "retry_after_seconds": exc.retry_after_seconds,
                },
                status=status.HTTP_429_TOO_MANY_REQUESTS,
            )
        except DiscoveryValidationError as exc:
            return Response({"error": sanitize_client_error(str(exc))}, status=status.HTTP_400_BAD_REQUEST)


class DeviceStatusView(views.APIView):
    permission_classes = [IsInvestigatorOrReadOnlyAdministrator]

    def get(self, request):
        svc = get_discovery_service()
        return Response(svc.get_status(), status=status.HTTP_200_OK)
