"""
Automated tests for Local Network Device Discovery service and REST APIs.

All packet transmission (Scapy srp) and OS route/neighbor queries are mocked;
no real LAN scans are performed during automated testing.
"""

import ipaddress
import threading
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from accounts.models import UserRole
from network.device_discovery import (
    DiscoveryConcurrencyError,
    DiscoveryCooldownError,
    DiscoveryValidationError,
    LocalNetworkDiscoveryService,
    is_rfc1918_ipv4,
    is_rfc1918_network,
    lookup_oui_manufacturer,
    normalize_mac,
)

User = get_user_model()


class DeviceDiscoveryServiceTests(TestCase):
    def setUp(self):
        self.raw_ifaces = [
            {
                "name": "Loopback Pseudo-Interface 1",
                "description": "Software Loopback Interface",
                "ips": ["127.0.0.1"],
                "mac": "",
                "is_loopback": True,
                "device": r"\Device\NPF_Loopback",
            },
            {
                "name": "Ethernet 2",
                "description": "VirtualBox Host-Only Ethernet Adapter",
                "ips": ["192.168.56.1"],
                "mac": "0a:00:27:00:00:12",
                "is_loopback": False,
                "device": r"\Device\NPF_{VBOX}",
            },
            {
                "name": "Local Area Connection* 1",
                "description": "Microsoft Wi-Fi Direct Virtual Adapter",
                "ips": ["169.254.93.71"],
                "mac": "ba:1e:a4:df:30:71",
                "is_loopback": False,
                "device": r"\Device\NPF_{WIFIDIRECT}",
            },
            {
                "name": "Wi-Fi",
                "description": "Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter",
                "ips": ["192.168.1.139"],
                "mac": "b8:1e:a4:df:30:71",
                "is_loopback": False,
                "device": r"\Device\NPF_{WIFI-GUID}",
            },
            {
                "name": "Ethernet",
                "description": "Realtek PCIe GbE Family Controller",
                "ips": ["8.8.8.8"],  # Public IP must be rejected
                "mac": "40:c2:ba:41:4b:1b",
                "is_loopback": False,
                "device": r"\Device\NPF_{ETH-PUB}",
            },
        ]

    def test_rfc1918_validation_and_public_rejection(self):
        self.assertTrue(is_rfc1918_ipv4("192.168.1.1"))
        self.assertTrue(is_rfc1918_ipv4("10.0.0.5"))
        self.assertTrue(is_rfc1918_ipv4("172.16.5.10"))
        self.assertFalse(is_rfc1918_ipv4("8.8.8.8"))
        self.assertFalse(is_rfc1918_ipv4("169.254.1.1"))
        self.assertFalse(is_rfc1918_ipv4("127.0.0.1"))
        self.assertTrue(is_rfc1918_network(ipaddress.IPv4Network("192.168.1.0/24")))
        self.assertFalse(is_rfc1918_network(ipaddress.IPv4Network("8.8.8.0/24")))

    def test_oui_and_mac_normalization(self):
        self.assertEqual(normalize_mac("B8-1E-A4-DF-30-71"), "b8:1e:a4:df:30:71")
        self.assertEqual(normalize_mac("00:00:00:00:00:00"), "Unknown")
        self.assertEqual(lookup_oui_manufacturer("b8:1e:a4:df:30:71"), "Realtek")
        self.assertEqual(lookup_oui_manufacturer("aa:bb:cc:dd:ee:ff"), "Unknown")

    def test_active_interface_filtering_and_default_selection(self):
        svc = LocalNetworkDiscoveryService(cooldown_seconds=0)
        win_info = {"wi-fi": {"ip": "192.168.1.139", "prefix_len": 24, "gateway": "192.168.1.1"}}
        with (
            mock.patch("network.device_discovery.PacketCaptureEngine.list_interfaces", return_value=self.raw_ifaces),
            mock.patch("network.device_discovery._get_windows_ip_and_route_info", return_value=(win_info, "Wi-Fi")),
            mock.patch("network.device_discovery._get_scapy_default_route", return_value=("192.168.1.139", "192.168.1.1")),
        ):
            eligible = svc.list_eligible_interfaces()

        self.assertEqual(len(eligible), 1)
        self.assertEqual(eligible[0]["name"], "Wi-Fi")
        self.assertTrue(eligible[0]["is_default"])
        self.assertEqual(eligible[0]["subnet"], "192.168.1.0/24")
        self.assertEqual(eligible[0]["default_gateway"], "192.168.1.1")
        sanitized = svc.sanitize_interface_for_api(eligible[0])
        self.assertNotIn("_device", sanitized)
        self.assertNotIn("NPF_", str(sanitized))

    def test_oversized_subnet_skips_active_arp_and_uses_neighbors(self):
        svc = LocalNetworkDiscoveryService(cooldown_seconds=0)
        win_info = {"wi-fi": {"ip": "10.10.1.5", "prefix_len": 16, "gateway": "10.10.0.1"}}
        large_iface = [{
            "name": "Wi-Fi",
            "description": "Realtek RTL8852BE WiFi 6",
            "ips": ["10.10.1.5"],
            "mac": "b8:1e:a4:df:30:71",
            "is_loopback": False,
            "device": r"\Device\NPF_{WIFI-GUID}",
        }]
        with (
            mock.patch("network.device_discovery.PacketCaptureEngine.list_interfaces", return_value=large_iface),
            mock.patch("network.device_discovery._get_windows_ip_and_route_info", return_value=(win_info, "Wi-Fi")),
            mock.patch("network.device_discovery._get_scapy_default_route", return_value=("10.10.1.5", "10.10.0.1")),
            mock.patch.object(svc, "_run_active_arp") as mock_arp,
            mock.patch.object(svc, "_read_os_neighbor_table", return_value=[{"ip": "10.10.0.1", "mac": "50:c7:bf:11:22:33"}]),
            mock.patch("network.device_discovery.resolve_local_hostname", return_value="Unknown"),
        ):
            res = svc.discover("Wi-Fi")

        mock_arp.assert_not_called()
        self.assertEqual(res["total_devices"], 2)
        self.assertTrue(any("256" in w for w in res["warnings"]))
        gw = next(d for d in res["devices"] if d["ip_address"] == "10.10.0.1")
        self.assertTrue(gw["is_gateway"])
        self.assertEqual(gw["discovery_method"], "neighbor_table")
        self.assertEqual(gw["manufacturer"], "TP-Link")

    def test_arp_response_parsing_deduplication_and_neighbor_merge(self):
        svc = LocalNetworkDiscoveryService(cooldown_seconds=0)
        win_info = {"wi-fi": {"ip": "192.168.1.139", "prefix_len": 24, "gateway": "192.168.1.1"}}

        pkt_gw = mock.MagicMock(psrc="192.168.1.1", hwsrc="50:c7:bf:aa:bb:cc")
        pkt_phone = mock.MagicMock(psrc="192.168.1.42", hwsrc="3c:22:fb:11:22:33")
        pkt_dup = mock.MagicMock(psrc="192.168.1.42", hwsrc="3c:22:fb:11:22:33")

        with (
            mock.patch("network.device_discovery.PacketCaptureEngine.list_interfaces", return_value=self.raw_ifaces),
            mock.patch("network.device_discovery._get_windows_ip_and_route_info", return_value=(win_info, "Wi-Fi")),
            mock.patch("network.device_discovery._get_scapy_default_route", return_value=("192.168.1.139", "192.168.1.1")),
            mock.patch("scapy.all.srp", return_value=([(None, pkt_gw), (None, pkt_phone), (None, pkt_dup)], [])),
            mock.patch.object(svc, "_read_os_neighbor_table", return_value=[
                {"ip": "192.168.1.42", "mac": "3c:22:fb:11:22:33"},
                {"ip": "192.168.1.77", "mac": "24:0a:c4:99:88:77"},
            ]),
            mock.patch("network.device_discovery.resolve_local_hostname", return_value="Unknown"),
        ):
            res = svc.discover("Wi-Fi")

        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["total_devices"], 4)  # local + gw + .42 + .77 (deduped)
        dev42 = next(d for d in res["devices"] if d["ip_address"] == "192.168.1.42")
        self.assertEqual(dev42["discovery_method"], "arp_response")
        self.assertEqual(dev42["manufacturer"], "Apple")
        dev77 = next(d for d in res["devices"] if d["ip_address"] == "192.168.1.77")
        self.assertEqual(dev77["discovery_method"], "neighbor_table")
        self.assertEqual(dev77["manufacturer"], "Espressif")

    def test_permission_denied_and_timeout_fallback(self):
        svc = LocalNetworkDiscoveryService(cooldown_seconds=0)
        win_info = {"wi-fi": {"ip": "192.168.1.139", "prefix_len": 24, "gateway": "192.168.1.1"}}

        with (
            mock.patch("network.device_discovery.PacketCaptureEngine.list_interfaces", return_value=self.raw_ifaces),
            mock.patch("network.device_discovery._get_windows_ip_and_route_info", return_value=(win_info, "Wi-Fi")),
            mock.patch("network.device_discovery._get_scapy_default_route", return_value=("192.168.1.139", "192.168.1.1")),
            mock.patch("scapy.all.srp", side_effect=PermissionError("Npcap admin required")),
            mock.patch.object(svc, "_read_os_neighbor_table", return_value=[{"ip": "192.168.1.1", "mac": "50:c7:bf:aa:bb:cc"}]),
            mock.patch("network.device_discovery.resolve_local_hostname", return_value="Unknown"),
        ):
            res = svc.discover("Wi-Fi")

        self.assertEqual(res["status"], "completed_with_warnings")
        self.assertTrue(any("privileges" in w.lower() for w in res["warnings"]))
        self.assertEqual(res["total_devices"], 2)

        with (
            mock.patch("network.device_discovery.PacketCaptureEngine.list_interfaces", return_value=self.raw_ifaces),
            mock.patch("network.device_discovery._get_windows_ip_and_route_info", return_value=(win_info, "Wi-Fi")),
            mock.patch("network.device_discovery._get_scapy_default_route", return_value=("192.168.1.139", "192.168.1.1")),
            mock.patch("scapy.all.srp", side_effect=OSError("timed out")),
            mock.patch.object(svc, "_read_os_neighbor_table", return_value=[]),
            mock.patch("network.device_discovery.resolve_local_hostname", return_value="Unknown"),
        ):
            res_to = svc.discover("Wi-Fi")
        self.assertEqual(res_to["status"], "completed_with_warnings")
        self.assertEqual(res_to["total_devices"], 1)

    def test_concurrency_and_cooldown_enforcement(self):
        svc = LocalNetworkDiscoveryService(cooldown_seconds=10.0)
        svc._scanning = True
        with self.assertRaises(DiscoveryConcurrencyError):
            svc.discover("Wi-Fi")
        svc._scanning = False

        win_info = {"wi-fi": {"ip": "192.168.1.139", "prefix_len": 24, "gateway": "192.168.1.1"}}
        with (
            mock.patch("network.device_discovery.PacketCaptureEngine.list_interfaces", return_value=self.raw_ifaces),
            mock.patch("network.device_discovery._get_windows_ip_and_route_info", return_value=(win_info, "Wi-Fi")),
            mock.patch("network.device_discovery._get_scapy_default_route", return_value=("192.168.1.139", "192.168.1.1")),
            mock.patch.object(svc, "_run_active_arp", return_value=([], None)),
            mock.patch.object(svc, "_read_os_neighbor_table", return_value=[]),
            mock.patch("network.device_discovery.resolve_local_hostname", return_value="Unknown"),
        ):
            svc.discover("Wi-Fi")
            with self.assertRaises(DiscoveryCooldownError) as ctx:
                svc.discover("Wi-Fi")
            self.assertGreater(ctx.exception.retry_after_seconds, 0)


class DeviceDiscoveryAPITests(TestCase):
    def setUp(self):
        self.std = User.objects.create_user(username="disc_std", password="Password123!", email="std@local")
        self.std.profile.role = UserRole.STANDARD_USER
        self.std.profile.save()

        self.adm = User.objects.create_user(username="disc_adm", password="Password123!", email="adm@local")
        self.adm.profile.role = UserRole.ADMINISTRATOR
        self.adm.profile.save()

        self.inv = User.objects.create_user(username="disc_inv", password="Password123!", email="inv@local")
        self.inv.profile.role = UserRole.INVESTIGATOR
        self.inv.profile.save()

        self.anon_client = APIClient()
        self.std_client = APIClient(); self.std_client.force_authenticate(user=self.std)
        self.adm_client = APIClient(); self.adm_client.force_authenticate(user=self.adm)
        self.inv_client = APIClient(); self.inv_client.force_authenticate(user=self.inv)

    def test_rbac_and_forbidden_target_rejection(self):
        iface_url = reverse("network-device-interfaces")
        disc_url = reverse("network-device-discover")
        status_url = reverse("network-device-status")

        # Unauthenticated and Standard User blocked
        self.assertEqual(self.anon_client.get(iface_url).status_code, status.HTTP_401_UNAUTHORIZED)
        self.assertEqual(self.std_client.get(iface_url).status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(self.std_client.get(status_url).status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(self.std_client.post(disc_url, {}, format="json").status_code, status.HTTP_403_FORBIDDEN)

        # Administrator read-only allowed on GET, blocked on POST discover
        self.assertEqual(self.adm_client.get(status_url).status_code, status.HTTP_200_OK)
        self.assertEqual(self.adm_client.post(disc_url, {}, format="json").status_code, status.HTTP_403_FORBIDDEN)

        # Investigator cannot pass arbitrary target CIDR/IP/device_path
        for bad_body in (
            {"cidr": "8.8.8.0/24"},
            {"subnet": "192.168.1.0/24"},
            {"target": "1.1.1.1"},
            {"device_path": r"\Device\NPF_{1234}"},
        ):
            resp = self.inv_client.post(disc_url, bad_body, format="json")
            self.assertEqual(resp.status_code, status.HTTP_400_BAD_REQUEST)

    def test_existing_network_topology_endpoint_preserved(self):
        resp = self.inv_client.get(reverse("network-topology"))
        self.assertEqual(resp.status_code, status.HTTP_200_OK)
        self.assertIn("nodes", resp.json())
        self.assertIn("edges", resp.json())
