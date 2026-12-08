# CyberKavach AI — Local Network Device Discovery Report

**Branch:** `feature/synopsis-alignment`  
**Base Local Commit:** `6b4ac52c5c55ee84531a976c95cbcb92f418bb4e` (unmodified; new changes kept uncommitted for review)  
**Pinned RF v2 Model SHA-256:** `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7`

---

## 1. Architecture & Implementation

Implemented a dedicated, bounded local IPv4 network device discovery subsystem alongside the existing stored-detection **Network Flow Analysis** topology view:

- **Backend Service (`backend/network/device_discovery.py`):**
  - `LocalNetworkDiscoveryService` enumerates active interfaces via `PacketCaptureEngine.list_interfaces()` and enriches IPv4 prefix lengths and default routes via Windows `Get-NetIPAddress` / `Get-NetRoute` (with Scapy `conf.route` fallback).
  - Filters out loopback, APIPA (`169.254.0.0/16`), VirtualBox, VMware, Hyper-V, Wi-Fi Direct, Bluetooth, and inactive adapters, selecting only active RFC1918 private IPv4 interfaces (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and defaulting to the active default-route interface.
  - Executes bounded Scapy ARP discovery (`srp`, `timeout=2.0`, `retry=0`) on subnets with `<= 256` IPv4 addresses, supplemented/backed up by the Windows OS neighbor table (`Get-NetNeighbor -AddressFamily IPv4` / `arp -a`).
  - Performs offline OUI manufacturer lookup (`OFFLINE_OUI_MAP`) and local reverse-DNS (`socket.gethostbyaddr`), returning `Unknown` when unresolvable. Distinguishes `Local CyberKavach Host`, `Gateway / Router` (only when confirmed by OS routing), and `Discovered Device`.
  - Stores the latest scan snapshot in a thread-safe in-memory state store (no extra database subsystem or packet payload retention).
- **Backend REST API (`backend/network/views_devices.py`, `backend/network/urls.py`):**
  - `GET /api/v1/network/devices/interfaces/` (`IsInvestigatorOrReadOnlyAdministrator`)
  - `POST /api/v1/network/devices/discover/` (`IsInvestigatorOnly`)
  - `GET /api/v1/network/devices/status/` (`IsInvestigatorOrReadOnlyAdministrator`)
- **Frontend UI (`frontend/src/components/network/ConnectedDevicesPanel.jsx`, `frontend/src/pages/NetworkMonitor.jsx`, `frontend/src/services/otherServices.js`):**
  - Added a top-level source switcher separating **MY CONNECTED NETWORK DEVICES** (live local LAN discovery) from **Network Flow Analysis (Stored Detections)**, preserving all existing dataset-derived topology functionality.

---

## 2. Changed File Inventory

### Backend
- `backend/network/device_discovery.py` (new)
- `backend/network/views_devices.py` (new)
- `backend/network/urls.py` (modified)
- `backend/network/tests/test_device_discovery.py` (new)

### Frontend
- `frontend/src/components/network/ConnectedDevicesPanel.jsx` (new)
- `frontend/src/pages/NetworkMonitor.jsx` (modified)
- `frontend/src/services/otherServices.js` (modified)

---

## 3. Security Restrictions

- **RFC1918 Only:** Only `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16` are permitted; public IPs are rejected.
- **No Client-Supplied Targets:** `POST /api/v1/network/devices/discover/` explicitly rejects `subnet`, `cidr`, `target`, `targets`, `ip`, `ip_range`, `device`, and `device_path` (`400 Bad Request`). Interface and subnet resolution happen strictly server-side.
- **Oversized Subnet Protection:** Subnets larger than `256` IPv4 addresses skip active ARP and use the OS neighbor table only with an explicit warning.
- **ARP Only & Bounded:** No port scanning, vulnerability scanning, OS fingerprinting, or external API lookups. `timeout=2.0`, `retry=0`, concurrency lock (`409 Conflict`), and `10.0s` cooldown (`429 Too Many Requests`).
- **Privacy & Path Sanitization:** Npcap `\Device\NPF_{GUID}` strings and local filesystem paths are stripped before returning API responses; endpoints require Investigator/Administrator RBAC.

---

## 4. Verification Results

- `manage.py test network.tests.test_device_discovery --verbosity=2`: **9/9 passed** (`OK` in `2.392s`, mocked Scapy `srp` and OS neighbor queries)
- `manage.py check`: `System check identified no issues (0 silenced).`
- `manage.py makemigrations --check --dry-run`: `No changes detected`
- `frontend`: `npm run lint` (`oxlint`, `0` errors) and `npm run build` (`vite build`, `✓ built in 2.42s`)
- RF v2 SHA-256 unchanged: `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7`

---

## 5. Known Limitations

- Active ARP discovery on Windows requires elevated Administrator privileges / Npcap; non-elevated runs fall back to the OS neighbor table and display a clear permission warning.
- Devices with host firewalls blocking ARP or sleeping Wi-Fi clients may not respond during a 2-second ARP window; CyberKavach AI does not claim that all connected devices can always be discovered.
- Offline OUI coverage is a compact built-in table (`Unknown` is shown for unlisted OUIs).

---

## 6. Personal Testing Instructions (Windows 11)

1. **Start Backend (in an elevated Administrator PowerShell for active ARP, or standard PowerShell for neighbor-table fallback):**
   ```powershell
   cd D:\Development\CyberKavachAI\backend
   ..\.venv\Scripts\python.exe manage.py runserver 127.0.0.1:8000
   ```
2. **Start Frontend (Terminal 2):**
   ```powershell
   cd D:\Development\CyberKavachAI\frontend
   npm run dev
   ```
3. **Open Network Page:** Navigate to `http://localhost:5173/login`, sign in as **Investigator**, and open `/investigator/network` (**MY CONNECTED NETWORK DEVICES** tab).
4. **Select Wi-Fi Adapter & Discover:** Select `Wi-Fi` (`Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter`), click **Discover Devices**, and inspect the discovered IP, MAC, Manufacturer, and Discovery Source columns.
5. **Cross-Check Against Windows Neighbor Table:**
   ```powershell
   Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -eq 'Wi-Fi' -and $_.State -ne 'Unreachable' } | Format-Table IPAddress, LinkLayerAddress, State
   ```
