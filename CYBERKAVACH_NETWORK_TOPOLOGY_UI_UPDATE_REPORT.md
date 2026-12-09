# CYBERKAVACH AI — NETWORK TOPOLOGY UI UPDATE REPORT

**Project:** `D:\Development\CyberKavachAI`  
**Date:** December 8, 2026  
**Environment:** Frontend (`http://localhost:5174`, Vite v8.3.5) + Backend (`http://127.0.0.1:8000`, Django REST Framework)

---

## 1. Files Modified
- **Created:** [SubnetTopologyGraph.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/network/SubnetTopologyGraph.jsx)
- **Updated:** [NetworkMonitor.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/NetworkMonitor.jsx)
- **Preserved:** Backend discovery endpoints (`views_devices.py`, `device_discovery.py`), `NetworkGraph.jsx`, `ConnectedDevicesPanel.jsx`, `Datasets.jsx`, `LiveMonitoring.jsx`, and `network/topology/` APIs remain intact.

## 2. Old Section Removed
Inside the Investigator Network Monitor's second tab, the detection-derived **Network Flow Analysis** interface was cleanly removed:
- Dataset selector dropdown and detection-record refresh button
- Matching detection record count, observed entities count, and observed flows count
- Stored-detection `NetworkGraph` SVG, `All / Warning / Critical / Unknown` alert filters, and `Associated alert status` legend
- Misleading `"Derived only from stored detections with source and destination addresses; this is not live telemetry."` banner

## 3. New Observed Local Subnet Topology Implementation
- **Header & Dynamic Subnet:** Displays `Observed Local Subnet Topology (<subnet>)` dynamically from the active selected interface / discovery status (e.g., `<LOCAL_SUBNET_CIDR>`), with subtitle `Derived strictly from observed ARP & neighbor-table entries` and graph title `Local Network Topology Graph`.
- **Real Data & Honest Coverage:** Displays `Only devices observed through ARP and the operating-system neighbor table are displayed. This may not include every device connected to the network.` Uses distinct visual cards for **Gateway** (`#F5B942`), **Local Machine** (`#19E6A0`), and **Observed Devices** (`#35C7B8`), showing `Unknown` for unavailable manufacturers and `Unavailable` for missing MACs without inventing peer-to-peer links or fake devices.
- **Controls & Behavior:** Interface selector, explicit `Discover Devices` button (respecting cooldown/concurrency/RBAC without auto-scanning on page load), read-only `Refresh` button, search filter (`IP, MAC, vendor…`), role filter chips (`All`, `Gateway`, `Local`, `Discovered`), fullscreen toggle, and zoom/pan/fit-view controls.
- **Device Details Panel:** Selecting any node opens an 8-field details drawer (`IP Address`, `MAC Address`, `Manufacturer`, `Interface`, `Discovery Source`, `Last Observed`, `Gateway Status`, `Discovery Status`).

## 4. Actual API / Data Sources Used
- `GET /api/v1/network/devices/interfaces/` (`DeviceInterfacesView`)
- `GET /api/v1/network/devices/status/` (`DeviceStatusView`)
- `POST /api/v1/network/devices/discover/` (`DeviceDiscoverView`, `IsInvestigatorOnly`)

## 5. Device Discovery Verification (Live Browser)
- Tested as Investigator `analyst_sarah` on `/investigator/network` (`Wi-Fi — <LOCAL_HOST_IP> (<LOCAL_SUBNET_CIDR>) [Default]`):
  - Rendered **6 observed nodes**: `LOCAL HOST` (`<LOCAL_HOST_IP>`), `GATEWAY` (`<GATEWAY_IP>`), and `4` observed devices (`<OBSERVED_DEVICE_IP_1>`, `.124`, `.138`, `.157`).
  - `Refresh` updated `Last Discovered` cleanly (`10:57:20 AM` → `11:10:03 AM`).
  - Clicking `Discover Devices` respected the 15s request timeout (`"Discovery request timed out while waiting for local ARP responses."`) while preserving the 6 cached observed devices cleanly.
  - Clicking `LOCAL HOST` (`<LOCAL_HOST_IP>`) opened the Device Details panel with all 8 fields populated.

## 6. Responsive Test Results & Screenshots
Initial browser QA found floating ReactFlow `<Panel>` overlays (`top-right` filter chips and `bottom-right` legend) overlapping nodes on `768×1024`, `430×932`, `375×812`, and `320×700`. Moving the role filter chips and legend into a non-overlapping bar above the ReactFlow canvas resolved all overlaps.

Re-verified across all **7 viewports** (`1920×1080`, `1366×768`, `1024×768`, `768×1024`, `430×932`, `375×812`, `320×700`):
- **`0`** console errors, **`0`** failed HTTP requests, **`0`** horizontal page overflow
- **`0`** node-to-overlay overlaps, **`0`** node-pair overlaps, **`6/6`** nodes inside the visible `.react-flow` canvas

Saved screenshots in `docs/academic_demo/evidence/browser_qa/subnet_topology/`:
- `step_20_shot_1.png` (`1920×1080`)
- `step_22_shot_1.png` (`1366×768` with Device Details open)
- `step_62_shot_1.png` (`768×1024`)
- `step_62_shot_2.png` & `step_68_shot_1.png` (`375×812`)
- `step_62_shot_3.png` & `step_68_shot_2.png` (`320×700`)

## 7. Regression Test Results
- **Frontend:** `npm run lint` (`0` errors), `npm run build` (`✓ built in 21.39s`).
- **Backend (`network.tests.test_device_discovery`, `network.tests.test_behavioral_portscan_detector`, `tests.test_live_capture_inference_fix`):** **`Ran 36 tests in 8.112s — OK`**.
- **Django Checks:** `manage.py check` (`0` issues), `manage.py makemigrations --check --dry-run` (`No changes detected`).
- **Browser Regression Routes:** `/investigator/live-monitoring` and `/datasets` loaded cleanly with `0` console errors and `0` failed requests.

## 8. Preservation Checks
- **Pinned RF v2 SHA-256 (`phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib`):**
  - Before: `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7`
  - After:  `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7` (Unchanged)
- **Git HEAD (`feature/synopsis-alignment`):**
  - Before: `6b4ac52c5c55ee84531a976c95cbcb92f418bb4e`
  - After:  `6b4ac52c5c55ee84531a976c95cbcb92f418bb4e` (Unchanged)
