# CyberKavach AI — P4 Unified Live Capture Coordinator & Npcap Validation Report

**Project:** `D:\Development\CyberKavachAI`  
**Branch:** `feature/synopsis-alignment` (branched from `v1.0.0-academic-demo` at `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb`)  
**Release Tag Status:** `v1.0.0-academic-demo` preserved unchanged  
**Validated Random Forest v2 SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (verified unchanged)  
**Commit / Push Status:** Uncommitted working tree (no commits or pushes performed)

---

## 1. Original Architecture & Identified Discrepancies
- `run_live_detection.py` previously wired `FlowTable`, `InferenceQueue`, `ShadowInferenceWorker`, `LiveInferenceWorker`, and `PacketCaptureEngine`, but did not persist session state or register active queues/workers for REST visibility.
- `backend/network/views_monitor.py` instantiated a bare module-level `engine = PacketCaptureEngine()` without `InferenceQueue` or `LiveInferenceWorker`, and `MonitorFlowsView` referenced non-existent `FlowRecord` attributes (`f.src_ip`, `f.dst_ip`, `f.packet_count`).

---

## 2. Unified Coordinator Design (`backend/network/live_capture_coordinator.py`)
`LiveCaptureCoordinator` owns the end-to-end pipeline:
`Packet Source -> PacketCaptureEngine -> FlowTable -> FeatureExtractor -> InferenceQueue -> LiveInferenceWorker / ShadowInferenceWorker -> LiveDetection`
- Registers active queue/worker under `"default"` (`register_active_queue` / `register_active_worker`) for `QueueObservabilityView`.
- Uses `FlowTable` counters (`total_flows_created`, `total_flows_reaped`, `len(_flows)`), `InferenceQueue` metrics (`maxsize=5000`), and `LiveInferenceWorker` adaptive micro-batching (`DEFAULT_MAX_BATCH_SIZE=32`, `DEFAULT_MAX_WAIT_SECONDS=0.05`).

---

## 3. Process Ownership & Concurrency Model
- Added `CaptureSession` (`backend/network/models.py`, migration `network.0001_initial`) to persist session state (`session_id`, `capture_source`, `status`, `owner_pid`, `owner_host`, `stop_requested`, counters, sanitized `last_error`).
- Single-owner enforcement: `_claim_db_session()` refuses duplicate active coordinators across live PIDs (`DuplicateCoordinatorError`) and safely closes stale rows from terminated PIDs.
- REST `MonitorStopView` stops an in-process coordinator directly or sets `stop_requested=True` on an external `run_live_detection` `CaptureSession`.
- **Deployment Constraint:** SQLite is used for local development; single-owner capture supervision per host/DB is enforced.

---

## 4. Capture Lifecycle States
Explicit `CaptureLifecycleState` values:
`STOPPED`, `STARTING`, `RUNNING`, `STOPPING`, `ERROR`, `PERMISSION_REQUIRED`, `DEVICE_UNAVAILABLE`.
Failed or permission-denied starts never report `RUNNING` and never silently fall back to synthetic mode.

---

## 5. Native Npcap Preflight & Validation Results
- **Preflight (`manage.py run_live_detection --preflight --interface "Loopback Pseudo-Interface 1"`):**
  - `scapy_available: true`, `is_windows: true`, `npcap_installed: true`, `pcap_provider: "Npcap/WinPcap"`, `interface_count: 57`, `resolved_interface: "\\Device\\NPF_Loopback"`.
- **Native Capture Attempt (`PacketCaptureEngine.start(interface="Loopback Pseudo-Interface 1")`):**
  - **NATIVE NPCAP NOT VERIFIED** — Raised `CapturePermissionError`: `\Device\NPF_Loopback: You don't have permission to perform this capture on that device (The helper program for "Admin-only Mode" must be allowed to make changes to your device)`.
  - Per security rules, OS permissions and Npcap Admin-only settings were NOT bypassed or altered.

---

## 6. Synthetic Lab & Automated Verification
- **SYNTHETIC TEST VERIFIED** / **AUTOMATED TEST VERIFIED** (`backend/tests/test_p4_live_capture_coordinator.py`):
  - Verified `synthetic_lab` start -> idempotent restart -> 6-packet TCP SYN burst injection (`Raw` payload stripped in-memory) -> `FlowTable` aggregation (`flows_generated=6`) -> `InferenceQueue` -> `LiveInferenceWorker` -> graceful `stop()` (`unprocessed_remaining=0`, `CaptureSession` persisted as `STOPPED`).
  - Verified `native_npcap` refuses `inject_synthetic_packets()`, `CapturePermissionError` -> `PERMISSION_REQUIRED`, `InterfaceNotFoundError` -> `DEVICE_UNAVAILABLE`, duplicate coordinator refusal, and path sanitization (`sanitize_client_error`).

---

## 7. FlowTable, 8-Feature Contract & Inference Queue Integration
- Verified `FlowTable` bidirectional 5-tuple aggregation and `FeatureExtractor` 8-feature order (`Destination Port`, `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Flow IAT Mean`, `Init Win Bytes Fwd`, `SYN Flag Count`).
- Verified `InferenceQueue` (`maxsize=5000`, drop accounting) and `LiveInferenceWorker` (`max_batch_size=32`, `max_wait_seconds=0.05`, SHA-256 pinned Random Forest v2).

---

## 8. Monitoring API & Frontend Changes
- **Backend (`backend/network/views_monitor.py`):**
  - `MonitorStatusView`, `MonitorStartView`, `MonitorStopView`, `MonitorFlowsView`, and `QueueObservabilityView` now read live `LiveCaptureCoordinator` or persisted `CaptureSession` state, distinguish `STOPPED`/`RUNNING`/`PERMISSION_REQUIRED`/`DEVICE_UNAVAILABLE`/`metrics_available`, use `FeatureExtractor.extract_flow_metadata()`, and sanitize errors.
  - Preserved non-starting `engine = PacketCaptureEngine()` reference for `test_shadow_mode_configuration.py` compatibility.
- **Management Command (`backend/network/management/commands/run_live_detection.py`):**
  - Delegates to `LiveCaptureCoordinator`, adds `--source` and `--preflight`, preserves mock injection points.
- **Frontend (`LiveMonitoring.jsx`, `MonitoringHeader.jsx`, `otherServices.js`):**
  - Fetches `/api/v1/network/monitor/status/` and `/api/v1/network/monitor/queue-metrics/` to display truthful capture labels (`NATIVE CAPTURE ACTIVE`, `SYNTHETIC LAB ACTIVE`, `STOPPED`, `PERMISSION REQUIRED`, `DEVICE UNAVAILABLE`, `CAPTURE ERROR`, `METRICS UNAVAILABLE`), interface, queue depth/drops, and sanitized `last_error`.

---

## 9. RBAC & Security
- `MonitorStartView` / `MonitorStopView`: `IsInvestigatorOnly`.
- `MonitorStatusView` / `MonitorInterfacesView` / `MonitorFlowsView` / `QueueObservabilityView`: `IsInvestigatorOrReadOnlyAdministrator`.
- `StandardUser` denied (`403 Forbidden`); filesystem paths redacted from `last_error`.

---

## 10. Regression, Lint, Build & Preservation Results
- **Targeted P4 + `run_live_detection` Suite:** `45 tests ran in 12.679s — OK`
- **Shadow Mode Configuration Suite:** `6 tests ran in 0.021s — OK`
- **Full Consolidated Backend Suite (`cd backend; .\venv\Scripts\python.exe manage.py test detection.tests network.tests machine_learning.tests alerts.tests tests --verbosity=1`):**
  - **Ran 662 tests in 451.054s — OK (0 failures, 0 errors, 0 skipped)**.
- **Django Check & Migration Check:** `System check identified no issues (0 silenced).` / `No changes detected`.
- **Frontend Lint (`cd frontend; npm run lint`):** `oxlint` -> `0 errors` (exit `0`).
- **Frontend Build (`cd frontend; npm run build`):** `vite build` -> `built in 2.10s` (exit `0`).
- **Random Forest v2 SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (unchanged).
- **Git State:** Branch `feature/synopsis-alignment` at `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb`; `v1.0.0-academic-demo` unchanged; no commits or pushes performed.

---

## 11. Final Acceptance Decision
**CONDITIONALLY ACCEPTED** — Unified `LiveCaptureCoordinator`, `CaptureSession` persistence, `views_monitor.py` & `run_live_detection.py` unification, frontend telemetry integration, and all **662** backend tests + `oxlint` + `vite build` passed with zero errors. Native Npcap packet reception could not be validated in this non-elevated terminal due to Windows Npcap Admin-only Mode (`CapturePermissionError` on `\Device\NPF_Loopback`).
