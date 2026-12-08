# CyberKavach AI — Live Native Capture & ML Inference Activation Fix Report

**Branch:** `feature/synopsis-alignment`  
**Preserved Base Commit:** `a3fe3d45292ac9c4e9385bf6d07fa326a5d14e4c` (unmodified; all changes kept uncommitted for review)  
**Pinned RF v2 Model SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (verified on disk, unmodified)

---

## 1. Root Causes Resolved

1. **Missing `ML_LIVE_MODE_ENABLED` in Django settings (`backend/config/settings.py`):**
   - `run_live_detection.py` and `LiveCaptureCoordinator` gated live inference on `settings.ML_INFERENCE_ENABLED and getattr(settings, "ML_LIVE_MODE_ENABLED", False)`.
   - `ML_LIVE_MODE_ENABLED` was never defined in `backend/config/settings.py`, so `getattr(..., False)` always evaluated to `False`, even if the operator set `ML_LIVE_MODE_ENABLED=True` in the environment.
2. **Unenforced `--interface` in `run_live_detection` (`backend/network/management/commands/run_live_detection.py`):**
   - Native capture (`--source native_npcap`) accepted `interface=None` despite its own help text stating it is required.
   - `PacketCaptureEngine.start()` omitted `iface` from Scapy `AsyncSniffer`, falling back to `conf.iface` and logging `PacketCaptureEngine started on interface 'None'`.
3. **False-Positive Queue & Worker Health in `QueueObservabilityView` (`backend/network/views_monitor.py`):**
   - When `live=False` (or running cross-process via CLI), `QueueObservabilityView` inferred `queue_configured: True`, `queue_capacity: 5000`, and `worker_health: "running"` solely from `CaptureSession.status == "RUNNING"`, masking capture-only runs.
4. **Missing Native Packet Timestamp & Cross-Process Inference/BENIGN Counters:**
   - `PacketCaptureEngine` did not track `last_packet_at`, so `CaptureSession.last_packet_at` stayed `None` for native Npcap traffic.
   - `CaptureSession` lacked `inference_mode`, `queue_configured`, `queue_capacity`, `items_dequeued`, `inference_success`, `inference_failures`, `persistence_failures`, `benign_skipped`, `worker_running`, and `worker_last_heartbeat_at`.
   - `--duration > 0` sessions in `run_live_detection.py` did not persist intermediate telemetry until shutdown.

---

## 2. Changed Files & Migrations

- `backend/config/settings.py` — Added strict `_parse_bool_env` helper and `ML_LIVE_MODE_ENABLED` (default `False`, fails closed on invalid values with `ImproperlyConfigured`).
- `.env.example` — Added `ML_LIVE_MODE_ENABLED=False`.
- `backend/network/management/commands/run_live_detection.py` — Enforced non-empty, resolvable `--interface` for `native_npcap` before session creation; passed resolved Npcap device to `LiveCaptureCoordinator`; preserved optional `--interface` for `synthetic_lab`.
- `backend/network/models.py` — Added `CaptureInferenceMode` (`capture_only`, `shadow`, `live`, `shadow_and_live`) and persisted observability fields on `CaptureSession` with safe defaults (`capture_only`, `False`, `None`, `0`).
- `backend/network/migrations/0002_capturesession_benign_skipped_and_more.py` — Non-destructive migration adding the new `CaptureSession` fields; applied to local SQLite DB.
- `backend/network/capture/packet_capture.py` — Added thread-safe `last_packet_at` updated only inside `_packet_callback()` when a packet is received.
- `backend/machine_learning/live_worker.py` — Added `last_heartbeat_timestamp` and `total_successful_inferences` (`inference_success + benign_skipped`) on `LiveWorkerMetrics`.
- `backend/network/live_capture_coordinator.py` — Exposed `inference_mode`, `interfaces` list in `preflight_native_capture()`, native `last_packet_at` propagation, full worker/BENIGN/queue metric persistence, and a 1.0s background telemetry persistence thread (`CaptureTelemetryPersister`) stopped cleanly on shutdown.
- `backend/network/views_monitor.py` — Updated `_session_to_status_payload`, `MonitorStatusView`, and `QueueObservabilityView` to report truthful `inference_mode`, `queue_configured`, `worker_health` (`not_configured` / `not_observable` / `running` / `stopped` / `idle`), and persisted BENIGN/inference/packet/flow counters.
- `backend/network/tests/test_run_live_detection.py` — Updated existing mocked `native_npcap` calls to supply `--interface`.
- `backend/tests/test_live_capture_inference_fix.py` — Added 14 targeted regression tests covering settings, interface validation, packet timestamp, truthful observability, BENIGN visibility, and non-BENIGN persistence.

---

## 3. Configuration & Safe Opt-In Procedure

`ML_LIVE_MODE_ENABLED` defaults to `False` and requires `ML_INFERENCE_ENABLED=True`:
- Accepted true values (case-insensitive): `1`, `true`, `yes`, `on`, `t`
- Accepted false values (case-insensitive): `0`, `false`, `no`, `off`, `f`, or empty
- Invalid values raise `django.core.exceptions.ImproperlyConfigured` (fail-closed)
- When `DEBUG=False`, `ML_INFERENCE_ENABLED` still defaults to `False` unless explicitly enabled.

To opt in for a local native live-detection session (in an elevated Administrator shell):
```powershell
$env:ML_INFERENCE_ENABLED = "True"
$env:ML_LIVE_MODE_ENABLED = "True"
cd D:\Development\CyberKavachAI\backend
..\.venv\Scripts\python.exe manage.py run_live_detection --preflight --interface "Wi-Fi"
..\.venv\Scripts\python.exe manage.py run_live_detection --source native_npcap --interface "Wi-Fi" --duration 30
```

---

## 4. Interface-Resolution & Queue Observability Improvements

- **Interface Resolution:** `--preflight` now includes the enumerated `interfaces` list in its JSON output without starting capture. Actual `native_npcap` runs validate `--interface` against `PacketCaptureEngine.list_interfaces()` and `resolve_interface()`, failing with `CommandError` before `LiveCaptureCoordinator` or `CaptureSession` creation if missing or unresolvable, and logging the resolved `\Device\NPF_{...}` device.
- **Queue & Worker Observability:** `QueueObservabilityView` (`GET /api/v1/network/monitor/queue-metrics/`) no longer fabricates `queue_capacity=5000` or `worker_health="running"` from `CaptureSession.status == "RUNNING"`. Capture-only sessions report `inference_mode="capture_only"`, `queue_configured=false`, `queue_capacity=null`, and `worker_health="not_configured"`. Live cross-process sessions report persisted `worker_running`, `worker_last_heartbeat_at`, `items_dequeued`, `inference_success`, `benign_skipped`, `detections_persisted`, `inference_failures`, `persistence_failures`, `dropped_count`, and `retried_count`.

---

## 5. BENIGN Metric Behavior

- `LiveInferenceWorker` continues to **skip persisting `BENIGN` flows** into `LiveDetection` (preserving the `CheckConstraint` restricting `LiveDetection.predicted_class` to `BruteForce`, `DDoS`, `PortScan`).
- `items_dequeued`, `inference_success` (total successful inferences including `BENIGN` in `CaptureSession` / `QueueObservabilityView` and `LiveWorkerMetrics.total_successful_inferences`), `benign_skipped`, `detections_persisted`, and `inference_failures` are all exposed independently so normal browsing traffic is observable even when 0 threat alerts are persisted.

---

## 6. Verification Results

- `manage.py check`: `System check identified no issues (0 silenced).`
- `manage.py makemigrations --check --dry-run`: `No changes detected`
- `manage.py test network.tests.test_run_live_detection --verbosity=1`: **38/38 passed**
- `manage.py test tests.test_live_capture_inference_fix --verbosity=2`: **14/14 passed**
- `manage.py test detection.tests network.tests machine_learning.tests alerts.tests tests --verbosity=1`: **710/710 passed** in 749.939s (`OK`)
- RF v2 model SHA-256 verified on disk (`Get-FileHash`): `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7`

---

## 7. Remaining Limitations

- **Live hardware Npcap capture not executed automatically:** Per safety constraints, all automated tests used mocked packet sources; end-to-end verification on the Windows Wi-Fi adapter with live Npcap traffic must be performed manually in an elevated Administrator terminal.
- **No frontend modifications:** The React UI already renders `queueMetrics.queue_configured` and `captureStatus.interface`; if dedicated UI badges for `benign_skipped` or `inference_mode` are desired later, they can consume the newly exposed fields from `/api/v1/network/monitor/status/` and `/api/v1/network/monitor/queue-metrics/`.
