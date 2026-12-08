# CyberKavach AI — Behavioral TCP SYN PortScan Detector Implementation Report

**Project:** `D:\Development\CyberKavachAI`  
**Branch:** `feature/synopsis-alignment` (no Git operations performed; `HEAD` preserved at `6b4ac52c5c55ee84531a976c95cbcb92f418bb4e`)  
**Pinned RF v2 Model SHA-256 (Before & After):** `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7`

---

## 1. Architecture & Changed Files

Implemented a separate, deterministic behavioral TCP SYN PortScan detector operating alongside the existing capture pipeline and completely independent of the pinned Random Forest v2 single-flow classifier:

### Backend Source
- **New:** `backend/network/capture/behavioral_portscan_detector.py` — `BehavioralPortScanDetector` and `BehavioralPortScanEvent`.
- **Modified:** `backend/network/capture/packet_capture.py` — Optional non-blocking `portscan_detector.observe_packet(packet)` hook in `_packet_callback()` after `Raw` payload stripping.
- **Modified:** `backend/network/live_capture_coordinator.py` — Instantiates `BehavioralPortScanDetector` on `start()`, attaches it to `PacketCaptureEngine` (`native_npcap`) and `inject_synthetic_packets()` (`synthetic_lab`), flushes pending events via `_flush_behavioral_alerts()` in the 1.0s telemetry loop and shutdown, and calls `reset()` on stop.
- **Modified:** `backend/network/models.py` — Added `BehavioralPortScanAlert` model.
- **New Migration:** `backend/network/migrations/0003_behavioralportscanalert.py` — Additive migration creating `BehavioralPortScanAlert` (applied cleanly; existing records preserved).
- **Modified:** `backend/network/views_monitor.py` & `backend/network/urls.py` — Added `BehavioralPortScanAlertListView` (`GET /api/v1/network/behavioral-alerts/`, `IsInvestigatorOrReadOnlyAdministrator`).

### Frontend Source
- **Modified:** `frontend/src/services/otherServices.js` — Added `networkService.behavioralAlerts()`.
- **New:** `frontend/src/components/monitoring/BehavioralAlertsPanel.jsx` — Displays behavioral heuristic alerts with `SYN Port-Scan Heuristic (Non-ML)` badge, source IP, target IP, distinct port count/list, threshold/window, provenance (`behavioral_portscan_heuristic`), and timestamp.
- **Modified:** `frontend/src/pages/LiveMonitoring.jsx` — Fetches and renders `BehavioralAlertsPanel` below the ML `DetectionFeed` without altering ML KPI cards or charts.

### Tests & Documentation
- **New:** `backend/network/tests/test_behavioral_portscan_detector.py` (11 unit + integration tests covering A–L).
- **Updated:** `docs/academic_demo/CYBERKAVACH_LIMITATIONS.md`, `docs/academic_demo/CYBERKAVACH_EVIDENCE_INDEX.md`, `docs/academic_demo/CYBERKAVACH_DEMO_GUIDE.md`.

---

## 2. Detection Rule & Threshold

- **Rule:** Initial TCP SYN packets (`SYN` set, `ACK` unset, `RST` unset) with valid IPv4/IPv6 source/destination IPs and ports.
- **Key:** `(source_ip, destination_ip)` (tracked independently per source and target).
- **Window & Threshold:** `DEFAULT_PORTSCAN_WINDOW_SECONDS = 10.0` (overridable via `settings.PORTSCAN_WINDOW_SECONDS`), `DEFAULT_PORTSCAN_PORT_THRESHOLD = 8` distinct destination TCP ports (overridable via `settings.PORTSCAN_PORT_THRESHOLD`).
- **Exclusions & Deduplication:** `SYN-ACK`, `ACK`, and `RST` packets are ignored; retransmissions to the same destination port update its timestamp without incrementing distinct port count; per-pair `alert_active` suppresses duplicate alerts during a continuing scan and resets once expired ports drop below threshold.

---

## 3. Alert Provenance & ML Separation

- **Provenance:** `behavioral_portscan_heuristic`
- **Category:** `PortScan`
- **ML Isolation:** Persisted in `BehavioralPortScanAlert` (never `LiveDetection`). Zero fabricated RF probabilities, ML confidences, or model SHAs are attached. Random Forest v2 8-feature contract, predictions, and `BENIGN` filtering remain untouched.

---

## 4. Verification Results

- `manage.py test network.tests.test_behavioral_portscan_detector --verbosity=2`: **11/11 passed** (`OK` in `4.678s`)
- `manage.py test detection.tests network.tests machine_learning.tests alerts.tests tests --verbosity=1`: **730/730 passed** (`OK` in `689.678s`)
- `manage.py check`: `System check identified no issues (0 silenced).`
- `manage.py makemigrations --check --dry-run`: `No changes detected`
- `frontend`: `npm run lint` (`oxlint`, `0` errors) and `npm run build` (`vite build`, `✓ built in 8.97s`)
- **Pinned RF v2 SHA-256 (Before & After):** `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7`
- **Git Operations:** None (`HEAD` unchanged at `6b4ac52c5c55ee84531a976c95cbcb92f418bb4e`; no commits, pushes, tags, or branch changes).

---

## 5. Remaining Limitations

- Deterministic heuristic rather than a benchmarked ML classifier; no detection accuracy or production effectiveness is claimed without an evaluation dataset.
- Legitimate multi-port diagnostic, service-discovery, or health-check tools probing `>= 8` TCP ports on a single target within `10s` can trigger false positives.
- Only initial TCP SYN probes are tracked (UDP scans, FIN/NULL/Xmas scans, and distributed multi-source scans are out of scope).
