# CyberKavach AI — Native Hardware Validation Documentation Update Report

## 1. Documents Changed / Created

- **Updated:** `docs/academic_demo/CYBERKAVACH_LIMITATIONS.md`
  - Replaced the obsolete statement claiming native packet reception was entirely unverified.
  - Documented the bounded 120-second Windows Wi-Fi hardware validation (`Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter`, `native_npcap`, `live` mode, `36,331` packets received/accepted, `379` flows generated/dequeued, `379` successful inferences, `379` `BENIGN` skipped, `0` failures/drops).
  - Retained all 5 scope limitations (single host/adapter, benign-only traffic, malicious native detection not demonstrated, long-duration/stress not evaluated, zero-day not evaluated).
- **Updated:** `docs/academic_demo/CYBERKAVACH_EVIDENCE_INDEX.md`
  - Linked `CYBERKAVACH_NATIVE_LIVE_CAPTURE_VALIDATION.md` in Section 2.
  - Added a distinct **Manual Hardware Validation (Windows Wi-Fi Native Capture)** entry in Section 4, clearly distinguishing it from the earlier non-elevated preflight-only baseline.
  - Preserved all historical P4, P8, and P11.1 records in Section 5 without modification.
- **Created (Sanitized):** `docs/academic_demo/CYBERKAVACH_NATIVE_LIVE_CAPTURE_VALIDATION.md`
  - Summarizes test conditions, metrics, intentional `BENIGN` exclusion interpretation, verification matrix, and remaining limitations.
- **Updated:** `docs/academic_demo/CYBERKAVACH_DEMO_GUIDE.md`
  - Documented that live native capture requires elevated Windows Administrator privileges, explicit Wi-Fi interface selection (`--interface`), and both `ML_INFERENCE_ENABLED=True` and `ML_LIVE_MODE_ENABLED=True` via the CLI management command (not the React UI alone).
- **Updated:** `docs/academic_demo/CYBERKAVACH_SYNOPSIS_TRACEABILITY.md`
  - Updated Objective #4 (`Enable real-time monitoring and analysis`) to **Hardware-Verified (Bounded Benign Run)** while preserving all other partial-completion limitations.

---

## 2. Verified Evidence Included

- **Adapter:** `Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter` (`native_npcap`, `120` seconds)
- **Traffic & Flow Metrics:** `36,331` packets received, `36,331` packets accepted, `0` packets rejected, `379` flows generated, `379` flows dequeued
- **Inference & Persistence Metrics:** `379` successful inferences, `379` `BENIGN` predictions skipped, `0` inference failures, `0` queue drops, `0` persistence failures, `0` persisted threat detections, `inference_mode: live`, final state `STOPPED`

---

## 3. Privacy Sanitization Checks

A `git grep` scan across `docs/academic_demo/` confirmed zero occurrences of:
- Private local IP addresses (`<LOCAL_HOST_IP>`)
- MAC addresses
- Unique Npcap device GUIDs (`18D0C919-...`)
- Windows user directory paths (`C:\Users\...`, `D:\...`)

The original detailed root-level hardware validation report (`CYBERKAVACH_NATIVE_LIVE_CAPTURE_VALIDATION_REPORT.md`) and historical P4/P8 reports remain preserved unmodified.

---

## 4. Preservation Verification

- **Code / Dependencies / DB:** No backend source code, frontend source code, dependencies, or database records were modified.
- **Git State:** No commits, pushes, or tags were created or altered. `HEAD` remains `a3fe3d45292ac9c4e9385bf6d07fa326a5d14e4c` (`feature/synopsis-alignment`), and tag `v1.0.0-academic-demo` is preserved.
- **Pinned RF v2 Model SHA-256 (`Get-FileHash`):** `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7` (unmodified).
- **SQLite Integrity (`PRAGMA integrity_check`):** `ok`.
