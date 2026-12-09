# CyberKavach AI — Evidence Index (P1–P11.1)

## 1. Baseline & Pinned Artifacts
- **Git Branch:** `feature/synopsis-alignment`
- **Baseline Release Tag & Commit:** `v1.0.0-academic-demo` (`eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb`)
- **Pinned RF v2 Path:** `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib`
- **Pinned RF v2 SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7`
- **Held-Out Benchmark Metrics (`validation_metrics.json`, observation-weighted):** Accuracy `99.59%`, Weighted F1 `99.64%`

## 2. Public Academic Documentation (`docs/academic_demo/`)
- [CYBERKAVACH_ARCHITECTURE.md](./CYBERKAVACH_ARCHITECTURE.md) — System architecture & code-verified dual-input pipeline
- [CYBERKAVACH_ARCHITECTURE_DIAGRAM.png](./CYBERKAVACH_ARCHITECTURE_DIAGRAM.png) — Rendered architecture diagram (`1024 × 782` px)
- [CYBERKAVACH_DEMO_GUIDE.md](./CYBERKAVACH_DEMO_GUIDE.md) — Setup, role routes & demonstration procedure
- [CYBERKAVACH_DEMO_SCRIPT.md](./CYBERKAVACH_DEMO_SCRIPT.md) — 12–15 minute academic walkthrough script
- [CYBERKAVACH_LIMITATIONS.md](./CYBERKAVACH_LIMITATIONS.md) — Scope boundaries & known limitations
- [CYBERKAVACH_NATIVE_LIVE_CAPTURE_VALIDATION.md](./CYBERKAVACH_NATIVE_LIVE_CAPTURE_VALIDATION.md) — Sanitized native Wi-Fi hardware capture & live inference validation report
- [CYBERKAVACH_SYNOPSIS_TRACEABILITY.md](./CYBERKAVACH_SYNOPSIS_TRACEABILITY.md) — Official VIT synopsis objective traceability matrix

## 3. Included Automated Test Suites (`backend/tests/`)
- **Consolidated Backend Suite (P10.2, post-dependency remediation):** `detection.tests network.tests machine_learning.tests alerts.tests tests` → **`696/696` passed** (`0` failures, `0` errors, `0` skipped; test execution duration `469.526s`).
- **Phase Test Modules (Included in Public Source Manifest):**
  - [test_ml_algorithms_validation.py](../../backend/tests/test_ml_algorithms_validation.py) — Supervised ML validation & pinned RF v2 integrity
  - [test_p1_multi_dataset_adapters.py](../../backend/tests/test_p1_multi_dataset_adapters.py) — Multi-dataset adapter registry (CICIDS2017, NSL-KDD, UNSW-NB15)
  - [test_p2_ml_expansion.py](../../backend/tests/test_p2_ml_expansion.py) — Comparative offline evaluation (Decision Tree, RF, Calibrated SVM, MLP)
  - [test_p3_anomaly_detection.py](../../backend/tests/test_p3_anomaly_detection.py) — Experimental offline Isolation Forest & One-Class SVM
  - [test_p4_live_capture_coordinator.py](../../backend/tests/test_p4_live_capture_coordinator.py) — `LiveCaptureCoordinator`, bounded `InferenceQueue` & preflight checks
  - [test_p5_model_governance.py](../../backend/tests/test_p5_model_governance.py) — Non-auto-activating model approval, activation & rollback
  - [test_p6_safe_threat_response.py](../../backend/tests/test_p6_safe_threat_response.py) — `synthetic_lab` policy dry-run & `LabPolicySimulator` (no real firewall)
  - [test_p7_security_backup_retention.py](../../backend/tests/test_p7_security_backup_retention.py) — Privacy redaction, backup/restore verification & retention dry-run
  - [test_behavioral_portscan_detector.py](../../backend/network/tests/test_behavioral_portscan_detector.py) — Deterministic behavioral TCP SYN PortScan heuristic (`>= 8` distinct ports / `10.0s`), `BehavioralPortScanAlert` API & ML separation

## 4. Verification Summary by Category
- **Frontend Lint & Build (P11):** `npm run lint` (`oxlint`, `0` errors); `npm run build` (`vite build`, `✓ built in 1.58s`).
- **Dependency Audits (P10.2 / P11):** `npm audit --json` (`0` vulnerabilities across `339` dependencies, `cross-spawn@7.1.1` override); `pip-audit 2.10.1` (`0` vulnerabilities, `0` skipped across `99` `requirements.txt` entries, `44` `backend/venv/Lib/site-packages` entries, and `100` active `pip list` entries).
- **Browser E2E Evidence:** P6 3-role E2E validation, P8 3-role integration sweep, P9 governance/explainability check, P10 smoke check, and P11 Mermaid SVG render verification *(optional session screenshots archived separately outside the core source distribution under `demo_recordings/`)*.
- **Manual / CLI Verification:** `manage.py check`, `manage.py makemigrations --check --dry-run`, `manage.py manage_retention --dry-run`, `manage.py backup_cyberkavach`, `manage.py verify_backup_restore` (SQLite), and `LiveCaptureCoordinator.preflight_native_capture()` (historical non-elevated preflight baseline: 57 Windows interfaces enumerated; native reception was unverified prior to the later elevated hardware run).
- **Manual Hardware Validation (Windows Wi-Fi Native Capture):** Bounded 120-second elevated `native_npcap` capture on `Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter` in `live` inference mode (`STOPPED` cleanly): `36,331` packets received/accepted (`0` rejected), `379` flows generated/dequeued, `379` successful inferences (`379` `BENIGN` skipped, `0` inference failures, `0` queue drops, `0` persistence failures, `0` persisted threat detections). See [CYBERKAVACH_NATIVE_LIVE_CAPTURE_VALIDATION.md](./CYBERKAVACH_NATIVE_LIVE_CAPTURE_VALIDATION.md).
- **Mocked Checks:** PostgreSQL `pg_dump` / `pg_restore` restore verification via mocked `subprocess.run` (`test_p7_security_backup_retention.py`).

## 5. Internal Engineering & Phase Reports *(Retained Outside Public Core Distribution)*
The following root-level audit and phase reports are internal engineering records retained outside the public core source distribution (historical results and decisions preserved):
- `CYBERKAVACH_VIT_SYNOPSIS_ALIGNMENT_AUDIT.md` (Baseline synopsis gap analysis)
- `CYBERKAVACH_P1_MULTI_DATASET_ADAPTER_REPORT.md` through `CYBERKAVACH_P7_SECURITY_BACKUP_RECOVERY_REPORT.md` (P1–P7 implementation & validation records)
- `CYBERKAVACH_P8_FINAL_INTEGRATION_ACCEPTANCE_REPORT.md` (P8 integration audit: `696/696` backend tests)
- `CYBERKAVACH_P9_ACADEMIC_DEMO_READINESS_REPORT.md` (P9 demo readiness)
- `CYBERKAVACH_P10_SECURITY_AND_DOCUMENTATION_CLOSURE_REPORT.md`, `CYBERKAVACH_P10_1_FINAL_CLOSURE_REPORT.md`, `CYBERKAVACH_P10_2_DEPENDENCY_REMEDIATION_REPORT.md` (Dependency remediation & security closure)
- `CYBERKAVACH_FINAL_ARCHITECTURE_REVIEW.md` (Code-verified Mermaid architecture polish)
- `CYBERKAVACH_P11_FINAL_RELEASE_CANDIDATE_AUDIT_REPORT.md` & `CYBERKAVACH_P11_1_FINAL_RELEASE_MANIFEST_REPORT.md` (Release candidate audit & reconciled manifest)
