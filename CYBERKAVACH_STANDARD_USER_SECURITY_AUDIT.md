# CyberKavach AI — Standard User Workspace Security Audit

**Project:** CyberKavach AI (`D:\Development\CyberKavachAI`)  
**Scope:** Standard User Workspace (`/`, `/threat-detection`, `/datasets`, `/detection-history`, `/ml-analytics`, `/explainability`, `/reports`, `/settings`, `/profile`) and supporting backend APIs  
**Benchmark Model SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (Verified unchanged)

---

## 1. Executive Summary

A comprehensive security and functional audit of the Standard User workspace identified **four confirmed security/isolation issues** (one High, two Medium, one Low) and **two operational/configuration defects**. All verified issues within the Standard User scope have been remediated and validated via automated security regression tests and live visible Chrome E2E verification.

---

## 2. Verified Findings & Remediations

### Finding SEC-01 (High): Privilege Boundary Bypass — On-the-Fly Model Training by Standard Users
- **Location:** `backend/detection/views.py` (`DetectionPredictView.post`)
- **Vulnerability:** While `POST /api/v1/models/train/` (`ModelTrainView`) strictly enforces `IsApplicationAdministrator`, `DetectionPredictView.post()` previously invoked `train_threat_model(dataset, model_name=model_name)` and `TrainedModel.objects.update_or_create(...)` on the fly whenever no dataset-specific `TrainedModel` existed — even when called by a `STANDARD_USER`.
- **Risk:** Standard Users could trigger arbitrary model training and persist `TrainedModel` records in the database, bypassing administrative model governance.
- **Remediation:**
  - Restricted `DetectionPredictView.post()` so `UserRole.STANDARD_USER` cannot trigger `train_threat_model()`.
  - Routed `model_name == 'random_forest'` fallback inference to the pinned, SHA-256-verified `InferenceService.get_instance()` benchmark model (`random_forest_v2_validated_bb006b727697.joblib`) without creating `TrainedModel` rows.
  - Returned `HTTP 403 Forbidden` when a `STANDARD_USER` requests inference for any untrained non-benchmark algorithm (`decision_tree`, `svm`, `knn`, `logistic_regression`, `naive_bayes`).
- **Verification:** `test_standard_user_blocked_from_training_endpoint`, `test_standard_user_blocked_from_on_the_fly_training_for_untrained_models`, and `test_standard_user_benchmark_inference_and_shap_explainability` (`OK`).

### Finding SEC-02 (Medium): CSV Formula Injection (CWE-1236) in Exports
- **Location:** `backend/reports/views.py` (`ReportExportView.get`) and `frontend/src/pages/ThreatDetection.jsx` (`handleExportCSV`)
- **Vulnerability:** Unescaped string values (`prediction`, `model_name`, `source_ip`, `destination_ip`) were written directly into exported CSV files without neutralizing leading formula characters (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **Remediation:**
  - Added `csv_safe_cell()` in `backend/reports/views.py` and `csvSafeCell()` in `frontend/src/pages/ThreatDetection.jsx` to prefix leading `=`, `+`, `-`, `@`, `\t`, `\r` characters with `'`.
  - Updated `ThreatDetection.jsx` to quote CSV cells and encode the export URI via `encodeURIComponent()`.
- **Verification:** `test_csv_formula_injection_neutralized_in_report_export` (`OK`).

### Finding SEC-03 (Medium): Dataset Upload Filename & Binary Payload Validation
- **Location:** `backend/datasets/views.py` (`DatasetUploadView.post`)
- **Vulnerability:** `file_obj.name` was stored directly without stripping directory traversal segments (`os.path.basename`), and uploaded files were not screened for embedded null bytes (`\x00`) before persistence.
- **Remediation:**
  - Normalized uploaded filenames with `os.path.basename(file_obj.name or '').strip()` and rejected empty, `.`, `..`, or null-byte filenames (`400 Bad Request`).
  - Screened the initial 8 KB chunk for `b'\x00'` before creating the `Dataset` record.
  - Preserved existing `.csv` extension enforcement and 50 MB size limit (`52428800` bytes).
- **Verification:** `test_upload_rejects_null_bytes_and_sanitizes_traversal_filename` (`OK`).

### Finding SEC-04 (Low / Operational): Fail-Closed Inference Flag Misconfiguration in Local Dev
- **Location:** `backend/config/settings.py` (`ML_INFERENCE_ENABLED`)
- **Issue:** `ML_INFERENCE_ENABLED = False` was hardcoded unconditionally, blocking `POST /api/v1/detection/predict/` with `403: ML inference is disabled` even in local `DEBUG=True` development, while `test_shadow_mode_configuration.py` expects `ML_INFERENCE_ENABLED` to default to `False` during automated test runs.
- **Remediation:** Configured `ML_INFERENCE_ENABLED` to default to `'False'` when running tests or when `DEBUG=False` (production fail-closed), and `'True'` only in local `DEBUG=True` runtime unless overridden by environment variable `ML_INFERENCE_ENABLED`.
- **Verification:** `test_shadow_mode_configuration` and `test_system_security_edge_cases` passed, and live browser `POST /api/v1/detection/predict/` succeeded in `DEBUG=True`.

---

## 3. Verified Ownership, Authentication & Data-Handling Controls

- **Cross-User Ownership Isolation (IDOR Protection):**
  - `DatasetViewSet.get_queryset` (`backend/datasets/views.py`) and `DatasetStatisticsView` filter `uploaded_by=user` for `STANDARD_USER`.
  - `DetectionHistoryViewSet.get_queryset` and `DetectionDetailView` (`backend/detection/views.py`) filter `dataset__uploaded_by=user` for `STANDARD_USER`.
  - `DetectionExplainabilityView` (`backend/machine_learning/views_explainability.py`) enforces ownership for `STANDARD_USER`.
  - `ReportSummaryView` and `ReportExportView` (`backend/reports/views.py`) and `_filtered_detections` (`backend/dashboard/views.py`) scope queries to `dataset__uploaded_by=user`.
  - Verified by `test_cross_user_idor_isolation` (`404`/`403` and header-only report export for User B).
- **Authentication & Session Invalidation:**
  - `LogoutView` (`backend/accounts/views.py`) increments `user.profile.token_version`, invalidating prior tokens on sign-out.
  - Verified in live Chrome: clicking Sign Out redirects to `/login` and subsequent navigation to `/threat-detection` redirects back to `/login`.
- **Profile & Settings Leakage Check:**
  - `UserSerializer` (`backend/accounts/serializers.py`) exposes only `id`, `username`, `email`, `first_name`, `last_name`, `role`, `role_display`, `is_staff` — no password hashes, secret keys, or tokens.

---

## 4. Dependency Security Check

- **Frontend (`npm --prefix frontend audit --omit=dev --json`):**
  - Audited 248 production dependencies (339 total).
  - Found **1 transitive critical advisory** (`cross-spawn` `7.0.0 - 7.0.6`, GHSA-ghv9-86vm-4v8m, CWE-78, Windows batch file command injection). Not directly invoked by frontend browser bundle; left un-upgraded per minimal-change constraint and documented here for maintenance tracking.
- **Backend:** Django system check (`python backend/manage.py check`) reported `0 issues (0 silenced)`.
