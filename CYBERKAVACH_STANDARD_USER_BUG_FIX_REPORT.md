# CyberKavach AI — Standard User Bug Fix Report

**Project:** CyberKavach AI (`D:\Development\CyberKavachAI`)  
**Scope:** Standard User Workspace & Supporting Backend APIs  
**Model Integrity:** `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib`  
**SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (Verified unchanged)

---

## 1. Issues Fixed

### BUG-01: Threat Detection (`Execute Analysis`) Returned `403 Forbidden`
- **Root Cause 1:** `backend/config/settings.py` hardcoded `ML_INFERENCE_ENABLED = False` unconditionally, causing `DetectionPredictView.post()` to reject all dataset inference requests in local development (`DEBUG=True`).
- **Root Cause 2:** `DetectionPredictView.post()` (`backend/detection/views.py`) attempted to call `train_threat_model()` on the fly when no `TrainedModel` row existed for a dataset, instead of using the validated pinned `InferenceService` benchmark model for Standard Users.
- **Fix:**
  - Updated `ML_INFERENCE_ENABLED` in `backend/config/settings.py` to default to `True` in `DEBUG=True` runtime while remaining fail-closed (`False`) in production (`DEBUG=False`) and test runs.
  - Updated `DetectionPredictView.post()` in `backend/detection/views.py` to execute validated batch inference via `InferenceService.get_instance()` for `random_forest` when no dataset-specific `TrainedModel` exists, recording `artifact_fingerprint = PINNED_MODEL_SHA256` and `trained_model = None`.
  - Blocked Standard Users (`403 Forbidden`) from triggering on-the-fly training on untrained non-benchmark algorithms.

### BUG-02: SHAP Explainability Failed on Benchmark-Predicted Records
- **Root Cause:** `resolve_model_artifact_for_record()` in `backend/machine_learning/shap_engine.py` rejected any `DetectionRecord` with `trained_model=None`, even when `artifact_fingerprint` matched `PINNED_MODEL_SHA256`.
- **Fix:** Updated `resolve_model_artifact_for_record()` in `backend/machine_learning/shap_engine.py` to resolve `resolve_default_model_path()` and verify its SHA-256 against `PINNED_MODEL_SHA256` when `record.trained_model is None` and `record.artifact_fingerprint == PINNED_MODEL_SHA256`, while continuing to reject records without provenance (`test_21_null_trained_model_provenance_rejected` preserved).

### BUG-03: ML Analytics (`/ml-analytics`) Showed `ARTIFACT UNAVAILABLE` for Random Forest
- **Root Cause:** `ModelMetricsView` (`backend/machine_learning/views.py`) only returned dataset-specific `TrainedModel` rows, so newly uploaded datasets with 0 `TrainedModel` rows caused `MLAnalytics.jsx` to show `ARTIFACT UNAVAILABLE` for all 6 algorithms, ignoring the verified Random Forest v2 benchmark artifact on disk.
- **Fix:**
  - Added `BenchmarkModelStatusView` (`GET /api/v1/models/benchmark-status/`) in `backend/machine_learning/views.py` and `backend/machine_learning/urls.py`, reading the verified `InferenceService` model, its real `feature_importances_`, and `phase5_evaluation_workspace/models/validation_metrics.json`.
  - Added `modelService.benchmarkStatus()` in `frontend/src/services/otherServices.js`.
  - Updated `frontend/src/pages/MLAnalytics.jsx` so `Random Forest` displays `BENCHMARK AVAILABLE`, real validation metrics (`99.6%` accuracy, `99.7%` weighted precision, `99.6%` weighted recall, `99.6%` F1-score, `0.1%` macro FPR), Gini feature importance chart, and per-class table when no dataset-specific `TrainedModel` exists, while the 5 untrained models accurately display `ARTIFACT UNAVAILABLE` and `Admin Clearance Required to Train`.
  - Updated `frontend/src/pages/ThreatDetection.jsx` to label `Random Forest` as `Benchmark Ready` and mark untrained algorithms as `Requires Admin Training` for non-admin users.

### BUG-04: CSV Formula Injection & Upload Sanitization Gaps
- **Fix:**
  - Added `csv_safe_cell()` in `backend/reports/views.py` (`ReportExportView`) and `csvSafeCell()` + `encodeURIComponent()` in `frontend/src/pages/ThreatDetection.jsx` (`handleExportCSV`).
  - Added `os.path.basename()` filename sanitization and `b'\x00'` null-byte rejection in `backend/datasets/views.py` (`DatasetUploadView`).

---

## 2. Files Modified / Added (Standard User Scope Only)

| File | Change Summary |
|---|---|
| `backend/config/settings.py` | Environment/runtime-aware `ML_INFERENCE_ENABLED` (fail-closed in prod & tests) |
| `backend/detection/views.py` | Benchmark `InferenceService` inference for Standard Users; non-training `403` guard |
| `backend/machine_learning/shap_engine.py` | Pinned `PINNED_MODEL_SHA256` artifact resolution for benchmark `DetectionRecord`s |
| `backend/machine_learning/views.py` | Added `BenchmarkModelStatusView` |
| `backend/machine_learning/urls.py` | Registered `benchmark-status/` route |
| `backend/reports/views.py` | Added `csv_safe_cell()` formula-injection neutralization |
| `backend/datasets/views.py` | Added `os.path.basename` sanitization and null-byte check |
| `backend/tests/test_standard_user_security_and_workspace.py` | Added 7 security & functional regression tests |
| `frontend/src/services/otherServices.js` | Added `modelService.benchmarkStatus()` |
| `frontend/src/pages/MLAnalytics.jsx` | Benchmark fallback status, metrics, feature importance, and accurate non-admin labels |
| `frontend/src/pages/ThreatDetection.jsx` | Model availability gating/labels and `csvSafeCell()` export sanitization |

No Investigator or Administrator workspace layouts, navigation, or permissions were modified.
