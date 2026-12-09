# CyberKavach AI — P3 Experimental Unknown-Attack Anomaly Detection Report

**Project:** `D:\Development\CyberKavachAI`  
**Branch:** `feature/synopsis-alignment` (branched from `v1.0.0-academic-demo` at `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb`)  
**Release Tag Status:** `v1.0.0-academic-demo` preserved unchanged  
**Validated Random Forest v2 SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (verified before and after P3)  
**Commit / Push Status:** Uncommitted working tree (no commits or pushes performed)  
**Operational Status:** **EXPERIMENTAL — NOT ACTIVE FOR LIVE PRODUCTION DETECTION**

---

## 1. Implementation Summary
P3 implements an isolated experimental anomaly-detection module that learns normal network behavior exclusively from benign traffic using **Isolation Forest** and **One-Class SVM**, calibrates empirical **1%** and **5%** validation benign false-positive-rate (FPR) thresholds, evaluates held-out attack families separately, and enforces SHA-256 artifact integrity verification.

---

## 2. Architecture & Module Structure
- **Pipeline Engine:** `backend/machine_learning/anomaly_pipeline.py` (isolated from supervised `pipeline.py` and `TrainedModel.MODEL_CHOICES`).
- **Persistence Model:** `ExperimentalAnomalyModel` in `backend/machine_learning/models.py` (migration `0006_experimentalanomalymodel.py`).
- **REST API:** `backend/machine_learning/views_anomaly.py` & `urls_anomaly.py`, mounted at `/api/v1/anomaly-detection/` in `backend/config/urls.py`.
- **Frontend Research Lab:** `frontend/src/pages/investigator/AnomalyLab.jsx`, routed at `/investigator/anomaly-lab` in `App.jsx` and `InvestigatorLayout.jsx`, backed by `anomalyService` in `frontend/src/services/otherServices.js`.

---

## 3. Benign-Only Fitting Methodology
1. Loads datasets via P1 `validate_and_adapt_dataset()` (`cicids2017`, `nsl_kdd`, `unsw_nb15`).
2. Identifies benign traffic strictly from normalized labels (`BENIGN` for CICIDS2017; `Normal` for NSL-KDD and UNSW-NB15).
3. Splits benign traffic into 3 disjoint partitions (**train_benign**, **val_benign**, **test_benign**) using group-aware `GroupShuffleSplit` on exact feature-vector hashes when sufficient unique groups exist, otherwise deterministic `train_test_split(..., random_state=42)`.
4. Attack rows are completely excluded from fitting, preprocessing, and threshold calibration.

---

## 4. Preprocessing & Schema Handling
- Built per dataset schema and fitted **only** on `train_benign`:
  - Numeric columns: `SimpleImputer(strategy='median')` + `StandardScaler()` (essential for `OneClassSVM`).
  - Categorical columns: `SimpleImputer(strategy='constant', fill_value='__missing__')` + `OneHotEncoder(handle_unknown='ignore', dtype=float, sparse_output=False)`.
- Preserves P1 exclusions (`difficulty_level` in NSL-KDD; `id` and unused target in UNSW-NB15). Schemas are never merged.

---

## 5. Isolation Forest Configuration `[EXPERIMENTAL]`
- `IsolationForest(n_estimators=100, max_samples='auto', max_features=1.0, contamination='auto', random_state=42, n_jobs=-1)`.
- Estimator `contamination` is **not** used as the operational threshold; empirical validation quantiles govern decisions.

---

## 6. One-Class SVM Configuration `[EXPERIMENTAL]`
- `OneClassSVM(kernel='rbf', gamma='scale', nu=0.05, max_iter=1000)` (verified against `scikit-learn==1.9.1`).
- Captures `ConvergenceWarning` honestly in `provenance['warnings']`. `predict()` is not treated as a probability.

---

## 7. Threshold Calibration Methodology
- Standardized score direction: **`anomaly_score = -estimator.decision_function(X)`**, so higher values consistently mean more anomalous.
- Decision rule: **`anomaly_score > calibrated_threshold`** => anomalous.
- Calibrated on `val_benign` only for **1%** (`0.01`) and **5%** (`0.05`) target FPRs using `np.quantile(scores, 1.0 - target_fpr, method='higher')` paired with strict `>` comparison so tied scores do not inflate validation FPR above target.
- Rejects calibration when `len(val_benign) < min_calibration_samples` (default `20`).

---

## 8. Held-Out Attack-Family Protocol
- Each attack family is evaluated separately against `test_benign` at both 1% and 5% thresholds.
- Excluded attack families serve as **held-out attack-family evaluation samples** — not as proof of detecting every genuinely novel real-world zero-day attack.

---

## 9. Dataset Availability
- **CICIDS2017:** Raw CSVs present in `D:\Development\CyberKavachAI-local-preservation\CICIDS2017\raw`; full-scale anomaly sweep **NOT RUN** in P3 unit/integration scope.
- **NSL-KDD & UNSW-NB15:** Official raw files **NOT PRESENT** on disk; full-scale benchmark **NOT RUN**.

---

## 10. Actual Evaluation Metrics
- **FULL DATASET BENCHMARK:** **NOT RUN** (deferred to dedicated offline research execution; no fabricated metrics).
- **DETERMINISTIC FIXTURE TEST:** Verified in `backend/tests/test_p3_anomaly_detection.py` across CICIDS2017 (`BENIGN` vs held-out `DDoS`, `Bot`), NSL-KDD (`Normal` vs held-out `DoS`), and UNSW-NB15 (`Normal` vs held-out `Exploits`), confirming identical thresholds with/without attack rows, conservative tied-score FPR (`0.0 <= 0.01 / 0.05`), and >80% recall on synthetic held-out `DDoS` fixtures.

---

## 11. Artifact Provenance & SHA Verification
- Saved under `backend/trained_models/anomaly_experimental/` with full provenance metadata, `experimental_status = "EXPERIMENTAL — NOT ACTIVE FOR LIVE PRODUCTION DETECTION"`, and SHA-256 digest in `ExperimentalAnomalyModel.artifact_sha256`.
- `load_anomaly_artifact()` verifies SHA-256 before `joblib.load()` and raises `AnomalyArtifactIntegrityError` on mismatch or missing file (never substituting Random Forest).

---

## 12. API & RBAC Implementation
- `GET /api/v1/anomaly-detection/models/` & `models/<id>/` (`IsInvestigator`)
- `POST /api/v1/anomaly-detection/train/` & `evaluate/` (`IsApplicationAdministrator`)
- `POST /api/v1/anomaly-detection/predict/` (`IsInvestigator`)
- `StandardUser` denied (`403 Forbidden`); filesystem `artifact_path` is never exposed in serializer output.

---

## 13. Frontend Changes
- Added `/investigator/anomaly-lab` ([AnomalyLab.jsx](file:///D:/Development/CyberKavachAI/frontend/src/pages/investigator/AnomalyLab.jsx)) in `InvestigatorLayout.jsx` and `App.jsx`.
- Displays experimental banner, Isolation Forest & One-Class SVM cards, benign train/val/test counts, 1%/5% thresholds, validation/test FPRs, per-attack-family detection rates, and SHA-256 verification status.

---

## 14. Automated Test Results & 15. Full Regression Results
- **Django Check:** `backend\venv\Scripts\python.exe backend\manage.py check` -> `System check identified no issues (0 silenced).`
- **Migration Check:** `backend\venv\Scripts\python.exe backend\manage.py makemigrations --check --dry-run` -> `No changes detected`
- **Consolidated P3 + P2 + P1 + ML + SHAP + Core + RBAC Suite:**
  `backend\venv\Scripts\python.exe backend\manage.py test tests.test_p3_anomaly_detection tests.test_p2_ml_expansion tests.test_p1_multi_dataset_adapters tests.test_ml_algorithms_validation tests.test_ml_integration tests.test_shap_explainability tests.test_core tests.test_system_security_edge_cases tests.test_administrator_security_and_workspace tests.test_investigator_security_and_workspace tests.test_standard_user_security_and_workspace --verbosity=2`
  - **Result:** **109 tests ran in 59.188s — OK (0 failures, 0 errors)**
- **Frontend Production Build:** `cd frontend; npm run build` (`vite build`) -> **Built in 1.50s (0 errors)**.

---

## 16. Limitations & Future Work
- Full-scale benchmark runs on official CICIDS2017, NSL-KDD (`KDDTrain+`/`KDDTest+`), and UNSW-NB15 remain **NOT RUN** until executed offline against the full datasets.
- Calibration assumes validation and future benign traffic share the same distribution; precision depends heavily on the benign-to-attack ratio in live/evaluation traffic.
- Ready for **P4 (Unified Live Capture Coordinator & Npcap Validation)** upon review.

---

## 17. P3.1 Final Acceptance and Integration Audit

### 17.1 Empirical FPR-Resolution Calibration Hardening
- Updated `calibrate_benign_thresholds()` in `backend/machine_learning/anomaly_pipeline.py` to compute `fpr_resolution = 1.0 / n_val` and `min_samples_required = ceil(1.0 / target_fpr)`.
- Validation sets with `n < 20` are rejected (`AnomalyPipelineError`); sets with `20 <= n < 100` mark `5pct` as `calibration_supported=True` (`validated=True`) while explicitly marking `1pct` as `calibration_supported=False` (`support_status='insufficient_samples'`) rather than claiming a validated 1% threshold.
- Updated `frontend/src/pages/investigator/AnomalyLab.jsx` to render `INSUFFICIENT SAMPLES (n < 100)` when `calibration_supported === false`.

### 17.2 Migration 0006 & Development DB Status *(Historical P3.1 Snapshot — Superseded by P3.2)*
- Inspected `backend/machine_learning/migrations/0006_experimentalanomalymodel.py` and `sqlmigrate machine_learning 0006`: purely additive `CREATE TABLE "machine_learning_experimentalanomalymodel"`, zero alterations to `TrainedModel`.
- At the P3.1 checkpoint, `showmigrations machine_learning` on local `db.sqlite3` showed `0001`–`0003` applied and `0004`–`0006` pending. *(Superseded in P3.2: migrations `0004`–`0006` were subsequently applied after creating and verifying an online SQLite backup.)*

### 17.3 Verification Summary *(Historical P3.1 Snapshot — Superseded by P3.2)*
- **Complete Backend Test Suite (`cd backend; .\venv\Scripts\python.exe manage.py test --verbosity=1`):**
  - **546 tests ran in 212.060s — OK (0 failures, 0 errors, 0 skipped)** (covers `backend.tests` [491] + `backend.network.tests` [55]).
- **Django System Check & Migration Check:** `System check identified no issues (0 silenced).` / `No changes detected`.
- **Frontend Lint (`cd frontend; npm run lint` / `oxlint`):** `0 errors` (pre-existing warnings in other pages + 2 unused-import warnings in `AnomalyLab.jsx`).
- **Frontend Build (`cd frontend; npm run build`):** `vite build` succeeded in `1.55s` (`AnomalyLab-DtAR3CRT.js` emitted).
- **Browser Smoke Test (P3.1 Snapshot):** **NOT RUN** at P3.1 *(Superseded in P3.2: unauthenticated redirect/login-page browser smoke test was performed on `http://localhost:5174/investigator/anomaly-lab`; authenticated walkthrough not performed).*
- **Full-Dataset Anomaly Benchmarks:** **NOT RUN** (official NSL-KDD and UNSW-NB15 raw files are absent on disk; full-scale CICIDS2017 anomaly sweep was not run).

### 17.4 Acceptance Decision
**CONDITIONALLY ACCEPTED** — All 546 backend tests, calibration resolution hardening, SHA-256 verification, RBAC enforcement, Django checks, and frontend production build passed with zero errors. Live browser smoke testing of `/investigator/anomaly-lab` and full-scale official dataset anomaly benchmarks remain not run.

### 17.5 Final Preservation State
- **Branch / HEAD:** `feature/synopsis-alignment` at `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb` (`v1.0.0-academic-demo` unchanged).
- **Random Forest v2 SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (unchanged).
- **Commits / Pushes:** None performed.

---

## 18. P3.2 Integration Closure and Baseline Reconciliation

### 18.1 Backend Test Inventory Reconciliation (`613` vs `546` vs `655`)
The `v1.0.0-academic-demo` release checklist (`CYBERKAVACH_GITHUB_RELEASE_REPORT.md:48`, `README.md:150`) used the explicit multi-package command:
`python manage.py test detection.tests network.tests machine_learning.tests tests` (**613 tests**).

Inspecting `DiscoverRunner().build_suite()` test IDs directly explains the exact difference:
- Running bare `python manage.py test` from `backend/` (where `backend/__init__.py` exists) discovers **546 tests** under the `backend.*` namespace: `backend.tests` (**491**) + `backend.network.tests` (**55**) = **546**. It does **not** discover `detection.tests` (**70**), `machine_learning.tests` (**17**), or `alerts.tests` (**22**).
- Running the explicit release command plus `alerts.tests` executes all **655 tests** (`546 + 70 + 17 + 22 = 655`, with 0 duplicates and 0 missing tests): `613` v1.0.0 baseline + `20` new P1/P2/P3 tests + `22` `alerts.tests`.

| Package / Test Group | Baseline (`v1.0.0`) | Current Discovered / Explicit | Result |
|---|---:|---:|---|
| `tests` (Core, RBAC, ML, SHAP, Phase 4/5, P1/P2/P3) | 471 | 491 (+8 P1, +7 P2, +5 P3) | **491 / 491 OK** |
| `detection.tests` | 70 | 70 | **70 / 70 OK** |
| `network.tests` | 55 | 55 | **55 / 55 OK** |
| `machine_learning.tests` | 17 | 17 | **17 / 17 OK** |
| **Original Release Command (`detection.tests network.tests machine_learning.tests tests`)** | **613** | **633** | **633 / 633 OK** |
| `alerts.tests` | (separate) | 22 | **22 / 22 OK** |
| **Total Consolidated Suite Executed** | **613** | **655** | **655 / 655 OK** |

### 18.2 Development SQLite Backup & Safe Migration
- **Target Database:** `D:\Development\CyberKavachAI\backend\db.sqlite3` (1,277,952 bytes)
- **Online SQLite Backup:** `D:\Development\CyberKavachAI\backend\db.sqlite3.backup_p3_2_pre_migration_20261203`
  - Backup Size: `1,277,952` bytes
  - Backup `PRAGMA integrity_check`: `ok`
  - Backup SHA-256: `4e69c56b55c7da23470118778cc180d7f678194b8e17e5539e209da23e5517d0`
- **Applied Migrations (`manage.py migrate`):** `machine_learning.0004`, `0005`, and `0006_experimentalanomalymodel` applied cleanly (`[X] 0001` through `[X] 0006`).
- **Post-Migration `PRAGMA integrity_check`:** `ok`.
- **Record Count Preservation (Before -> After):**
  - `auth_user`: `5 -> 5`
  - `datasets_dataset`: `18 -> 18`
  - `machine_learning_trainedmodel`: `1 -> 1`
  - `detection_detectionrecord`: `1367 -> 1367`
  - `alerts_securityalert`: `34 -> 34`
  - `audit_auditlog`: `142 -> 142`
  - `machine_learning_experimentalanomalymodel`: `N/A -> 0`

### 18.3 Calibration Terminology & Statistical Limitations
- Added `_clopper_pearson_upper_bound()` (`scipy.stats.beta.ppf`) to `backend/machine_learning/anomaly_pipeline.py` and updated `AnomalyLab.jsx` to clearly report:
  - Empirical validation FPR resolution (`1/n`)
  - Target calibration FPR (explicitly labeled as *not a guarantee of future FPR*)
  - Measured validation FPR & FP count
  - `calibration_supported` (`n >= ceil(1 / target_fpr)`)
  - `statistical_confidence_estimated` and `one_sided_95_upper_bound_iid` (e.g., `k=0, n=100` -> `2.95%`), explicitly qualified as assuming independent observations (`assume_independent=True`) and omitted when `assume_independent=False`.

### 18.4 Browser Verification Results
- Started live Django (`8000`) and Vite (`5174`) servers and verified `http://localhost:5174/investigator/anomaly-lab` via browser automation (`BROWSER_HOST_FACTS` visited `http://localhost:5174`, `blocked_origins: none`):
  - Unauthenticated navigation to `/investigator/anomaly-lab` redirected cleanly to `/login`.
  - Login UI rendered cleanly with **0 console errors** and **38/38 HTTP 200 OK** network requests.
  - **Limitation:** Authenticated interactive browser walkthrough (`analyst_sarah`) on `/investigator/anomaly-lab` was not run because dev account passwords were not stored in plaintext and user accounts were preserved untouched; all RBAC and UI states were verified via automated backend API tests (`test_p3_anomaly_detection.py`), `oxlint`, and `vite build`.

### 18.5 Final Regression, Lint & Build Results
- **Consolidated Backend Suite (`cd backend; .\venv\Scripts\python.exe manage.py test detection.tests network.tests machine_learning.tests alerts.tests tests --verbosity=1`):**
  - **Ran 655 tests in 329.006s — OK (0 failures, 0 errors, 0 skipped)**.
- **Django Check & Migration Consistency:** `System check identified no issues (0 silenced).` / `No changes detected`.
- **Frontend Lint (`cd frontend; npm run lint`):** `oxlint` -> `0 errors` (exit `0`).
- **Frontend Production Build (`cd frontend; npm run build`):** `vite build` -> `built in 1.59s` (exit `0`).
- **Remaining Full-Dataset Benchmark Limitations:** Official full-scale NSL-KDD (`KDDTrain+`/`KDDTest+`) and UNSW-NB15 raw files are not present on disk (`NOT RUN`); full-scale CICIDS2017 anomaly sweep remains `NOT RUN`.

### 18.6 Final Preservation & Acceptance Decision
- **Branch / HEAD:** `feature/synopsis-alignment` at `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb` (`v1.0.0-academic-demo` unchanged).
- **Validated Random Forest v2 SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (unchanged).
- **Commits / Pushes:** None performed.
- **Decision:** **CONDITIONALLY ACCEPTED** — All 655 backend tests, SQLite backup & migrations, Clopper-Pearson calibration reporting, unauthenticated browser redirect verification, `oxlint`, and `vite build` passed with zero errors; authenticated browser walkthrough (preserving untouched dev user credentials) and full-scale official dataset anomaly benchmarks remain explicitly documented as not run.


