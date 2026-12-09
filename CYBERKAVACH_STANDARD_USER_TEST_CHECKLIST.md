# CyberKavach AI — Standard User Test Checklist

**Project:** CyberKavach AI (`D:\Development\CyberKavachAI`)  
**Test Account:** `test` (`standard_user`)  
**Benchmark Model SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7`

---

## 1. Automated Backend, Security & Frontend Build Checks

| Check | Command | Result | Scope / Notes |
|---|---|---|---|
| Django System Check | `python backend/manage.py check` | **PASS** | `0 issues (0 silenced)` |
| Standard User & Regression Suites | `python backend/manage.py test tests.test_standard_user_security_and_workspace tests.test_shap_explainability tests.test_shadow_mode_configuration tests.test_system_security_edge_cases` | **PASS** | **48 tests in 7.333s, OK** |
| Detection & ML App Suites | `python backend/manage.py test detection.tests machine_learning.tests` | **PASS** | **87 tests in 8.205s, OK** |
| Frontend ESLint | `npm --prefix frontend run lint` | **PASS** | `0 errors` (131 pre-existing warnings) |
| Frontend Production Build | `npm --prefix frontend run build` | **PASS** | `built in 6.04s` |
| Model Integrity Verification | `Get-FileHash phase5_evaluation_workspace\models\random_forest_v2_validated_bb006b727697.joblib -Algorithm SHA256` | **PASS** | Matches `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7` |

---

## 2. Live Visible Chrome End-to-End Verification (`standard_user` account)

Executed via `python scratch/verify_standard_user_e2e.py` against live Django (`127.0.0.1:8000`) and Vite (`localhost:5173`).  
Evidence directory: `demo_recordings/standard_user_audit/`

| Step | Route / Workflow | Status | Verified Behavior |
|---|---|---|---|
| 1 | `/login` -> `/` | **PASS** | Authenticated as `test` (`standard_user`), Standard User Overview rendered |
| 2 | `/datasets` | **PASS** | Datasets repository loaded (`cicids2017_benchmark_sample.csv`) |
| 3 | `/threat-detection` | **PASS** | Uploaded `cicids2017_benchmark_sample.csv`, `Random Forest` marked `Benchmark Ready`, untrained algorithms marked `Requires Admin Training`, `Execute Analysis` persisted `Random Forest` predictions |
| 4 | `/detection-history` | **PASS** | Persisted `Random Forest` detection records displayed |
| 5 | `/explainability` | **PASS** | Real `TreeExplainer v0.54` SHAP waterfall rendered for `Detection Record #967` (`Artifact SHA: bb006b727697cb9b...`, `EXACT EFFICIENCY VERIFIED`, `Prior Base Value E[f(x)] = 25.00%`, `Output f(x): BENIGN = 100.00%`) |
| 6 | `/ml-analytics` | **PASS** | `Random Forest` displayed `BENCHMARK AVAILABLE` (`99.6%` accuracy, `99.7%` precision, `99.6%` recall, `99.6%` F1, `0.1%` macro FPR); other 5 models displayed `ARTIFACT UNAVAILABLE` and `Admin Clearance Required to Train` |
| 7 | `/reports` | **PASS** | Summary and CSV export controls rendered |
| 8 | `/settings` & `/profile` | **PASS** | Profile identity (`test`) and diagnostics loaded without credential/hash leakage |
| 9 | Real UI Sign Out | **PASS** | Clicked Sign Out -> redirected to `/login`; direct navigation to `/threat-detection` blocked and redirected to `/login` |
| 10 | Browser Health | **PASS** | `console_errors: []`, `js_exceptions: []` |
