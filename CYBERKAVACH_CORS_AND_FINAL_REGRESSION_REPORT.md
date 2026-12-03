# CyberKavach AI — CORS, API Connectivity & Final Standard User Regression Report

**Project:** CyberKavach AI (`D:\Development\CyberKavachAI`)  
**Scope:** CORS & API Connectivity Investigation, CSV Numeric Integrity, Secret Hygiene, Full Backend/Frontend Regression, and Live Visible Chrome Verification  
**Benchmark Model SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (Verified unchanged)

---

## 1. Root Cause Analysis

### 1.1 CORS Failure on `http://localhost:5174`
- `frontend/.env` sets `VITE_API_BASE_URL=http://localhost:8000/api/v1`, causing the frontend to issue direct cross-origin requests from the Vite origin to `http://localhost:8000` instead of routing through Vite's `/api` dev proxy.
- When port `5173` was already occupied by an existing Vite process, Vite fell back to port `5174` (`http://localhost:5174`), because `frontend/vite.config.js` did not enforce `strictPort`.
- `backend/config/settings.py` only included `http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000` in its default `CORS_ALLOWED_ORIGINS` and left `CSRF_TRUSTED_ORIGINS` empty (`''`). Consequently, `http://localhost:5174` and `http://127.0.0.1:5174` were rejected and did not receive `Access-Control-Allow-Origin`.

### 1.2 `ERR_CONNECTION_REFUSED` & Intermittent Blocking
- Earlier during `settings.py` updates, Django's `StatReloader` reloaded mid-edit (`NameError: name 'sys' is not defined`), terminating the `runserver` process and leaving port `8000` closed (`ERR_CONNECTION_REFUSED` on `/api/v1/auth/login/`).
- Additionally, two overlapping Python listeners (`PID 13104` and `PID 21556`) were observed bound to `127.0.0.1:8000`, allowing a stale pre-reload process to intercept requests intermittently.
- `frontend/vite.config.js` also targeted `http://localhost:8000` for `/api`, which on Windows can resolve to IPv6 `::1` while `runserver 127.0.0.1:8000` binds IPv4 `127.0.0.1`.
- In `frontend/src/pages/Login.jsx`, network/CORS errors (`!err.response`) were previously masked as `'Authentication failed. Please verify credentials or account status.'` instead of reporting backend connectivity failure.

---

## 2. Connectivity Architecture & Exact Configuration Changes

**Chosen Approach (Option A + IPv4 Proxy Alignment):**  
Because `frontend/.env` explicitly defines `VITE_API_BASE_URL=http://localhost:8000/api/v1`, explicit development CORS/CSRF origins for both Vite ports (`5173` and `5174` on `localhost` and `127.0.0.1`) were configured in `DEBUG=True`, while keeping `DEBUG=False` (production) fail-closed and preserving `VITE_API_BASE_URL`.

| File | Exact Change |
|---|---|
| `backend/config/settings.py` | Defined `_DEFAULT_DEV_ORIGINS` (`http://localhost:5173`, `http://127.0.0.1:5173`, `http://localhost:5174`, `http://127.0.0.1:5174`, `http://localhost:3000`) used for `CORS_ALLOWED_ORIGINS` and `CSRF_TRUSTED_ORIGINS` only when `DEBUG=True` and env vars are unset; defaults to `''` when `DEBUG=False`. `CORS_ALLOW_ALL_ORIGINS` remains `False`. `CorsMiddleware` verified first in `MIDDLEWARE` (before `CommonMiddleware`). |
| `frontend/vite.config.js` | Updated `/api` proxy target from `http://localhost:8000` to `http://127.0.0.1:8000` to prevent IPv6 `::1` vs IPv4 `127.0.0.1` mismatch on Windows. |
| `frontend/src/pages/Login.jsx` | Added explicit `!err.response` connectivity message: `'Unable to reach the CyberKavach backend API. Verify the backend server is running and reachable.'` |
| `backend/reports/views.py` | Updated `csv_safe_cell()` to preserve legitimate `int`/`float` values and numeric strings (including negative numbers such as `-42` and `-12.5`) while prefixing `'` to formula-like strings starting with `=`, `+`, `-`, `@`, `\t`, `\r`. |
| `frontend/src/pages/ThreatDetection.jsx` | Updated `csvSafeCell()` in `handleExportCSV` with identical numeric preservation and formula neutralization. |
| `scratch/verify_standard_user_e2e.py` | Removed hardcoded credentials; reads `CK_STD_USER`, `CK_STD_PASSWORD`, and optional `CK_FRONTEND_URL` from environment variables. |
| `backend/tests/test_standard_user_security_and_workspace.py` | Replaced literal test password with `get_random_string(16)` and added `test_csv_safe_cell_preserves_negative_numbers` and `test_cors_allowed_and_disallowed_origins`. |
| `CYBERKAVACH_STANDARD_USER_TEST_CHECKLIST.md` | Removed hardcoded development credentials from heading. |

---

## 3. CORS Verification Results (Live HTTP & Automated Tests)

Tested against live Django (`http://127.0.0.1:8000 --noreload`) for `GET /api/v1/health/` and `OPTIONS /api/v1/auth/login/` (`Access-Control-Request-Method: POST`, `Access-Control-Request-Headers: authorization,content-type`):

| Origin | `GET /api/v1/health/` `Access-Control-Allow-Origin` | `OPTIONS /api/v1/auth/login/` `Access-Control-Allow-Origin` | `Access-Control-Allow-Headers` | Result |
|---|---|---|---|---|
| `http://localhost:5173` | `http://localhost:5173` | `http://localhost:5173` | `accept, authorization, content-type, user-agent, x-csrftoken, x-requested-with` | **PASS** |
| `http://localhost:5174` | `http://localhost:5174` | `http://localhost:5174` | `accept, authorization, content-type, user-agent, x-csrftoken, x-requested-with` | **PASS** |
| `http://127.0.0.1:5173` | `http://127.0.0.1:5173` | `http://127.0.0.1:5173` | `accept, authorization, content-type, user-agent, x-csrftoken, x-requested-with` | **PASS** |
| `http://127.0.0.1:5174` | `http://127.0.0.1:5174` | `http://127.0.0.1:5174` | `accept, authorization, content-type, user-agent, x-csrftoken, x-requested-with` | **PASS** |
| `http://evil.example.com` | *(absent)* | *(absent)* | *(absent)* | **PASS (Blocked)** |

---

## 4. Security & Standard User Regression Results

- **Targeted Security & CORS Suite (`tests.test_standard_user_security_and_workspace`):** **9 tests in 1.256s, OK** (exit code `0`)
  - Standard User blocked (`403`) from `/api/v1/models/train/` and untrained `/api/v1/detection/predict/` algorithms.
  - Standard User Random Forest inference uses pinned SHA-256 `InferenceService` without creating `TrainedModel` rows.
  - Real `TreeExplainer` SHAP resolution via `PINNED_MODEL_SHA256`.
  - `GET /api/v1/models/benchmark-status/` returns verified metadata and 8 feature importances.
  - `csv_safe_cell()` neutralizes `=CMD('calc')`, `+DDoS`, `-1+1`, `@evil` while preserving `-42`, `-0.125`, and `"-12.5"`.
  - Dataset upload rejects null bytes (`b'\x00'`) and strips path traversal segments (`os.path.basename`).
  - Cross-user IDOR isolation enforced across datasets, detections, explainability, and reports.
  - Allowed and disallowed CORS origins verified.
- **Secret & Credential Audit:** No hardcoded passwords, JWT tokens, or secret keys remain in modified scripts, tests, or newly authored reports.

---

## 5. Full Backend & Frontend Regression Summary

| Check | Command | Exit Code | Result |
|---|---|---|---|
| Django System Check | `python backend/manage.py check` | `0` | `System check identified no issues (0 silenced).` |
| Migration Consistency | `python backend/manage.py makemigrations --check --dry-run` | `0` | `No changes detected` |
| Full Consolidated Backend Suite | `python backend/manage.py test detection.tests network.tests machine_learning.tests tests` | `0` | **Ran 602 tests in 256.664s — OK** |
| Frontend ESLint | `npm --prefix frontend run lint` | `0` | `0 errors` (131 pre-existing warnings) |
| Frontend Production Build | `npm --prefix frontend run build` | `0` | `built in 1.79s` |
| Model SHA-256 Check | `Get-FileHash phase5_evaluation_workspace\models\random_forest_v2_validated_bb006b727697.joblib -Algorithm SHA256` | `0` | `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7` |

---

## 6. Live Visible Chrome Verification (`http://localhost:5174`)

Executed against the live Vite dev server on `http://localhost:5174` and clean Django backend on `http://127.0.0.1:8000` (`--noreload`):

1. **Backend Health Check (from browser origin `http://localhost:5174`):** `HTTP 200`, `{"status": "healthy", "backend": true, "database_connected": true, "version": "1.0.0", "environment": "development"}`.
2. **Frontend Load & Login:** Passed (`login_ok: true`).
3. **Standard User Overview (`/`):** Passed (`overview_ok: true`).
4. **Datasets (`/datasets`):** Passed (`datasets_ok: true`).
5. **Dataset Upload & Random Forest Inference (`/threat-detection`):** Uploaded `cicids2017_benchmark_sample.csv` and executed analysis (`upload_ok: true`, `predict_ok: true`).
6. **Detection History (`/detection-history`):** Displayed saved Random Forest results (`history_ok: true`).
7. **SHAP Explainability (`/explainability`):** Rendered `TreeExplainer` explanation (`explainability_ok: true`).
8. **ML Analytics (`/ml-analytics`):** Displayed `BENCHMARK AVAILABLE` on Random Forest and `ARTIFACT UNAVAILABLE` / `Admin Clearance Required to Train` on untrained models (`ml_analytics_ok: true`).
9. **Reports (`/reports`) & Settings (`/settings`):** Passed (`reports_ok: true`, `settings_ok: true`).
10. **Logout & Protected Route Blocking:** Real UI Sign Out succeeded and `/threat-detection` redirected to `/login` (`logout_ok: true`).
11. **Browser Errors:** `console_errors: []`, `js_exceptions: []`.

---

## 7. Remaining Limitations

- **Development Multi-Port Vite Usage:** Both `5173` and `5174` are allowed in `DEBUG=True` so Vite fallback does not break CORS; in production (`DEBUG=False`), `CORS_ALLOWED_ORIGINS` and `CSRF_TRUSTED_ORIGINS` remain fail-closed unless explicitly configured via environment variables.
- **Pre-Existing Frontend Lint Warnings:** `oxlint` reports `0` errors and `131` pre-existing warnings outside the modified files.
- **Frontend Transitive Dependency Advisory:** `npm --prefix frontend audit --omit=dev` previously flagged 1 transitive critical advisory in `cross-spawn` (`7.0.0 - 7.0.6`), left un-upgraded per minimal-change scope.
