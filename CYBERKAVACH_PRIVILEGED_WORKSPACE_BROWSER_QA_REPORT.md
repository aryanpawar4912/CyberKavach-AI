# CYBERKAVACH AI — PRIVILEGED WORKSPACE BROWSER QA & RESPONSIVENESS REPORT

**Project:** `D:\Development\CyberKavachAI`  
**Date:** December 7–8, 2026  
**Environment:** Frontend (`http://localhost:5174`, Vite v8.3.5) + Backend (`http://127.0.0.1:8000`, Django REST Framework)  
**Scope:** Live-browser inspection, responsive verification, bug fixing, and screenshot evidence for **Investigator** (`analyst_sarah`) and **Administrator** (`admin`) workspaces, continuing from the previously verified Public & Standard User QA.

> **Security & Preservation Notice:** No plaintext passwords, session tokens, or private credentials are recorded in this report or in any saved screenshot. All Administrator checks were strictly read-only and non-destructive.

---

## 1. Investigator Authentication & Verification
- **Account:** `analyst_sarah` (`investigator` / `TIER 2 • INVESTIGATOR`, Operator ID `#2`)
- **Login Flow:** Authenticated via `/login` (`type="password"` field) → redirected cleanly to `/investigator/overview` with the full Investigator SOC sidebar (`Overview`, `Investigation Queue`, `Security Alerts`, `Incidents`, `Live Monitoring`, `Network Monitor`, `Feature Importance`, `Anomaly Lab (Exp)`, `Investigation Reports`, `My Profile`, `Standard Workspace`).
- **Session Persistence & Logout:** Session remained valid across all 11 inspected investigator/shared routes. Clicking **Sign Out** cleared the session and redirected cleanly to `/login`.

## 2. Administrator Authentication & Verification
- **Account:** `admin` (`administrator`)
- **Login Flow & Session Isolation:** Authenticated on `/login` after `analyst_sarah` signed out → redirected cleanly to `/admin-panel/overview` with the Administrator Governance Console sidebar (`Overview`, `User Governance`, `Investigators`, `Access Control`, `Dataset Registry`, `Model Governance`, `System Health`, `Audit Telemetry`, `Platform Settings`, `SOC Workspace`), topbar status (`HEALTHY`, `GOVERNANCE`, `admin`), and zero leftover `analyst_sarah` state.

## 3. All Routes Inspected
### Investigator Workspace (11 routes)
1. `/investigator/overview`
2. `/investigator/live-monitoring`
3. `/investigator/network` (`MY CONNECTED NETWORK DEVICES` + `Network Flow Analysis`)
4. `/investigator/queue` (`Unassigned Queue`, `Assigned to Me`, `In Triage`, `All Alerts`, `Resolved / Closed`)
5. `/investigator/alerts`
6. `/investigator/incidents`
7. `/investigator/feature-importance` (`Per-Prediction SHAP` + `Global Importance`)
8. `/investigator/anomaly-lab`
9. `/investigator/reports`
10. `/investigator/profile`
11. `/live-monitoring` (shared route RBAC check as `analyst_sarah`)

### Administrator Workspace (9 routes, strictly read-only)
1. `/admin-panel/overview`
2. `/admin-panel/users` (including `Operators` & `Investigator Invitations` tabs and `Invite Security Analyst` modal inspection)
3. `/admin-panel/investigators`
4. `/admin-panel/access-control`
5. `/admin-panel/datasets` (including `Inspect` slide-over drawer)
6. `/admin-panel/models` (read-only governance inspection; no activation/retirement/retraining)
7. `/admin-panel/system-health`
8. `/admin-panel/audit-logs` (including `Failure / Denied` filter & `Audit Entry Telemetry` slide-over)
9. `/admin-panel/settings` (read-only inspection; no save/overwrite)

## 4. Viewport Sizes Actually Tested
All routes were tested in a live headless/webview browser at minimum **`1366×768`**, **`768×1024`**, **`375×812`**, and **`320×700`**, with **`1920×1080`**, **`1024×768`**, and **`430×932`** additionally tested on `/investigator/overview`, `/investigator/live-monitoring`, `/admin-panel/overview`, and `/admin-panel/models`.

## 5. Bugs Found & 6. Root Causes

### Investigator Workspace Bugs
1. **`/investigator/alerts` — Alert Queue table collapsed to `0px` height**
   - *Root Cause:* [SecurityAlerts.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/SecurityAlerts.jsx) wrapped the page in `h-full overflow-hidden` while rendering `ThreatResponsePanel` beneath `AlertQueue`; the surrounding panels consumed the viewport height and crushed the `flex-1 min-h-0` queue container to `0px`.
2. **`/investigator/incidents` — Non-stacking split-pane & button collision on tablet/mobile (`768px`, `375px`, `320px`)**
   - *Root Cause:* [IncidentInvestigation.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/IncidentInvestigation.jsx) kept the list and detail columns side-by-side (`w-1/2`) at all breakpoints, lacked `overflow-x-auto` on the table wrapper, used `grid-cols-4` for `OPEN | INVESTIGATING | RESOLVED | CLOSED` buttons (causing text overlap at `320px`), and lacked `flex-wrap`/`shrink-0` in the header.
3. **`/investigator/feature-importance` — Mobile split-pane overflow, toggle clipping, and SHAP axis label collision**
   - *Root Cause:* [Explainability.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/Explainability.jsx) kept `<aside>` (`w-80`) and the inspection pane side-by-side on mobile, wrapped a nested `<main>` inside `InvestigatorLayout`'s `<main>`, and lacked `flex-wrap` on the mode toggle. [ShapWaterfallPlot.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/explainability/ShapWaterfallPlot.jsx) placed `E[f(x)]` and `f(x)` absolutely inside the `20px` axis row (colliding with `18%`/`100%` ticks) and printed unrounded floats (`1318.8640095232886`).
4. **`/investigator/live-monitoring` — Long `IFACE` badge overflow (`375px`, `320px`, `768px`), `CLASS` filter clipping (`320px`), and KPI truncation**
   - *Root Cause:* [MonitoringHeader.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/monitoring/MonitoringHeader.jsx) did not wrap or truncate `\Device\NPF_{...}` and stayed horizontal at `md` (`768px`); [DetectionFeed.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/monitoring/DetectionFeed.jsx) lacked `flex-wrap` on the `CLASS` filter bar; [MonitoringStats.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/monitoring/MonitoringStats.jsx) forced `lg:grid-cols-6` and `truncate` on KPI titles/sublabels.
5. **`/investigator/overview` — Lower alerts table overflow on `768px`/`430px`/`375px`/`320px` and `320px` KPI truncation**
   - *Root Cause:* [InvestigatorOverview.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/investigator/InvestigatorOverview.jsx) lacked `min-w-0` on the card wrapping `overflow-x-auto` and used `grid-cols-2` + `truncate` at `320px`.
6. **`/investigator/network` — Low-contrast ReactFlow controls & white edge labels on dark SOC theme**
   - *Root Cause:* [NetworkGraph.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/network/NetworkGraph.jsx) used light-theme `#fbf9f2` styling on `<Controls />` and default white ReactFlow edge label pills. [ConnectedDevicesPanel.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/network/ConnectedDevicesPanel.jsx) could retain a mismatched `selected_interface` string if not matched against `ifaceList`.
7. **`/investigator/queue` — Tab bar horizontal overflow (`768px`, `375px`, `320px`) & misaligned `All Severities` select**
   - *Root Cause:* [InvestigationQueue.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/investigator/InvestigationQueue.jsx) used `overflow-x-auto` instead of `flex-wrap` on the tab row and `h-9` on the `<select>`.
8. **`/investigator/anomaly-lab` — `Calibration Threshold:` label orphaned from its `<select>` at `1366px` & `768px`**
   - *Root Cause:* [AnomalyLab.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/investigator/AnomalyLab.jsx) placed both controls in one flat flex container where `.ck-input` expanded `w-full`.

### Administrator Workspace Bugs
1. **`/admin-panel/overview` — 5-column KPI grid squeezed at `768×1024` & icon crowding at `320×700`**
   - *Root Cause:* [AdminOverview.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/AdminOverview.jsx) used `grid-cols-2 md:grid-cols-5` inside a `528px` main area (`768px` minus `240px` sidebar).
2. **`/admin-panel/access-control` — 3-column role card collision & 3-line RBAC pill at `768×1024`**
   - *Root Cause:* [AccessControlGovernance.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/AccessControlGovernance.jsx) used `md:grid-cols-3` instead of `lg:grid-cols-3` and lacked `whitespace-nowrap` on the `RBAC POLICY: STRICT ENFORCEMENT` pill.
3. **`/admin-panel/models` — `(validation_metrics.json)` cross-column overlap (`768px`, `375px`, `320px`) & Decision Tree metric clipping (`768px`)**
   - *Root Cause:* [ModelManagement.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/ModelManagement.jsx) used `grid-cols-2 sm:grid-cols-4` on the benchmark strip and `grid-cols-4` inside `md:grid-cols-2` candidate cards.
4. **`/admin-panel/investigators` — `All Statuses` `<select>` wrapped onto 2 lines at `768×1024`**
   - *Root Cause:* [InvestigatorManagement.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/InvestigatorManagement.jsx) lacked `min-w-[130px] whitespace-nowrap` on `<select>` and used `md:grid-cols-4` on KPIs.
5. **`/admin-panel/audit-logs` — Immutability banner squeezed beside `Refresh` at `320×700` & `All Outcomes` wrapped at `768×1024`**
   - *Root Cause:* [AdminAuditLogs.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/AdminAuditLogs.jsx) kept the policy banner horizontal at `< sm` and lacked `min-w-[130px] whitespace-nowrap` on `<select>`.

## 7. Files Modified (Privileged QA Phase)
- [SecurityAlerts.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/SecurityAlerts.jsx)
- [IncidentInvestigation.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/IncidentInvestigation.jsx)
- [InvestigationQueue.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/investigator/InvestigationQueue.jsx)
- [MonitoringHeader.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/monitoring/MonitoringHeader.jsx)
- [MonitoringStats.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/monitoring/MonitoringStats.jsx)
- [DetectionFeed.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/monitoring/DetectionFeed.jsx)
- [InvestigatorOverview.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/investigator/InvestigatorOverview.jsx)
- [NetworkGraph.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/network/NetworkGraph.jsx)
- [ConnectedDevicesPanel.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/network/ConnectedDevicesPanel.jsx)
- [Explainability.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/Explainability.jsx)
- [ShapWaterfallPlot.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/explainability/ShapWaterfallPlot.jsx)
- [AnomalyLab.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/investigator/AnomalyLab.jsx)
- [AdminOverview.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/AdminOverview.jsx)
- [AccessControlGovernance.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/AccessControlGovernance.jsx)
- [ModelManagement.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/ModelManagement.jsx)
- [InvestigatorManagement.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/InvestigatorManagement.jsx)
- [AdminAuditLogs.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/AdminAuditLogs.jsx)

## 8. Before-and-After Screenshot Evidence
All sanitized screenshots (`29` Investigator, `28` Administrator) are stored under:
- `docs/academic_demo/evidence/browser_qa/investigator/`
- `docs/academic_demo/evidence/browser_qa/administrator/`

Key before → after pairs:
- **Live Monitoring (`375px`, `768px`, `320px`):** `step_128_shot_4_inv_live_375.png` → `step_256_shot_8_inv_live_24h_fix_375.png`, `step_369_shot_9_investigator_live_monitoring_768_fixed.png`, `step_256_shot_10_inv_live_filter_320.png`
- **Network Flow Analysis (`1366px`, `375px`):** `step_147_shot_6_inv_network_flows_1366.png` → `step_264_shot_3_inv_net_flow_fix_1366.png`, `step_264_shot_5_inv_net_flow_fix_375.png`
- **Investigation Queue (`375px`):** `step_153_shot_3_inv_queue_375.png` → `step_264_shot_9_inv_queue_fix_375.png`
- **Security Alerts (`1366px`, `375px`):** `step_157_shot_2_inv_alerts_1366.png` → `step_272_shot_5_inv_alerts_table_1366.png`, `step_272_shot_6_inv_alerts_table_375.png`
- **Incidents (`320px`, `375px`):** `step_163_shot_6_inv_incidents_320.png` → `step_272_shot_11_inv_incidents_detail_320.png`, `step_272_shot_9_inv_incidents_fix_375.png`
- **Explainability / SHAP (`375px`, `1366px`):** `step_201_shot_2_inv_feat_perpred_375.png` → `step_282_shot_3_inv_fi_fix_375.png`, `step_282_shot_1_inv_fi_fix_1366.png`
- **Admin Overview (`768px`, `375px`):** `step_298_shot_4_admin_overview_768.png` → `step_395_shot_2_admin_overview_fixed_768.png`, `step_395_shot_3_admin_overview_fixed_375.png`
- **Admin Access Control (`768px`, `375px`):** `step_314_shot_2_admin_access_768.png` → `step_400_shot_2_admin_access_control_fixed_768.png`, `step_400_shot_3_admin_access_control_fixed_375.png`
- **Admin Model Governance (`768px`, `375px`):** `step_314_shot_8_admin_models_768.png`, `step_314_shot_9_admin_models_375.png` → `step_400_shot_6_admin_models_fixed_768.png`, `step_400_shot_7_admin_models_fixed_375.png`
- **Admin Audit Logs (`320px`):** `step_369_shot_4_admin_audit_320.png` → `step_411_shot_4_admin_audit_logs_fixed_320.png`

## 9. Live Monitoring Chart & Telemetry Verification
Verified on `/investigator/live-monitoring` across `1920×1080`, `1366×768`, `1024×768`, `768×1024`, `430×932`, `375×812`, and `320×700`:
- **Pipeline / Stopped Session Accuracy:** Displays `STOPPED`, `MODE: live`, `Session 2757a422…`, `native_npcap`, `\Device\NPF_{18D0C919-88F0-48C2-81CB-8D7093BE63D3}`, `Packets (Rx / Acc / Rej): 1,853 / 1,853 / 0`, `Flows (Gen / Exp): 192 / 181`, `Dequeued / Inf OK / Fail: 192 / 192 / 0`, `BENIGN Skipped / ML Det: 192 / 0`, `Worker: idle`, and timestamps from persisted backend state. Stopped sessions are never shown as active.
- **Empty State (`60M`):** Renders honest empty states for `Attack Distribution by Class`, `Telemetry Volume Timeline`, `Live Threat Detection Feed`, and `Behavioral PortScan Heuristic Alerts`.
- **Persisted Data (`24H`):** Loads `3` persisted ML detections (`PortScan`, `DDoS`, `BruteForce`; `MEAN CONFIDENCE: 84.1%`, `AVG INFERENCE LATENCY: 28.3 ms`) and `1` separate Behavioral PortScan Heuristic alert (`<PEER_TEST_IP> -> <LOCAL_HOST_IP>`, `8` distinct ports, `behavioral_portscan_heuristic`), strictly separated from ML totals.
- **Recharts SVGs:** Both `Attack Distribution by Class` (Donut) and `Telemetry Volume Timeline` (AreaChart) adapt cleanly to parent containers (`772px` at `1920` down to `249px` at `320`) with readable axes, wrapped legends, and zero clipping or duplicate events on refresh.

## 10. Administrator Dashboard & Governance Verification
Verified on `/admin-panel/overview`, `/admin-panel/models`, `/admin-panel/system-health`, and `/admin-panel/audit-logs` (read-only):
- **Dashboard Totals:** `Total Users: 6` (`6 Active / 0 Inactive`), `Investigators: 1`, `Administrators: 1`, `Datasets: 17` (`2,841,843` rows), `ML Models: 3` (`3 Production Active`), `Platform Health: healthy` (`DB: sqlite`), `Active Alerts: 3`, `Open Incidents: 3`, `Audit Events: 9` (24h).
- **System Health:** `DATABASE: CONNECTED`, `STORAGE: MOUNTED`, `ML PIPELINE: ACTIVE` (`3 / 3 Verified Artifacts`), `EMAIL RELAY: CONFIGURED`, and on-disk integrity verification (`VERIFIED ON DISK` for RF v2 `5.95 MB` and 2 Decision Trees `0.03 MB`).
- **Model Governance:** Displays `Authoritative Live Deployment — v2_validated` (`PINNED BASELINE · ACTIVE`, `99.59%` Accuracy, `99.64%` F1, `8 Canonical Features`), 2 `EVALUATED` Decision Tree candidate cards, and `Immutable Deployment & Governance History`. No activation, retirement, or rollback was executed.

## 11. RBAC & API Permission Results
- `analyst_sarah` (`investigator`) navigating to `/admin-panel/overview` was blocked by `RoleProtectedRoute` (`Clearance Insufficient`).
- `analyst_sarah` accessing `/investigator/*` and shared `/live-monitoring` succeeded with `0` unauthorized errors.
- `admin` (`administrator`) accessing `/admin-panel/*` succeeded cleanly with `0` `4xx`/`5xx` responses across all inspected pages and viewports.

## 12. Backend API Errors & Fixes
- Across all inspected Investigator and Administrator routes and viewports, the browser recorded **`0` failed API requests (`4xx`/`5xx`)** and **`0` console errors**.

## 13. Frontend Lint & Production Build Results
- `cd frontend; npm run lint` → **0 errors** (pre-existing warnings only, exit code `0`).
- `cd frontend; npm run build` → **Succeeded** (`✓ built in 2.86s`, exit code `0`).

## 14. Backend Regression Test Results
- `cd backend; ..\.venv\Scripts\python.exe manage.py check` → `System check identified no issues (0 silenced).`
- `cd backend; ..\.venv\Scripts\python.exe manage.py makemigrations --check --dry-run` → `No changes detected`
- `cd backend; ..\.venv\Scripts\python.exe manage.py test tests.test_investigator_workspace tests.test_live_capture_inference_fix network.tests.test_behavioral_portscan_detector network.tests.test_device_discovery dashboard --verbosity=1` → **`Ran 55 tests in 45.322s — OK`**.

## 15. Pinned Random Forest v2 SHA-256 (Before & After)
- Artifact: `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib`
- Before: `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7`
- After:  `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7` (Unchanged)

## 16. Database Integrity
- Existing SQLite database (`backend/db.sqlite3`) and all existing user accounts, datasets, alerts, incidents, and model records were preserved without destructive operations.

## 17. Git HEAD (Before & After)
- Before: `6b4ac52c5c55ee84531a976c95cbcb92f418bb4e`
- After:  `6b4ac52c5c55ee84531a976c95cbcb92f418bb4e` (No commits, tags, pushes, or branch changes made)

## 18. Routes Not Tested & Exact Reasons
- Destructive mutation endpoints (model activation/rollback/retraining, user deletion, dataset deletion, system settings save, and live Npcap capture start/stop) were intentionally **not** executed per safety preservation rules.
- Backup/Restore UI was not present on `/admin-panel/settings` (`settingsHasBackup: false`).
- `test_admin_governance` was not a standalone module in `backend/tests/` (admin API checks are covered within the 55-test regression suite and live browser API verification).

## 19. Remaining Limitations & Minor Notes
- **Cross-page invitation count/label discrepancy (not modified):** `/admin-panel/investigators` reports `Activated Operators: 0` / `Pending Acceptance: 1` (`inv_matrix@ck.ai`, `INVESTIGATOR`), whereas `/admin-panel/overview` & `/admin-panel/users` report `Investigators: 1` (`analyst_sarah`) / `Pending Invites: 0`, and `/admin-panel/users`'s `Investigator Invitations` tab displays `Clearance Role: Standard User` for `inv_matrix@ck.ai`.
- **`/investigator/anomaly-lab` dataset dropdown:** Lists `cicids2017_benchmark_sample.csv` multiple times (reflecting multiple DB dataset entries with the same filename).
- **`/investigator/network` Flow Graph:** At `1366×768` initial zoom, the two default node cards still slightly touch the edges of the central edge label pill, and on `375px`/`320px` one node sits near the bottom-right legend.
- **No Backup/Restore panel** is implemented in `/admin-panel/settings`.
