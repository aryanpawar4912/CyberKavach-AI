# CYBERKAVACH AI — FINAL QUALITY CLEANUP & ADMIN GOVERNANCE CONSISTENCY REPORT

**Project:** `D:\Development\CyberKavachAI`  
**Date:** December 8, 2026  
**Environment:** Frontend (`http://localhost:5174`, Vite v8.3.5) + Backend (`http://127.0.0.1:8000`, Django REST Framework)

---

## 1. Root Causes & Fixes Implemented

### Issue 1 — Administrator Investigator & Invitation Data Inconsistency
- **Root Causes:**
  1. `InvestigatorInvitation` record `#2` (`inv_matrix@ck.ai`) had `status='pending'` in the database with `expires_at = 2026-12-06 03:49:32 UTC` (already expired). `/admin-panel/overview` and `/admin-panel/users` filtered `expires_at__gt=now` (`Pending Invites: 0`), whereas `InvestigatorInvitationListSerializer` returned raw `status='pending'` and `InvestigatorManagement.jsx` counted `i.status === 'pending'` (`Pending Acceptance: 1`).
  2. `analyst_sarah` (`UserProfile.role='investigator'`) was provisioned directly without an `InvestigatorInvitation` record, so `accepted_invitations` was `0` while active investigators was `1`. `InvestigatorManagement.jsx` labeled `accepted_invitations` as `Activated Operators / Active Investigators`.
  3. `InvestigatorInvitationListSerializer` omitted `role`, causing `UserManagement.jsx`'s `roleBadge(inv.role)` fallback to render `Standard User` for `inv_matrix@ck.ai`.
- **Backend & Frontend Changes:**
  - [serializers.py](file:///d:/Development/CyberKavachAI/backend/accounts/serializers.py): Added `role` (`'investigator'`), `effective_status` (`'expired'` when `status='pending'` and `expires_at <= now`), and `is_expired` to `InvestigatorInvitationListSerializer`.
  - [views_admin.py](file:///d:/Development/CyberKavachAI/backend/accounts/views_admin.py): Updated `AdminUserStatsView` to return `accepted_invitations`, `expired_invitations`, and `revoked_invitations`, and updated `AdminInvitationListView` `?status=pending` / `?status=expired` filters to respect `expires_at`.
  - [UserManagement.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/UserManagement.jsx): Updated `Investigator Invitations` tab to use `inv.role || 'investigator'`, `inv.effective_status || inv.status`, and `inv.invited_by_username`.
  - [InvestigatorManagement.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/InvestigatorManagement.jsx): Synced KPI cards with `adminService.getUserStats()` (`Active Investigators: 1` with subtitle `0 Accepted Invitations`, `Pending Acceptance: 0`, `Revoked / Expired: 2`) and displayed `effective_status` in the table.
- **Preservation:** All existing user accounts, roles, and historical invitation records (`id=1`, `id=2`) were preserved without alteration.
- **Corrected Counts Verified in Browser & API:**
  - `/admin-panel/overview`: `Investigators: 1`, `Pending Invites: 0`
  - `/admin-panel/users`: `Security Analysts: 1`, `Pending Invites: 0`, `inv_matrix@ck.ai` shown as `Security Analyst` with `EXPIRED` / `REVOKED`
  - `/admin-panel/investigators`: `Active Investigators: 1` (`0 Accepted Invitations`), `Pending Acceptance: 0`, `Revoked / Expired: 2` (`expired` / `revoked`)

### Issue 2 — Duplicate Dataset Options in Anomaly Lab
- **Root Cause:** Database inspection confirmed 8 separate legitimate `Dataset` records (`id=1` demo record from `2026-10-28` and `id=12..18` separate user imports by `@test` on `2026-12-03` with distinct stored CSV paths) sharing the display name `cicids2017_benchmark_sample.csv`. `AnomalyLab.jsx` rendered only `{d.name} [{d.schema_type}] ({d.rows} rows)`.
- **Frontend Change:**
  - [AnomalyLab.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/investigator/AnomalyLab.jsx): Deduplicated by `d.id` as a safeguard and formatted each `<option>` as `#<id> · <name> [<schema>] (<rows> rows · <@owner|Demo> · <upload date>)` while preserving access to every dataset record.
- **Preservation:** No dataset records or CSV files were deleted or merged.

### Issue 3 — Network Flow Graph Node & Legend Layout
- **Root Cause:** `NetworkTopologyView` ([views.py](file:///d:/Development/CyberKavachAI/backend/network/views.py)) spaced nodes only `210px` apart horizontally (`140px` vertically), leaving ~`30px` between ~`180px`-wide `CKNode` cards so the central edge label pill (`27 records · BruteForce`) overlapped both nodes. Additionally, [NetworkGraph.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/network/NetworkGraph.jsx) did not re-fit on container resize.
- **Backend & Frontend Changes:**
  - [views.py](file:///d:/Development/CyberKavachAI/backend/network/views.py): Increased horizontal/vertical node grid spacing to `360px × 190px`.
  - [NetworkGraph.jsx](file:///d:/Development/CyberKavachAI/frontend/src/components/network/NetworkGraph.jsx): Added `FitViewOnResize` (`ResizeObserver` + `useReactFlow().fitView({ padding: 0.38, duration: 150 })`), set `minZoom={0.25}`, and compacted the bottom-right `Associated alert status` legend on mobile.
- **Browser Verification (`1920×1080`, `1366×768`, `768×1024`, `430×932`, `375×812`, `320×700`):** Verified `nodeAInsideCanvas: true`, `nodeBInsideCanvas: true`, `nodeAOverlapsPill: false`, `nodeBOverlapsPill: false`, `nodeAOverlapsLegend: false`, `nodeBOverlapsLegend: false` across all 6 viewports.

### Issue 4 — Administrator Backup & Restore Governance
- **Existing Backend Inspection:** `backend/audit/backup_service.py` (P7-A) already provided `create_backup`, `verify_backup_manifest`, and `restore_isolated_sqlite_backup` / `restore_isolated_postgresql_backup` via CLI commands, but had no HTTP API or UI.
- **Backend & Frontend Implementation:**
  - [backup_views.py](file:///d:/Development/CyberKavachAI/backend/audit/backup_views.py) & [urls_admin.py](file:///d:/Development/CyberKavachAI/backend/accounts/urls_admin.py): Added administrator-only (`IsApplicationAdministrator`) endpoints under `/api/v1/admin/backups/` (`list`, `create`, `verify`, `download`, `restore-validate`) with strict regex + `Path.resolve()` containment inside `get_default_backup_root()`, SHA-256 verification, isolated SQLite recovery dry-run (`PRAGMA integrity_check = ok`), and `AuditLog` persistence. Live database overwrite in-browser is explicitly blocked.
  - [adminService.js](file:///d:/Development/CyberKavachAI/frontend/src/services/adminService.js) & [AdminSettings.jsx](file:///d:/Development/CyberKavachAI/frontend/src/pages/admin/AdminSettings.jsx): Added the **Backup & Recovery Governance** panel (inventory table, `Create Backup`, `Verify`, `Zip` download, and `Confirm Isolated Restore Validation` modal) and fixed the `Public Standard User Registration` `<select>` width at `768px`.
- **Browser Verification:** Created `cyberkavach_backup_20261208_045042` (`1504.0 KB`, `verified`), verified its SHA-256 manifest, ran isolated restore validation (`PRAGMA integrity_check = ok`, active DB untouched), and confirmed the `Verified backup manifest integrity` audit entry appeared at the top of `/admin-panel/audit-logs`.

---

## 2. Browser Screenshots Evidence
`20` sanitized screenshots saved in `docs/academic_demo/evidence/browser_qa/final_cleanup/`:
- `/admin-panel/overview`: `step_6_shot_1.png` (`1366×768`)
- `/admin-panel/users` (Invitations tab): `step_10_shot_1.png` (`1366×768`)
- `/admin-panel/investigators`: `step_10_shot_3.png` (`1366×768`), `step_10_shot_4.png` (`768×1024`), `step_10_shot_5.png` (`375×812`)
- `/admin-panel/datasets`: `step_12_shot_1.png` (`1366×768`)
- `/admin-panel/settings` (Backup & Recovery Governance): `step_12_shot_2.png` (`1366×768`), `step_12_shot_5.png` (`320×700`), `step_14_shot_1.png` (created), `step_14_shot_3.png` (modal), `step_18_shot_1.png` (isolated validation passed)
- `/admin-panel/audit-logs`: `step_63_shot_1_audit_logs_top_entry.png` (`Verified backup manifest integrity` entry)
- `/investigator/anomaly-lab`: `step_24_shot_1.png` (`1366×768`), `step_24_shot_4.png` (dataset `#17` selected)
- `/investigator/network` (`Network Flow Analysis`): `step_26_shot_1.png` (`1920×1080`), `step_26_shot_2.png` (`1366×768`), `step_26_shot_3.png` (`768×1024`), `step_26_shot_4.png` (`430×932`), `step_26_shot_5.png` (`375×812`), `step_26_shot_6.png` (`320×700`)

---

## 3. Regression & Build Verification
- **Frontend Lint & Build:** `cd frontend; npm run lint; npm run build` → `0` lint errors, production build succeeded in `3.52s`.
- **Django Checks:** `manage.py check` (`0` issues), `manage.py makemigrations --check --dry-run` (`No changes detected`).
- **Backend Regression Suite:**
  - `tests.test_admin_governance_consistency`, `tests.test_p7_security_backup_retention`, `tests.test_investigator_workspace`, `tests.test_live_capture_inference_fix`, `network.tests.test_behavioral_portscan_detector`, `network.tests.test_device_discovery`, `dashboard`, `datasets` → **`Ran 71 tests in 108.923s — OK`**.
  - After `_log_backup_audit` fix: `tests.test_admin_governance_consistency` → **`Ran 5 tests in 7.135s — OK`**.

---

## 4. Preservation & Remaining Limitations
- **Pinned RF v2 Artifact (`phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib`):**
  - Before SHA-256: `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7`
  - After SHA-256: `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7` (Unchanged)
- **Git HEAD:**
  - Before: `6b4ac52c5c55ee84531a976c95cbcb92f418bb4e`
  - After: `6b4ac52c5c55ee84531a976c95cbcb92f418bb4e` (Unchanged)
- **Remaining Operational Limitations:**
  - Live in-place database overwrite from the browser is intentionally blocked while the web server is running; operators use the UI for verified backup creation, manifest verification, ZIP download, and isolated SQLite recovery validation, and use `python manage.py verify_backup_restore` during scheduled offline maintenance for full recovery execution.
