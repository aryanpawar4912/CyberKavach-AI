# CyberKavach AI — Academic Demonstration Guide

**Project:** `CyberKavachAI` (`feature/synopsis-alignment`)  
**Baseline Release:** `v1.0.0-academic-demo` (`eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb`)  
**Pinned Live Model:** `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib`  
**Pinned SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7`

---

## 1. Prerequisites
- **OS:** Windows 10/11 (local development uses SQLite; production configuration supports PostgreSQL via `DATABASE_URL`)
- **Python:** `3.14.3` (verified in `backend\venv\Scripts\python.exe`)
- **Node.js & npm:** Node `v24.13.0`, npm `11.6.2` (`frontend\node_modules\`)
- **Optional Native Capture Driver:** Npcap (for native capture; live native packet reception requires **elevated Windows Administrator privileges**, explicit Wi-Fi interface selection via `--interface`, and both `ML_INFERENCE_ENABLED=True` and `ML_LIVE_MODE_ENABLED=True`, and is **not** required for the standard `synthetic_lab` academic demonstration)

## 2. Environment & Database Preparation
1. **Verify Backend Checks & Migrations:**
   ```powershell
   cd backend
   .\venv\Scripts\python.exe manage.py check
   .\venv\Scripts\python.exe manage.py makemigrations --check --dry-run
   ```
2. **Create a Pre-Demo Backup (Non-Destructive):**
   ```powershell
   .\venv\Scripts\python.exe manage.py backup_cyberkavach
   ```
   Backups are written outside source control to `CYBERKAVACH_BACKUP_DIR` or `%USERPROFILE%\.cyberkavach_backups\`.
3. **Verify Retention Dry-Run (No Deletions):**
   ```powershell
   .\venv\Scripts\python.exe manage.py manage_retention --dry-run
   ```
4. **Key Environment Variables (Do Not Commit Secrets):**
   - `SECRET_KEY` (Django secret key; dev fallback only when `DEBUG=True`)
   - `DATABASE_URL` (optional; defaults to `sqlite:///backend/db.sqlite3`)
   - `ML_INFERENCE_ENABLED` (`True` in local dev when `DEBUG=True`, `False` in tests unless overridden)
   - `ML_LIVE_MODE_ENABLED` (`False` by default; must be explicitly set to `True` alongside `ML_INFERENCE_ENABLED=True` to enable live supervised ML inference during capture)
   - `CYBERKAVACH_BACKUP_DIR` (backup root outside repo)
   - `RETENTION_DAYS_DETECTIONS`, `RETENTION_DAYS_LIVE_DETECTIONS`, `RETENTION_DAYS_RESOLVED_ALERTS`, `RETENTION_DAYS_CLOSED_INCIDENTS`, `RETENTION_DAYS_CAPTURE_SESSIONS`, `RETENTION_DAYS_RESPONSE_ACTIONS`

## 3. Starting the Application
1. **Start Backend (Terminal 1):**
   ```powershell
   cd backend/
   .\venv\Scripts\python.exe manage.py runserver 127.0.0.1:8000
   ```
2. **Start Frontend (Terminal 2):**
   ```powershell
   cd frontend/
   npm run dev
   ```
   Vite serves on `http://localhost:5173/` and proxies `/api` to `http://127.0.0.1:8000`.

## 4. Login & Demonstration Roles
Open `http://localhost:5173/login` and sign in using provisioned role accounts (do not embed real passwords in documentation):
- **Standard User (`standard_user`):** Accesses `/` (Overview), `/datasets`, `/threat-detection`, `/detection-history`, `/ml-analytics`, `/explainability`, `/reports`, `/settings`, `/profile`.
- **Investigator (`investigator`):** Accesses `/investigator/overview`, `/investigator/queue`, `/investigator/alerts`, `/investigator/incidents`, `/investigator/live-monitoring`, `/investigator/network`, `/investigator/feature-importance`, `/investigator/anomaly-lab`, `/investigator/reports`.
- **Administrator (`administrator`):** Accesses `/admin-panel/overview`, `/admin-panel/users`, `/admin-panel/investigators`, `/admin-panel/access-control`, `/admin-panel/datasets`, `/admin-panel/models`, `/admin-panel/system-health`, `/admin-panel/audit-logs`, `/admin-panel/settings`.

## 5. Demonstration Sequence Summary
1. Standard User dataset upload, pinned RF v2 threat detection, SHAP explainability, and CSV export.
2. Investigator alert claiming/triage, incident escalation, experimental anomaly lab inspection, and P6 dry-run / queue approval.
3. Administrator P5 model governance (SHA-256 verification, approval, activation, rollback) and P6 response approval, lab simulation, and rollback (`SIMULATED RESPONSE — NO REAL NETWORK BLOCKING`).
4. Audit logs and P7 backup/retention CLI verification.

### Optional Native Live Capture (Elevated CLI)
Live native Npcap capture is started from an **elevated Windows Administrator shell** using the Django management command (the React monitoring UI displays persisted `CaptureSession` and queue metrics, and does not elevate privileges or start CLI native capture sessions):
```powershell
$env:ML_INFERENCE_ENABLED = "True"
$env:ML_LIVE_MODE_ENABLED = "True"
cd backend
.\venv\Scripts\python.exe manage.py run_live_detection --preflight --interface "Wi-Fi"
.\venv\Scripts\python.exe manage.py run_live_detection --source native_npcap --interface "Wi-Fi" --duration 120
```
During live or `synthetic_lab` capture, initial TCP SYN port scans (`>= 8` distinct destination ports from one source IP to one target IP within `10.0s`) are detected independently by the deterministic `BehavioralPortScanDetector` (`behavioral_portscan_heuristic`) and displayed in a separate **Behavioral PortScan Heuristic Alerts** panel on `/investigator/live-monitoring` without altering Random Forest v2 ML totals.

## 6. Shutdown Procedure
1. Stop Vite (`Ctrl+C` in Terminal 2) and Django (`Ctrl+C` in Terminal 1).
2. Confirm no stray capture sessions remain active and verify `backend/db.sqlite3` integrity if needed:
   ```powershell
   .\backend\venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('backend/db.sqlite3'); print(c.execute('PRAGMA integrity_check').fetchone()[0]); c.close()"
   ```
