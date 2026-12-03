# CyberKavach AI — Final Academic Demonstration Runbook

## 1. Startup Commands

1. **Start Backend (Django on `127.0.0.1:8000`):**
   ```powershell
   python backend/manage.py runserver 127.0.0.1:8000 --noreload
   ```
2. **Start Frontend (Vite on `http://localhost:5173`):**
   ```powershell
   npm --prefix frontend run dev -- --port 5173
   ```
   *(If port `5173` is occupied, Vite falls back to `http://localhost:5174`, which is also permitted in `DEBUG=True` CORS settings.)*

---

## 2. Authorized Demonstration Roles

Obtain development credentials from your local environment configuration before starting the demo (never embed credentials in shared scripts or reports):
- **Standard User (`standard_user`):** Tier-1 dataset upload, validated Random Forest inference, SHAP inspection, and personal reports.
- **Investigator (`investigator`):** Tier-2 SOC overview, investigation queue, alert claiming/triage, correlation evidence, SHAP, incidents, and live/network telemetry.
- **Administrator (`administrator`):** Tier-3 platform governance, user/investigator lifecycle, access control, dataset/model registries, system health, queue observability, immutable audit logs, and platform settings.

---

## 3. Live Demonstration Flow

1. **Standard User Flow:**
   - Log in -> inspect Overview (`/`) -> open Threat Detection (`/threat-detection`) -> upload `backend/media/datasets/cicids2017_benchmark_sample.csv` -> select **Random Forest (Benchmark Ready)** -> click **Execute Analysis**.
   - Inspect **Detection History** (`/detection-history`), open **Explainability & SHAP** (`/explainability`) to show `TreeExplainer` waterfall + `EXACT EFFICIENCY VERIFIED`, open **ML Analytics** (`/ml-analytics`) to show `BENCHMARK AVAILABLE` (`99.6%` accuracy), and export a report from **Reports** (`/reports`).
   - Click **Sign Out** in the top-right user menu.
2. **Investigator Flow:**
   - Log in -> inspect **SOC Investigation Overview** (`/investigator/overview`) -> open **Investigation Queue** (`/investigator/queue`) across `Unassigned Queue`, `Assigned to Me`, and `All Alerts`.
   - Click **Correlation** on a linked detection alert to show `v1.0-5in60s`, `60s` window, `MODE: SIMULATION`, provenance badge, and `✓ Persisted in DB`.
   - Inspect **Security Alerts** (`/investigator/alerts`), **Incidents** (`/investigator/incidents`), and **Feature Importance** (`/investigator/feature-importance`).
   - Click **Sign Out**.
3. **Administrator Flow:**
   - Log in -> inspect **Platform Governance Overview** (`/admin-panel/overview`) -> open **User Management**, **Investigator Management**, **Access Control Governance**, **Dataset Administration**, **ML Model Management** (`BENCHMARK ARTIFACT · VERIFIED`), **System Health & Diagnostics** (including Queue Observability), **Audit Logs**, and **Settings**.
   - Click **Sign Out** and verify direct navigation to `/admin-panel/overview` redirects to `/login`.

---

## 4. Key Caveats to State During Demonstration

- Inference uses the pinned SHA-256-verified Random Forest v2 benchmark model (`8` canonical features, `4` classes); the other 5 algorithms require Administrator training on a labeled dataset.
- Batch CSV correlation evidence is labeled `provisional` / `simulation` (`v1.0-5in60s`), not verified live network capture.
- Native Npcap capture requires Windows Administrator driver privileges and displays `idle` when not running.
