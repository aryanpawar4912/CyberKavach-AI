# CyberKavach AI — 12–15 Minute Academic Demonstration Script

**Target Duration:** 12–15 minutes  
**Important Boundary:** Clearly state throughout the demo that **supervised detection** uses the CICIDS2017 8-feature Random Forest v2 baseline (`BENIGN`, `BruteForce`, `DDoS`, `PortScan`), **experimental anomaly detection** (P3) is offline/non-live, and **P6 threat response** is a `synthetic_lab` simulation (`SIMULATED RESPONSE — NO REAL NETWORK BLOCKING` / `REAL NETWORK ENFORCEMENT NOT IMPLEMENTED`).

---

| Time | Segment | Role & Route | Expected Observation & Talking Points |
|---|---|---|---|
| 0:00–1:30 | **1. Introduction & Architecture** | Presenter (Slides / Overview) | Introduce CyberKavach AI's 3-workspace RBAC architecture (Standard User, Investigator, Administrator) built on React/Vite + Django/DRF + Scikit-Learn/SHAP. |
| 1:30–3:00 | **2. Dataset Upload & Validation** | Standard User → `/datasets` | Show multi-dataset adapter registry (CICIDS2017, NSL-KDD, UNSW-NB15), schema detection, and feature validation. |
| 3:00–4:30 | **3. ML Threat Detection** | Standard User → `/threat-detection` | Run detection on a CICIDS2017 sample using the pinned RF v2 baseline (SHA-256 `bb006b727697...`). Show predicted classes and confidence. |
| 4:30–5:45 | **4. History, Analytics & Explainability** | Standard User → `/detection-history`, `/ml-analytics`, `/explainability` | Show detection provenance, comparative model metrics (Decision Tree, RF, Calibrated SVM, MLP), and TreeExplainer SHAP feature contributions. |
| 5:45–7:30 | **5. Investigator Alert Triage & Incidents** | Investigator → `/investigator/overview`, `/investigator/alerts`, `/investigator/incidents` | Show role-scoped Investigator Workspace (`Shield` icon), claim/triage a `SecurityAlert`, add notes, and escalate to an `Incident`. |
| 7:30–8:45 | **6. Live Monitoring & Anomaly Lab** | Investigator → `/investigator/live-monitoring`, `/investigator/anomaly-lab` | Explain `LiveCaptureCoordinator` + `InferenceQueue` bounded batching and Npcap preflight (57 interfaces enumerated; native packet reception requires elevated privileges). Show P3 Isolation Forest / One-Class SVM as explicitly **experimental**. |
| 8:45–10:45 | **7. Administrator Model Governance (P5)** | Administrator → `/admin-panel/models` | Show `Authoritative Live Deployment — v2_validated` (`PINNED BASELINE · ACTIVE`), `Verify SHA` (and tamper rejection), `Approve` (non-auto-activating), `Activate`, and `Rollback to Pinned Baseline` with `ModelDeploymentHistory`. |
| 10:45–12:30 | **8. Safe Threat Response Simulation (P6)** | Investigator (`/investigator/alerts`) → Administrator (`/admin-panel/overview`) | Point out `SIMULATED RESPONSE — NO REAL NETWORK BLOCKING` & `REAL NETWORK ENFORCEMENT NOT IMPLEMENTED`. Run **Dry Run** → **Queue Approval** (Investigator), then **Approve** → **Execute Lab Simulation** → **Rollback** (Administrator) on `synthetic_lab` evidence. |
| 12:30–14:00 | **9. Audit Logs, Backup & Limitations (P7)** | Administrator → `/admin-panel/audit-logs` + Terminal CLI | Show immutable `AuditLog`, run `manage.py manage_retention --dry-run`, show `backup_cyberkavach` / `verify_backup_restore` SHA-256 verification, and summarize key limitations. |
