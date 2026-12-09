# CyberKavach AI — Investigator Workspace Test Checklist

**Project:** CyberKavach AI (`D:\Development\CyberKavachAI`)  
**Frontend URL Tested:** `http://localhost:5174`  
**Backend URL Tested:** `http://127.0.0.1:8000`  
**Model SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7`

| # | Workflow / Requirement | Verification Method | Status | Notes / Evidence |
|---|---|---|---|---|
| 1 | Investigator login | Live Chrome (`analyst_sarah`) | **PASS** | Redirected to `/investigator/overview` |
| 2 | Investigator dashboard statistics | Live Chrome | **PASS** | Unassigned, Assigned to Me, In Triage, Critical, Open Incidents, Total Pool rendered |
| 3 | All Alerts queue tab | Live Chrome | **PASS** | Displays assigned & unassigned alerts |
| 4 | Unassigned Queue tab | Live Chrome | **PASS** | Displays unassigned alerts (`#31`..`#25` etc.) |
| 5 | Assigned to Me tab | Live Chrome | **PASS** | Displays alerts assigned to `analyst_sarah` (`#35`, `#36`, `#34`) |
| 6 | Search & filters (prediction, IP, `#id`, severity, deep-links) | Automated + Live Chrome (`/investigator/alerts?severity=critical`) | **PASS** | `test_queue_search_supports_prediction_ip_and_id`; deep-link pre-selected `critical` |
| 7 | Alert claiming (`POST /api/v1/alerts/{id}/claim/`) | Automated (`test_alert_claiming_idempotency_and_conflict_guard`) | **PASS** | Claim updates assignee + status `investigating`, removes from unassigned |
| 8 | Concurrent / duplicate claiming & 409 conflict | Automated (`select_for_update` + `transaction.atomic`) | **PASS** | Self-claim `200`, second investigator `409 Conflict` |
| 9 | Alert triage transitions & audit history | Automated (`test_triage_transitions_and_incident_validation`) | **PASS** | Invalid transitions rejected `400`; `AlertAuditHistory` created |
| 10 | Incident investigation & validation | Automated + Live Chrome (`/investigator/incidents`) | **PASS** | Invalid status/note rejected `400`; UI workspace loaded |
| 11 | Correlation evidence (`v1.0-5in60s`, 60s, 5 flows) | Automated + Live Chrome modal | **PASS** | Modal showed `ESCALATED`, `MODE: SIMULATION`, `v1.0-5in60s`, `60s`, `5 flow(s)` |
| 12 | Provenance labels preserved | Automated + Live Chrome modal | **PASS** | Modal showed `MODE A: IN-PROCESS INJECTION`, `UNVERIFIED` |
| 13 | Persisted historical evidence | Automated + Live Chrome modal | **PASS** | Modal showed `✓ Persisted in DB`; `CorrelationEvidenceRecord` verified |
| 14 | SHAP explanations for eligible detections | Automated + Live Chrome (`/investigator/feature-importance`) | **PASS** | `TreeExplainer` rendered with additive efficiency verified |
| 15 | Live monitoring honest state | Live Chrome (`/investigator/live-monitoring`) | **PASS** | Loaded cleanly without fake active capture claims |
| 16 | Network topology page | Live Chrome (`/investigator/network`) | **PASS** | Loaded cleanly (`network_ok: true`) |
| 17 | Investigator reports & CSV protection | Automated + Live Chrome (`/investigator/reports`) | **PASS** | Loaded cleanly; `csv_safe_cell()` preserves numbers & blocks formula injection |
| 18 | Investigator profile & role immutability | Automated + Live Chrome (`/investigator/profile`) | **PASS** | `PATCH /api/v1/auth/me/` -> `405`; role unchanged |
| 19 | Real UI Logout & protected route redirect | Live Chrome (`button[title="Sign Out"]`) | **PASS** | Redirected to `/login`; `/investigator/overview` blocked -> `/login` |
| 20 | Cross-role & Admin read-only enforcement | Automated (`test_cross_role_access_boundaries`) | **PASS** | `standard_user` -> `403`; `administrator` read-only (`GET 200`, `POST/PATCH 403`) |
| 21 | Browser console & JS exceptions | Live Chrome CDP | **PASS** | `console_errors: []`, `js_exceptions: []` |
