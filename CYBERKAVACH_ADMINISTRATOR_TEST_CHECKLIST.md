# CyberKavach AI — Administrator Workspace Test Checklist

**Project:** CyberKavach AI (`D:\Development\CyberKavachAI`)  
**Frontend URL Tested:** `http://localhost:5174`  
**Backend URL Tested:** `http://127.0.0.1:8000`  
**Model SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7`

| # | Route / Requirement | Method | Status | Notes / Evidence |
|---|---|---|---|---|
| 1 | Administrator Login | Live Chrome | **PASS** | Redirected to `/admin-panel/overview` |
| 2 | Platform Overview (`/admin-panel/overview`) | Automated + Live Chrome | **PASS** | Real alert, incident, ready dataset, and benchmark counts |
| 3 | User Management (`/admin-panel/users`) | Automated + Live Chrome | **PASS** | User listing, self-deactivation blocked (`400`), JWT invalidation (`401`) |
| 4 | Investigator Management (`/admin-panel/investigators`) | Automated + Live Chrome | **PASS** | Invitation create/revoke verified; raw tokens hidden in list |
| 5 | Access Control Governance (`/admin-panel/access-control`) | Automated + Live Chrome | **PASS** | `standard_user`, `is_staff` non-admin, and `investigator` blocked (`403`) |
| 6 | Dataset Administration (`/admin-panel/datasets`) | Live Chrome | **PASS** | Repository listing, ownership, and metadata rendered |
| 7 | ML Model Management (`/admin-panel/models`) | Live Chrome | **PASS** | `BENCHMARK ARTIFACT · VERIFIED` card & real validation metrics displayed |
| 8 | Validated RF SHA-256 Intact | `Get-FileHash` | **PASS** | `BB006B727697CB9B980E33B75EE17B5B6A467BE9D51C0C93B9E0D438728084A7` |
| 9 | System Health (`/admin-panel/system-health`) | Automated + Live Chrome | **PASS** | DB, storage, and pinned benchmark artifact verified on disk |
| 10 | Queue Observability (`/api/v1/network/monitor/queue-metrics/`) | Live Chrome | **PASS** | Truthful queue/worker status rendered |
| 11 | Audit Logs (`/admin-panel/audit-logs`) | Automated + Live Chrome | **PASS** | `outcome` filter & immutability (`POST -> 405`) verified |
| 12 | Settings (`/admin-panel/settings`) | Automated + Live Chrome | **PASS** | Input validation (`400` on invalid) & zero secret exposure |
| 13 | Real UI Logout & Protected Route Block | Live Chrome | **PASS** | Sign Out -> `/login`; `/admin-panel/overview` redirected to `/login` |
| 14 | Browser Console & JS Exceptions | Live Chrome CDP | **PASS** | `console_errors: []`, `js_exceptions: []` |
