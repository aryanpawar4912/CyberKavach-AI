# CyberKavach AI — Release Staging Report (79-File Manifest)

**Project:** `D:\Development\CyberKavachAI`  
**Branch:** `feature/synopsis-alignment`  
**HEAD:** `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb`  
**Existing Tag:** `v1.0.0-academic-demo` (`eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb`)  
**Date:** 2026-12-06  
**Status:** **STAGED & VERIFIED — AWAITING SEPARATE COMMIT AUTHORIZATION** *(No commit, push, tag, or GitHub release performed.)*

---

## 1. Staging Summary

- **Staged File Count:** **`79`** (`EXACT_MATCH: True`, `UNEXPECTED: []`, `MISSING: []`)
- **Staged Diff Summary (`git diff --cached --stat`):** `79 files changed, 11675 insertions(+), 668 deletions(-)`
- **Whitespace / Conflict Check (`git diff --cached --check`):** Clean (4 minor trailing-whitespace Markdown line-break notices on `CYBERKAVACH_DEMO_GUIDE.md:3-5` and `CYBERKAVACH_DEMO_SCRIPT.md:3`; zero conflict markers).
- **Method:** Explicit `git add -- <79 paths>` only (no `git add .`, `-A`, directory staging, or wildcards).

---

## 2. Exact Staged File List (`79` Files)

### 2.1 Modified Tracked Backend Source (`13`)
1. `backend/config/settings.py`
2. `backend/config/urls.py`
3. `backend/datasets/adapters.py`
4. `backend/datasets/views.py`
5. `backend/detection/views.py`
6. `backend/machine_learning/inference_service.py`
7. `backend/machine_learning/live_worker.py`
8. `backend/machine_learning/models.py`
9. `backend/machine_learning/pipeline.py`
10. `backend/machine_learning/serializers.py`
11. `backend/machine_learning/views.py`
12. `backend/network/management/commands/run_live_detection.py`
13. `backend/network/views_monitor.py`

### 2.2 Modified Tracked Frontend Source (`12`)
14. `frontend/src/App.jsx`
15. `frontend/src/components/layout/InvestigatorLayout.jsx`
16. `frontend/src/components/layout/Sidebar.jsx`
17. `frontend/src/components/monitoring/MonitoringHeader.jsx`
18. `frontend/src/pages/LiveMonitoring.jsx`
19. `frontend/src/pages/MLAnalytics.jsx`
20. `frontend/src/pages/SecurityAlerts.jsx`
21. `frontend/src/pages/ThreatDetection.jsx`
22. `frontend/src/pages/admin/AdminOverview.jsx`
23. `frontend/src/pages/admin/ModelManagement.jsx`
24. `frontend/src/services/adminService.js`
25. `frontend/src/services/otherServices.js`

### 2.3 Dependency Manifests & Lockfile (`3`)
26. `backend/requirements.txt`
27. `frontend/package.json`
28. `frontend/package-lock.json`

### 2.4 Modified Backend Test (`1`)
29. `backend/tests/test_ml_algorithms_validation.py`

### 2.5 New Backend Source (`25`)
30. `backend/audit/backup_service.py`
31. `backend/audit/management/commands/backup_cyberkavach.py`
32. `backend/audit/management/commands/manage_retention.py`
33. `backend/audit/management/commands/verify_backup_restore.py`
34. `backend/audit/privacy.py`
35. `backend/audit/retention_service.py`
36. `backend/datasets/adapters_registry.py`
37. `backend/machine_learning/anomaly_pipeline.py`
38. `backend/machine_learning/evaluation/comparative_eval.py`
39. `backend/machine_learning/governance_service.py`
40. `backend/machine_learning/path_guard.py`
41. `backend/machine_learning/urls_anomaly.py`
42. `backend/machine_learning/urls_governance.py`
43. `backend/machine_learning/views_anomaly.py`
44. `backend/machine_learning/views_governance.py`
45. `backend/network/live_capture_coordinator.py`
46. `backend/network/models.py`
47. `backend/response/__init__.py`
48. `backend/response/apps.py`
49. `backend/response/models.py`
50. `backend/response/serializers.py`
51. `backend/response/services.py`
52. `backend/response/simulator.py`
53. `backend/response/urls.py`
54. `backend/response/views.py`

### 2.6 New Frontend Source (`3`)
55. `frontend/src/components/response/ThreatResponsePanel.jsx`
56. `frontend/src/pages/investigator/AnomalyLab.jsx`
57. `frontend/src/services/responseService.js`

### 2.7 Django Migrations (`8`)
58. `backend/machine_learning/migrations/0004_trainedmodel_artifact_sha256_and_more.py`
59. `backend/machine_learning/migrations/0005_alter_trainedmodel_model_name.py`
60. `backend/machine_learning/migrations/0006_experimentalanomalymodel.py`
61. `backend/machine_learning/migrations/0007_trainedmodel_approval_notes_trainedmodel_approved_at_and_more.py`
62. `backend/network/migrations/__init__.py`
63. `backend/network/migrations/0001_initial.py`
64. `backend/response/migrations/__init__.py`
65. `backend/response/migrations/0001_initial.py`

### 2.8 New Backend Tests (`7`)
66. `backend/tests/test_p1_multi_dataset_adapters.py`
67. `backend/tests/test_p2_ml_expansion.py`
68. `backend/tests/test_p3_anomaly_detection.py`
69. `backend/tests/test_p4_live_capture_coordinator.py`
70. `backend/tests/test_p5_model_governance.py`
71. `backend/tests/test_p6_safe_threat_response.py`
72. `backend/tests/test_p7_security_backup_retention.py`

### 2.9 Public Academic Documentation & Architecture Image (`7`)
73. `docs/academic_demo/CYBERKAVACH_ARCHITECTURE.md`
74. `docs/academic_demo/CYBERKAVACH_ARCHITECTURE_DIAGRAM.png`
75. `docs/academic_demo/CYBERKAVACH_DEMO_GUIDE.md`
76. `docs/academic_demo/CYBERKAVACH_DEMO_SCRIPT.md`
77. `docs/academic_demo/CYBERKAVACH_EVIDENCE_INDEX.md`
78. `docs/academic_demo/CYBERKAVACH_LIMITATIONS.md`
79. `docs/academic_demo/CYBERKAVACH_SYNOPSIS_TRACEABILITY.md`

---

## 3. Exclusion & Staged-Diff Security Verification

- **Excluded Files Remaining Unstaged / Untracked Locally:**
  - `backend/db.sqlite3` and all `6` `backend/db.sqlite3.backup_*` files
  - `4` `phase5_evaluation_workspace/*.csv` files
  - `scratch/` (`41` files)
  - `backend/diagnose_auth.py` and `query`
  - `demo_recordings/` (`86` files)
  - Root-level internal reports (`CYBERKAVACH_*.md`, including this staging report)
  - `backend/venv/` and `frontend/node_modules/`
- **Staged Diff Secret/Path Scan (`11675` added lines):**
  - Private key headers: `0`
  - Live JWT literals: `0`
  - Local Windows paths: `1` (intentional synthetic test fixture in `backend/tests/test_p4_live_capture_coordinator.py:165` for `test_sanitize_client_error_strips_paths`).

---

## 4. Final Preservation Verification

| Check | Verified State |
| :--- | :--- |
| Git Branch | `feature/synopsis-alignment` |
| Git `HEAD` | `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb` (unchanged) |
| Tag `v1.0.0-academic-demo` | `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb` (unchanged) |
| Pinned RF v2 SHA-256 | `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` |
| SQLite `PRAGMA integrity_check` | `ok` (`backend/db.sqlite3`) |
