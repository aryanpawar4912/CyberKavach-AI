# CyberKavach AI — Investigator Workspace Bug Fix Report

**Project:** CyberKavach AI (`D:\Development\CyberKavachAI`)  
**Scope:** Investigator Workspace & Supporting Backend APIs  
**Model SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (Verified unchanged)

---

## 1. Files Modified / Added

| File | Summary of Change |
|---|---|
| `frontend/src/pages/investigator/InvestigatorOverview.jsx` | Surfaced rejected `Promise.allSettled` API failures via `setError(...)` instead of silently showing `0` |
| `frontend/src/pages/investigator/InvestigationQueue.jsx` | Removed `|| alert.id` correlation fallback; added error/retry state before empty state; clarified Unassigned Queue empty state |
| `frontend/src/pages/SecurityAlerts.jsx` | Read `?severity=` and `?status=` query params on mount for Overview deep-links |
| `backend/alerts/views.py` | Expanded `SecurityAlertViewSet` `search` filter to match `prediction`, `source_ip`, `model_name`, and `#id` |
| `backend/incidents/views.py` | Validated `status` against `Incident.STATUS_CHOICES` and `note` as non-empty string in `IncidentViewSet.update()` |
| `backend/tests/test_investigator_security_and_workspace.py` | Added 5 automated regression & security tests for Investigator role boundaries, queue search, claiming/409 conflict, triage/incident validation, correlation provenance/persistence, SHAP, and profile immutability |

---

## 2. Before / After Behavior

1. **Correlation Modal on Alerts Without `detection_record`:**
   - *Before:* Queried `/api/v1/detection/{alert.id}/correlation-evidence/`, risking display of an unrelated `DetectionRecord`'s correlation evidence.
   - *After:* Requires `alert.detection_record`; otherwise displays an explicit unavailable notice.
2. **Overview Deep-Links to `/investigator/alerts`:**
   - *Before:* Clicking `Critical Alerts` or `Active In Triage` opened an unfiltered alerts list.
   - *After:* Pre-applies `?severity=critical` or `?status=investigating` automatically.
3. **Queue Error Handling & Empty State:**
   - *Before:* API failures rendered `"No Alerts In This Queue"`.
   - *After:* Displays `"Failed to Load Investigation Queue"` with a `Retry` button; Unassigned empty state explains that all active alerts are claimed/assigned.
4. **Incident Status/Note Validation:**
   - *Before:* Arbitrary invalid `status` strings were persisted to SQLite.
   - *After:* Invalid `status` or blank `note` returns `HTTP 400 Bad Request`.
5. **Queue Search:**
   - *Before:* Matched only `prediction`.
   - *After:* Matches `prediction`, `source_ip`, `model_name`, and numeric `#id`.

---

## 3. Automated & Build Verification

- **Django System Check:** `python backend/manage.py check` — `0 issues (0 silenced)` (exit `0`).
- **Migration Consistency:** `python backend/manage.py makemigrations --check --dry-run` — `No changes detected` (exit `0`).
- **Investigator Regression Suite:** `python backend/manage.py test tests.test_investigator_security_and_workspace` — **5 tests in 1.642s, OK** (exit `0`).
- **Full Consolidated Backend Suite:** `python backend/manage.py test detection.tests network.tests machine_learning.tests tests` — **Ran 607 tests in 209.711s, OK** (exit `0`, 0 failures, 0 errors).
- **Frontend ESLint:** `npm --prefix frontend run lint` — `0 errors`, 131 pre-existing warnings (exit `0`).
- **Frontend Production Build:** `npm --prefix frontend run build` — `built in 1.71s` (exit `0`).

---

## 4. Remaining Limitations

- **Native Live Packet Capture (Npcap):** Blocked by Windows Administrator-only driver restriction; not bypassed. Live monitoring displays honest capture status (`running: false` when inactive).
- **In-Memory Correlation Window Buffers:** `ThreatCorrelationEngine` active sliding-window buffers are process-local (with `CorrelationEvidenceRecord` persisted to SQLite for historical retrieval across restarts).
- **CICIDS2017 Historical CSV Semantics:** `Flow Duration` and `Flow IAT` are not absolute wall-clock timestamps; batch CSV detections remain `provisional` simulation evidence rather than verified real-time network telemetry.
