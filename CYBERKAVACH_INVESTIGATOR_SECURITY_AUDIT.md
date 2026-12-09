# CyberKavach AI — Investigator Workspace Security Audit

**Project:** CyberKavach AI (`D:\Development\CyberKavachAI`)  
**Scope:** Investigator Workspace (`/investigator/overview`, `/investigator/queue`, `/investigator/alerts`, `/investigator/incidents`, `/investigator/live-monitoring`, `/investigator/network`, `/investigator/feature-importance`, `/investigator/reports`, `/investigator/profile`) and supporting backend APIs  
**Benchmark Model SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (Verified unchanged)

---

## 1. Executive Summary

A full page-by-page, API, concurrency, correlation-provenance, and security audit of the Investigator Workspace identified **1 High-severity** evidence-integrity bug, **4 Medium-severity** workflow/validation/error-handling bugs, and **1 Low/Medium-severity** search-coverage gap. All verified issues were fixed and retested with zero remaining Critical or High vulnerabilities.

---

## 2. Security & Integrity Findings

### Finding INV-SEC-01 (High): Incorrect Correlation Evidence ID Fallback
- **Affected File:** `frontend/src/pages/investigator/InvestigationQueue.jsx` (`handleViewCorrelation`)
- **Root Cause:** `const detId = alert.detection_record || alert.id;` fell back to `alert.id` when `alert.detection_record` was `null`, querying `/api/v1/detection/{alert.id}/correlation-evidence/` and attaching correlation evidence from an unrelated `DetectionRecord` whose primary key matched `alert.id`.
- **Evidence:** Code inspection of `InvestigationQueue.jsx` line 50.
- **Fix:** Removed the `|| alert.id` fallback; when `alert.detection_record` is absent, the modal displays an explicit unavailable message instead of querying another record.
- **Retest Outcome:** Verified in live Chrome (`correlation_modal_ok: true`).

### Finding INV-SEC-02 (Medium): Unvalidated Incident Status & Blank Note Mutations
- **Affected File:** `backend/incidents/views.py` (`IncidentViewSet.update`)
- **Root Cause:** `incident.status = new_status` accepted any arbitrary string without validating against `Incident.STATUS_CHOICES`, and `new_note` was appended without validating non-empty string input.
- **Evidence:** Code inspection of `backend/incidents/views.py` lines 29–43.
- **Fix:** Added explicit validation against `dict(Incident.STATUS_CHOICES)` (returning `HTTP 400`) and non-empty stripped string validation for `note`.
- **Retest Outcome:** Verified by `test_triage_transitions_and_incident_validation` (`OK`).

### Finding INV-SEC-03 (Medium): Silent API Failure Masking on Investigator Overview
- **Affected File:** `frontend/src/pages/investigator/InvestigatorOverview.jsx` (`loadOverviewData`)
- **Root Cause:** `Promise.allSettled([...])` discarded rejected promises without calling `setError(...)`, causing KPI cards to display `0` silently on backend/network failure.
- **Fix:** Inspected all 5 settled promises and surfaced a clear error banner listing any failed endpoints.
- **Retest Outcome:** Verified in production build and live Chrome (`overview_ok: true`).

### Finding INV-SEC-04 (Medium): Misleading Empty Queue State on API Failure
- **Affected File:** `frontend/src/pages/investigator/InvestigationQueue.jsx`
- **Root Cause:** When `error` was non-empty and `alerts.length === 0`, the table rendered `"No Alerts In This Queue"` instead of an error/retry state.
- **Fix:** Added a dedicated error state with a `Retry` button before the empty-queue branch, and clarified the Unassigned Queue empty state (`"No Unassigned Alerts Remaining"`).
- **Retest Outcome:** Verified in live Chrome (`queue_unassigned_ok: true`).

### Finding INV-SEC-05 (Medium): Broken Overview Deep-Links (`?severity=...` / `?status=...`)
- **Affected File:** `frontend/src/pages/SecurityAlerts.jsx`
- **Root Cause:** `InvestigatorOverview.jsx` linked to `/investigator/alerts?status=investigating` and `/investigator/alerts?severity=critical`, but `SecurityAlerts.jsx` only read `?selected=` and ignored `?severity=` and `?status=`.
- **Fix:** Initialized `severity` and `status` state from validated `URLSearchParams` on mount.
- **Retest Outcome:** Verified in live Chrome (`/investigator/alerts?severity=critical`, `alerts_deeplink_ok: true`).

### Finding INV-SEC-06 (Low): Narrow Alert Search Filter
- **Affected File:** `backend/alerts/views.py` (`SecurityAlertViewSet.get_queryset`)
- **Root Cause:** `search` only checked `prediction__icontains`, ignoring `source_ip`, `model_name`, and numeric alert IDs.
- **Fix:** Expanded `search` to match `prediction`, `source_ip`, `model_name`, and numeric `#id`.
- **Retest Outcome:** Verified by `test_queue_search_supports_prediction_ip_and_id` (`OK`).

---

## 3. Verified Security Controls (Preserved)

- **Role Boundaries (`accounts/permissions.py`):**
  - `IsInvestigatorOrReadOnlyAdministrator` enforces full access for `investigator`, read-only (`GET`/`HEAD`/`OPTIONS`) for `administrator`, and `403` for `standard_user` on alerts, incidents, network topology, and monitor status.
  - `IsInvestigatorOnly` restricts monitor start/stop to `investigator`.
  - Verified by `test_cross_role_access_boundaries` (`OK`).
- **Alert Assignment & Concurrency (`backend/alerts/views.py`):**
  - `claim_alert`, `assign_alert`, `triage_alert`, and `add_notes` wrap mutations in `transaction.atomic()` with `select_for_update()`.
  - Duplicate self-claim returns `200`; cross-investigator claim returns `409 Conflict` without overwriting ownership.
  - `AlertAssignRequestSerializer` validates `assigned_to_id` against `get_analyst_eligibility_filter()`.
  - `DELETE` and full `PUT` on `SecurityAlert` and `DELETE` on `Incident` return `405 Method Not Allowed`.
- **Temporal Correlation & Provenance (`backend/detection/views.py`, `threat_correlation.py`):**
  - Configured rule verified from runtime: `rule_version='v1.0-5in60s'`, `window_seconds=60.0`, `min_flow_count=5`, `mode='simulation'`, `target_classes={'BruteForce'}`.
  - Preserves `dataset_batch`, `flow_replay`, `synthetic_lab_injection`, `test_fixture`, `live_packet_capture`, and `unverified_telemetry` distinctions; synthetic and batch records remain `provisional` / `unverified` and are never promoted to `verified` solely for having IP addresses.
  - Persists `CorrelationEvidenceRecord` to SQLite (`persisted_in_database`).
- **SHAP Integration & Profile Immutability:**
  - `DetectionExplainabilityView` resolves exact `TrainedModel` or `PINNED_MODEL_SHA256` artifact without fabrication.
  - `PATCH /api/v1/auth/me/` returns `405 Method Not Allowed`; Investigators cannot self-escalate roles.
