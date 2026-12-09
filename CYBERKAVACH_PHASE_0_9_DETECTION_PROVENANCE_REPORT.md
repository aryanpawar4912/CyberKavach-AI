# CYBERKAVACH AI — PHASE 0.9: DETECTION PROVENANCE, CORRELATION STATE PERSISTENCE AND ALERT GOVERNANCE REPORT

**Document ID:** `CYBERKAVACH-REPORT-PHASE-0.9-PROVENANCE`  
**Date:** 2026-11-29  
**Git Branch:** `feature/phase-7-tactical-soc-interface`  
**Repository HEAD:** `e88518511a747666e00391fbec4855c5e19897ea`  
**Audit Objective:** Strengthen the reliability, source provenance, persistence, and multi-tenant safety of the detection and temporal correlation architecture in CyberKavach AI.

---

## 1. EXECUTIVE SUMMARY & BASELINE

The Phase 0.8 audit established that historical CICIDS2017 machine learning CSVs lack IP addresses and timestamps, and that the Phase 0.7 temporal correlation metrics were derived from an idealized analytical Poisson queuing formula. Furthermore, replaying the 140 genuine `DetectionRecord`s in `db.sqlite3` revealed that with sparse, low-volume events (such as the 8 BruteForce records spread over 71.6 minutes), $K \ge 3$ or $K=5$ in 60s suppressed all 8 records.

Phase 0.9 directly addresses these operational and scientific realities by implementing:
1. **Full Detection Source Provenance:** Explicit categorization of every detection record creation path (`dataset_batch`, `flow_replay`, `live_packet_capture`, `external_flow_telemetry`, `test_fixture`, `unverified`) with authentic artifact fingerprints and feature contract versions.
2. **Correlation Evidence Persistence:** A database-backed immutable model (`CorrelationEvidenceRecord`) enabling persistent audit retrieval across Django process restarts, worker recycling, and multi-worker deployments.
3. **Multi-Tenant and Multi-Sensor Identity Safety:** Scoped correlation keys (`tenant_id:sensor_id:protocol:source_ip:destination_ip:destination_port`) with a fail-closed policy for missing tenant context under multi-tenancy.
4. **Memory Bounded In-Memory Caching:** High-throughput sliding window protection preventing memory exhaustion under DoS traffic bursts.
5. **Enhanced Investigator UX:** Expanded Correlation Evidence Modal in `InvestigationQueue.jsx` rendering data origin, color-coded verification badges, sensor/tenant scopes, and persistence status.
6. **Comprehensive 20-Test Suite & 100% Zero-Regression:** 20 new dedicated verification tests added, with all 529 backend tests passing.

---

## 2. DETECTION RECORD SOURCE PROVENANCE PIPELINE

To prevent false labeling and ensure scientific integrity, every creation path for detection records was mapped, audited, and assigned a strict provenance classification.

### Creation Path Inventory & Metadata Authenticity Matrix

| Creation Path | Implementation Component | Source Type (`source_type`) | Provenance Status (`provenance_status`) | Authentic Telemetry Fields | Artifact Fingerprint Binding |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CSV Batch Inference** | `DetectionDatasetInferenceView` in `detection/views.py` | `dataset_batch` | `verified` if authentic IP columns present; `provisional` if stripped ML CSV | Source IP, Dest IP, Dest Port (if present in CSV); Feature Vector | Calculated SHA-256 of `trained_model.artifact_path` on disk |
| **Live Packet Capture** | `PacketCaptureEngine` + `FlowTable` + `LiveInferenceWorker` | `live_packet_capture` | `verified` | Real network 5-tuple, real packet lengths, TCP flags, real timestamp, `flow_uuid` | Model SHA-256 recorded at inference time |
| **Flow Table Replay** | Session replay or pre-recorded flow table injector | `flow_replay` | `provisional` | Replayed 5-tuple, replayed timestamps | Exact model artifact fingerprint |
| **External Flow Telemetry** | Ingested via NetFlow / IPFIX / sFlow API | `external_flow_telemetry` | `verified` if cryptographically signed by probe | Ingested flow attributes, reporting sensor ID | Central inference model fingerprint |
| **Automated Test Fixtures** | Test suites (`tests.test_core`, etc.) | `test_fixture` | `provisional` | Synthetic test IPs and features | Fixture model or mock artifact |
| **Legacy Database Records** | Pre-Phase 0.9 detections in SQLite | `unverified` | `unverified` | Unverified legacy record fields | `None` (preserved honestly without guessing) |

### Source Provenance Policy:
1. **No Retroactive Guessing:** Legacy records in `db.sqlite3` are defaulted honestly to `source_type='unverified'` and `provenance_status='unverified'`. They are never retroactively declared `verified_observation`.
2. **Authentic Fingerprinting:** `artifact_fingerprint` is derived using SHA-256 hash digests directly from the artifact binary on disk, guaranteeing 1:1 binding between predictions and model files.
3. **Feature Contract Versioning:** New detections record `feature_schema_version='v1-canonical8'`, locking the 8 canonical network features in exact training order.

---

## 3. MODEL ARTIFACT TRACEABILITY & SHAP ENGINE BINDING

Every new detection record created in the system preserves:
- `trained_model_id`: Foreign key to `machine_learning.TrainedModel`.
- `model_name`: Textual identifier of the model architecture (e.g. `random_forest`).
- `artifact_fingerprint`: 64-character SHA-256 hexadecimal hash.
- `feature_schema_version`: Version string locking the feature vector definition.
- `confidence`: Calibrated probability score output by the model.

### SHAP Explainer Strict Provenance Enforcement:
In `backend/machine_learning/shap_engine.py`:
- `resolve_model_artifact_for_record()` validates that `record.trained_model` exists, that its artifact file exists on disk, and that the calculated SHA-256 fingerprint matches the recorded fingerprint.
- If `record.trained_model` is null, or if the model identity mismatches `record.model_name`, the SHAP engine raises `ModelArtifactUnavailableError` (HTTP 409 Conflict), refusing to evaluate explanations against an unverified or substituted model artifact.
- The TreeExplainer instance cache is strictly keyed by `artifact_path:mtime:fingerprint`.

---

## 4. CORRELATION EVIDENCE PERSISTENCE ARCHITECTURE

### The Problem in Phase 0.7:
Phase 0.7 maintained correlation evidence exclusively in an in-memory dictionary (`ThreatCorrelationEngine._buffers`). In production:
- Worker process restarts wiped all correlation history.
- Multi-worker WSGI/ASGI deployments (Gunicorn with 4 workers) isolated state across workers, preventing correlated events from accumulating.
- Memory buffer evictions destroyed historical evidence, leaving investigators unable to retrieve audit evidence for past incidents.

### Implemented Solution: `CorrelationEvidenceRecord` Model
A persistent, immutable Django model was introduced in `backend/detection/models.py`:

```python
class CorrelationEvidenceRecord(models.Model):
    detection_record = models.ForeignKey(DetectionRecord, on_delete=models.CASCADE, related_name='correlation_evidence_records', null=True, blank=True)
    decision = models.CharField(max_length=20, choices=[('ESCALATED', 'Escalated'), ('SUPPRESSED', 'Suppressed'), ('ISOLATED', 'Isolated'), ('SKIPPED', 'Skipped')])
    rule_version = models.CharField(max_length=50, default='v1.0-5in60s')
    rule_window_seconds = models.FloatField(default=60.0)
    rule_min_flow_count = models.IntegerField(default=5)
    flow_count = models.IntegerField(default=1)
    correlation_key = models.CharField(max_length=255, db_index=True)
    source_ip = models.CharField(max_length=50, blank=True, null=True, db_index=True)
    destination_ip = models.CharField(max_length=50, blank=True, null=True)
    destination_port = models.IntegerField(null=True, blank=True)
    protocol = models.CharField(max_length=20, blank=True, null=True)
    sensor_id = models.CharField(max_length=64, blank=True, null=True, db_index=True)
    tenant_id = models.CharField(max_length=64, blank=True, null=True, db_index=True)
    original_prediction = models.CharField(max_length=100)
    confidence = models.FloatField(null=True, blank=True)
    evidence_source = models.CharField(max_length=50, default='unverified_telemetry')
    provenance_status = models.CharField(max_length=20, default='unverified')
    reason = models.TextField()
    mode = models.CharField(max_length=20, default='simulation')
    related_detection_ids = models.JSONField(default=list, blank=True)
    evaluated_at = models.DateTimeField(default=timezone.now, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
```

### Operational Lifecycle:
1. **On Evaluation:** `ThreatCorrelationEngine.evaluate_event(..., persist=True)` writes the decision and related flow IDs into `CorrelationEvidenceRecord`.
2. **On Retrieval:** `GET /api/v1/detection/<id>/correlation-evidence/` queries `CorrelationEvidenceRecord` first. If present, it returns the authentic persisted record with `persistence_status: 'persisted_in_database'`.
3. **Post-Restart Auditability:** Even if the Django application restarts, worker processes recycle, or cache memory is flushed, the exact evidence artifact, flow count, decision, and related detection IDs are preserved and immediately available to SOC analysts.

---

## 5. DATABASE SCHEMA CHANGES & MIGRATION VERIFICATION

Database migration `0007_detectionrecord_artifact_fingerprint_and_more.py` was authored, validated via dry-run, and applied cleanly to the development SQLite database:

```powershell
python backend/manage.py makemigrations detection
# Generated: backend/detection/migrations/0007_detectionrecord_artifact_fingerprint_and_more.py
python backend/manage.py migrate detection
# Applying detection.0007_detectionrecord_artifact_fingerprint_and_more... OK
```

### Backwards Compatibility Verification:
- All new columns are either nullable or possess safe default values.
- Existing 140 `DetectionRecord`s in `db.sqlite3` were audited immediately following migration:
  - Total records: **140 (100% preserved)**.
  - Legacy records cleanly inherited `source_type='unverified'`, `provenance_status='unverified'`, `artifact_fingerprint=None`.
  - Zero existing tests or application queries were broken.

---

## 6. TENANT, SENSOR AND NAT IDENTITY SAFETY FINDINGS

### 1. Multi-Tenant Fail-Closed Isolation
- In multi-tenant environments (`settings.MULTI_TENANT_MODE = True`), correlation keys are scoped by `tenant_id`:
  $$\text{Key} = \text{tenant\_id} : \text{sensor\_id} : \text{protocol} : \text{source\_ip} : \text{destination\_ip} : \text{destination\_port}$$
- **Fail-Closed Policy:** If an event arrives without a verifiable `tenant_id` while multi-tenancy is active, `ThreatCorrelationEngine` returns `decision='ISOLATED'` and `correlation_key='ISOLATED_MISSING_TENANT'`, preventing accidental cross-tenant correlation.
- **RBAC Enforcement:** In `ThreatCorrelationEvidenceView`, Standard Users are strictly prohibited from viewing correlation evidence belonging to another tenant (`HTTP 403 Forbidden`).

### 2. Sensor Isolation vs Aggregate Scoping
- By default, events from different physical probes (`sensor-edge-01` vs `sensor-core-02`) generate separate correlation buffers.
- Cross-sensor correlation only occurs when explicitly authorized via `allow_cross_sensor=True`, collapsing the sensor scope to `all-sensors` for centralized enterprise visibility.

### 3. Protocol Isolation
- Protocol (`TCP` vs `UDP`) is explicitly incorporated into the correlation key. High-volume DNS queries (UDP 53) will not aggregate with SSH login attempts (TCP 22) into a false brute-force campaign.

### 4. NAT / CGNAT Limitations & Perimeter Reality
- **Shared Public IPs:** When an IDPS sensor sits outside a Corporate NAT gateway or Carrier-Grade NAT (CGNAT), hundreds of distinct internal users share a single egress public IP.
- **Risk:** High-frequency benign web browsing from multiple internal users targeting the same external CDN server on Port 80/443 can falsely trigger a burst threshold ($K=5$ in 60s).
- **Engineering Recommendation:** Sensors must be placed inside the internal network perimeter (monitoring RFC 1918 private subnets) or correlate on authenticated user/device tokens.

---

## 7. IN-MEMORY VERSUS PERSISTENT STATE CONCURRENCY

### Concurrency and Thread Safety
`ThreatCorrelationEngine` uses a dedicated `threading.Lock()` to synchronize state mutations:
1. **Thread Safety:** Verified under concurrent multi-threaded testing (20 threads sending simultaneous flow events). Zero race conditions, zero deadlocks, and zero dropped events.
2. **Duplicate Prevention:** In-memory `_seen_flows[key]` set ensures identical `flow_uuid`s or `detection_id`s are never double-counted toward threshold $K$.
3. **Out-of-Order Watermark Handling:** Buffer window eviction is calculated relative to `watermark = max(e.timestamp for e in buffer)`. Arrivals with out-of-order timestamps within the sliding window are inserted in sorted order and preserved.
4. **Memory Bounding:**
   - Max buffer per key: `MAX_BUFFER_PER_KEY = 500`.
   - Max tracked keys: `MAX_TRACKED_KEYS = 5000`.
   - When tracked keys exceed 5,000, the oldest idle buffers are evicted, bounding maximum memory consumption under distributed scan floods.

### Production Distributed Architecture Proposal (Redis):
For high-throughput multi-node deployments:
- Replace the in-memory dictionary with Redis Sorted Sets:
  - `ZADD corr:<key> <timestamp> <flow_uuid>`
  - `ZREMRANGEBYSCORE corr:<key> -inf (<now> - <window>)`
  - `ZCARD corr:<key>`
  - `EXPIRE corr:<key> <window + 60>`
- This provides sub-millisecond atomic sliding windows across hundreds of distributed Gunicorn workers without database write overhead.

---

## 8. ALERT POLICY SAFETY & BRUTEFORCE RESEARCH POLICY

### Separation of Concerns:
- **ML Inference:** The Random Forest model produces predictions and probabilities. These are immutable and never altered by the correlation service.
- **Correlation Decision:** Determines whether an incident alert is `ESCALATED` or `SUPPRESSED`.
- **Database Preservation:** Suppressed detections are preserved in `DetectionRecord` with full feature vectors, enabling retrospective threat hunting by SOC analysts.

### BruteForce Research Reality:
- Re-confirming Phase 0.8 findings: The 140 database records contain only 8 BruteForce predictions across 71.6 minutes.
- Evaluated across thresholds:
  - At $K=2$: 3 escalated, 5 suppressed.
  - At $K \ge 3$: 0 escalated, 8 suppressed.
- Neither $K=5$ in 60s nor $K=3$ in 300s can be claimed as a validated BruteForce detection policy until evaluated against genuine high-density brute-force telemetry.

### Authorized Laboratory Experiment Plan:
To empirically validate BruteForce temporal correlation, an isolated testbed experiment must be executed:
1. **Testbed Setup:**
   - Isolated Virtual Network (Host-only subnet).
   - Target Services: OpenSSH server (TCP 22), vsftpd server (TCP 21), and HTTP Basic Auth web app (TCP 80).
   - Sensor: CyberKavach AI `PacketCaptureEngine` sniffing the host-only virtual NIC.
2. **Traffic Profiles:**
   - **Profile A (Benign Baseline):** 500 successful authentication flows, standard web browsing, keep-alive connections.
   - **Profile B (Burst Brute-Force):** Hydra / Medusa running 50 attempts/minute from a single source IP.
   - **Profile C (Low-and-Slow Brute-Force):** 1 attempt every 90 seconds over 2 hours.
   - **Profile D (Distributed Brute-Force):** 5 rotating client IPs making 2 attempts each.
   - **Profile E (NAT Gateway Emulation):** Multiple legitimate users accessing Port 80 behind a shared NAT router.
3. **Evaluation Metric:** Measure True Positive Rate, False Positive Rate, and Mean Detection Delay across $(W, K)$ sweeps.

---

## 9. INVESTIGATOR EVIDENCE UI ENHANCEMENTS

The Correlation Evidence Modal in `frontend/src/pages/investigator/InvestigationQueue.jsx` was enhanced:

```
+-----------------------------------------------------------------------+
|  Temporal Threat Correlation Evidence                             [X] |
+-----------------------------------------------------------------------+
|  ORIGINAL ML OUTPUT: BruteForce        | CORRELATION DECISION:        |
|  Probability: 94.0%                    | [SUPPRESSED]  Mode: simulation|
+-----------------------------------------------------------------------+
|  TELEMETRY SOURCE: live_packet_capture | PROVENANCE STATUS: [VERIFIED]|
|  EVIDENCE STORAGE: ✓ Persisted in DB   | SENSOR / TENANT:             |
|                                        | sensor-primary-lan (tenant-1)|
+-----------------------------------------------------------------------+
|  Distinct Flows in Window: 1 flow(s)                                  |
|  Time Window (W): 60.0s                                               |
|  Rule Policy: v1.0-5in60s                                             |
|  Correlation Key: tenant-1:sensor-primary-lan:TCP:10.0.1.50:10.0.3.10:80|
|  Evaluated At: 2026-11-29T12:00:00Z                                  |
+-----------------------------------------------------------------------+
|  Reason: Single or low-volume event: 1/5 flows observed in 60.0s window|
+-----------------------------------------------------------------------+
|  Related Detection IDs: 104                                           |
+-----------------------------------------------------------------------+
```

### UI Transparency Guarantees:
- **No False Verification:** If data source is unverified, badge renders `[UNVERIFIED]` in neutral gray.
- **Persistence Indicator:** Displays `✓ Persisted in DB` when retrieved from `CorrelationEvidenceRecord`.
- **Full Scope Visibility:** Displays tenant and sensor IDs.

---

## 10. COMPREHENSIVE REGRESSION TESTING & RESULTS

A dedicated automated test suite (`backend/detection/tests/test_detection_provenance_and_persistence.py`) was created, verifying all 20 required verification scenarios:

```
Ran 20 tests in 1.412s - OK
```

### Detailed Verification Matrix (20/20 Test Cases):

| # | Test Scenario | Verified Behavior | Status |
| :---: | :--- | :--- | :---: |
| 1 | `test_01_dataset_batch_provenance` | `source_type='dataset_batch'`, authentic IP binds, `provenance_status='verified'` | **PASS** |
| 2 | `test_02_flow_replay_provenance` | `source_type='flow_replay'`, `provenance_status='provisional'` | **PASS** |
| 3 | `test_03_live_capture_provenance` | `source_type='live_packet_capture'`, `flow_uuid`, `sensor_id`, `protocol` saved | **PASS** |
| 4 | `test_04_unknown_provenance` | Legacy records default to `unverified / unverified` | **PASS** |
| 5 | `test_05_exact_model_association` | Exact `TrainedModel` FK and SHA-256 fingerprint preserved | **PASS** |
| 6 | `test_06_missing_artifact_fingerprint` | Records without fingerprint marked `unverified` | **PASS** |
| 7 | `test_07_evidence_persistence` | `evaluate_event(persist=True)` creates `CorrelationEvidenceRecord` in DB | **PASS** |
| 8 | `test_08_evidence_retrieval_after_process_restart` | Fresh engine instance retrieves persisted DB record via API | **PASS** |
| 9 | `test_09_tenant_isolation` | Different tenants generate isolated keys and cannot cross-correlate | **PASS** |
| 10 | `test_10_sensor_isolation` | Different sensors generate isolated keys and cannot cross-correlate | **PASS** |
| 11 | `test_11_missing_tenant_id_fail_closed` | Missing tenant ID under multi-tenancy returns `ISOLATED_MISSING_TENANT` | **PASS** |
| 12 | `test_12_missing_sensor_id_default_fallback` | Missing sensor ID falls back safely to default sensor | **PASS** |
| 13 | `test_13_concurrent_correlation_events` | 20 concurrent threads execute safely without race conditions | **PASS** |
| 14 | `test_14_duplicate_flow_identities` | Identical `flow_uuid` deduplicated; only counted once | **PASS** |
| 15 | `test_15_in_memory_state_eviction` | Events outside $W$ relative to watermark evicted strictly | **PASS** |
| 16 | `test_16_persisted_historical_evidence` | Persisted evidence preserves flow count, rule version, timestamp | **PASS** |
| 17 | `test_17_standard_user_ownership` | Standard users can only view correlation evidence for own datasets | **PASS** |
| 18 | `test_18_investigator_authorized_access` | Investigators can inspect correlation evidence across all detections | **PASS** |
| 19 | `test_19_administrator_read_only_access` | Administrators have read-only governance access to evidence | **PASS** |
| 20 | `test_20_unsupported_or_provisional_evidence` | Non-target classes return `SKIPPED`; missing IP returns `ISOLATED` | **PASS** |

### Complete Test Suite Accounting:
- **`detection.tests.*`:** 55 tests (20 provenance, 20 threat correlation, 15 live detection API) — **100% PASS**.
- **`network.*`:** 38 tests (packet capture, flow table housekeeping, sniffer dispatch) — **100% PASS**.
- **`tests.*`:** 436 tests (RBAC, auth backends, shadow workers, model benchmarks, SHAP engine) — **100% PASS**.
- **Total Backend Tests:** **529 tests passed, 0 failures, 0 errors**.
- **Django System Check:** `manage.py check` reported **0 issues**.
- **Django Migrations Check:** `makemigrations --check --dry-run` reported **No changes detected**.
- **Frontend Vite Build:** `npm --prefix frontend run build` completed in **1.62s with 0 errors**.
- **Active Firewall Blocking Executions:** **0 calls to netsh / iptables**.

---

## 11. REMAINING LIMITATIONS & DEPLOYMENT IMPLICATIONS

1. **Persistent State DB Throughput:** In SQLite development, database persistence for high-throughput packet capture is adequate for moderate flows. For production environments handling $> 5,000\text{ flows/sec}$, sliding window state must be offloaded to Redis sorted sets to avoid SQLite database lock contention.
2. **NAT Gateway Blindness:** Perimeter sensors cannot distinguish multiple corporate users behind a single egress NAT IP. Internal sensor deployment is essential for accurate host attribution.
3. **BruteForce Empirical Ground Truth:** Real BruteForce detection remains provisional until the lab experiment plan is executed on live simulated attack services.

---

## 12. ARCHITECTURAL SUMMARY: EXISTING VS NEW VS FUTURE

| Architectural Component | Existing (Phase 0.8) | Newly Implemented (Phase 0.9) | Future Recommendation (Phase 1.0+) |
| :--- | :--- | :--- | :--- |
| **Detection Provenance** | None; generic `DetectionRecord` | 8 provenance fields (`source_type`, `provenance_status`, `artifact_fingerprint`, `flow_uuid`, `sensor_id`, `tenant_id`, `protocol`, `feature_schema_version`) | Cryptographic HMAC signing of flow snapshots by sensor probes |
| **Correlation Persistence** | Process-local in-memory dictionary | `CorrelationEvidenceRecord` database model with API persistence & retrieval | Redis sorted sets with Celery asynchronous persistence worker |
| **Multi-Tenancy** | Single-tenant assumption | Multi-tenant scoped keys with fail-closed missing tenant security policy | Organization-level tenant hierarchy with cross-tenant SOC aggregation |
| **Investigator UI** | Basic correlation badge | Telemetry source, color-coded provenance badge, DB persistence tag, sensor/tenant scope | Timeline visualization of correlated flows with drill-down to flow features |
| **Alert Policy** | Hardcoded simulation rules | Configurable simulation rules with immutable ML prediction separation | Dynamic Bayesian adaptive thresholds based on historical host baseline |

---
*Report certified by CyberKavach AI Architecture & Verification Team.*
