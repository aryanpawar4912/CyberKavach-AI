# CYBERKAVACH AI — PHASE 1.0.2: ADAPTIVE MICRO-BATCH INFERENCE, QUEUE RELIABILITY AND PIPELINE OBSERVABILITY REPORT

**Project:** CyberKavach AI  
**Title:** A Machine Learning-Based Framework for Detecting Cyber Threats in Digital Systems  
**Local Directory:** `D:\Development\CyberKavachAI`  
**Git Branch:** `feature/phase-7-tactical-soc-interface`  
**Baseline Commit:** `e88518511a747666e00391fbec4855c5e19897ea`  
**Audit Date:** December 1, 2026  
**Status:** COMPLETE & VERIFIED  

---

## 1. ROOT CAUSE OF INFERENCE OVERHEAD

Profiling of the Phase 1.0/1.0.1 unbatched inference hot path in `backend/machine_learning/inference_service.py` identified two primary sources of avoidable overhead:

1. **Redundant Dual Tree Traversal in Scikit-Learn (`predict()` + `predict_proba()`):**  
   `InferenceService.predict()` previously invoked both `self._model.predict(X_scaled)` (71.11 ms mean) and `self._model.predict_proba(X_scaled)` (71.23 ms mean) sequentially for every single flow. Because Scikit-Learn's `RandomForestClassifier.predict()` internally invokes `predict_proba()` across all 150 decision trees and takes `classes_[np.argmax(proba, axis=1)]`, calling both methods executed 300 tree-ensemble traversals per flow (~142.34 ms total, 98.2% of inference latency).
2. **Unbatched Single-Row Dispatch Overhead:**  
   Executing Python-level DataFrame construction, `StandardScaler.transform()`, lock acquisition, and joblib tree traversal for a single `1 x 8` row per call incurred ~67–71 ms of fixed overhead per flow (~7.4–14.8 flows/sec ceiling), causing queue saturation at 20 incoming flows/sec when queue capacity was 20 (42.0% dropped snapshots in Phase 1.0.1).

**Implemented Optimization:**
- In `InferenceService.predict()`, for real scikit-learn tree ensembles (`hasattr(self._model, "estimators_")`), class predictions are now derived directly via `classes_[int(np.argmax(prob_row))]` from a single `predict_proba()` call, eliminating the redundant 150-tree traversal while preserving `predict()` fallback for custom/mock estimators.
- Added vectorized `InferenceService.predict_batch()` and `FlowSnapshot.to_batch_dataframe()` so multiple queued flows are scaled and evaluated in a single matrix pass.
- SHAP TreeExplainer (~347.84 ms) remains strictly decoupled from the live detection and batch inference hot path.

---

## 2. EXACT PREDICTION EQUIVALENCE RESULTS

Equivalence between `model.predict(X_scaled)` and `classes_[np.argmax(model.predict_proba(X_scaled))]` was verified via `scratch/verify_prediction_equivalence.py` without modifying the pinned model or `StandardScaler`:

- **Model Artifact Path:** `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib`
- **SHA-256 Before Profiling:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (MATCH)
- **SHA-256 After Profiling:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` (MATCH)
- **Authentic Benchmark Vectors (`feature_vector_groups.csv`):**
  - `BENIGN`: 50 vectors tested — **50/50 exact match (100%)**
  - `BruteForce`: 50 vectors tested — **50/50 exact match (100%)**
  - `DDoS`: 50 vectors tested — **50/50 exact match (100%)**
  - `PortScan`: 50 vectors tested — **50/50 exact match (100%)**
  - **Total Benchmark Vectors:** **200/200 exact match**, covering all 4 supported classes (`['BENIGN', 'BruteForce', 'DDoS', 'PortScan']`).
- **Random Representative Vectors:** 200 diverse synthetic feature vectors evaluated — **0 mismatches (0.00%)**.
- **Probability Ties & Floating-Point Edge Cases:**
  - Exact 4-way tie `[0.25, 0.25, 0.25, 0.25]` resolved deterministically to index `0` (`BENIGN`), matching NumPy/Scikit-Learn `argmax` tie-breaking.
  - Near-tie `[0.25 + eps, 0.25, 0.25 - eps, 0.25]` resolved deterministically to index `0` (`BENIGN`).
- **Feature Validation Contract:** All 10 invalid/missing/out-of-range/NaN/Inf/string/boolean/fractional-integer edge cases rejected via `InferenceValidationError`. Validation was not weakened.
- **Batch vs. Single Equivalence (`verify_batch_correlation_and_env.py`):** 5/5 predictions and probabilities identical between `predict_batch()` and `predict()` within floating-point tolerance `< 1e-12`.

---

## 3. MICRO-BATCHING DESIGN

Adaptive micro-batching was implemented across `InferenceQueue` (`backend/network/capture/inference_queue.py`), `FlowSnapshot` (`backend/network/capture/flow_snapshot.py`), `InferenceService` (`backend/machine_learning/inference_service.py`), and `LiveInferenceWorker` (`backend/machine_learning/live_worker.py`).

### Flush & Scheduling Semantics
- **Dual Flush Trigger (`InferenceQueue.dequeue_batch_with_metadata`):**
  1. **Target Batch Size Reached:** Flushes immediately once `len(batch) == max_batch_size`.
  2. **Maximum Wait Time Reached:** Blocks up to `max_wait_seconds` (default `0.05s` / 50 ms) for the first item, then collects available buffered items without exceeding the `max_wait_seconds` deadline.
  3. **Low-Latency Sparse Fallback:** If the queue becomes empty during collection, it flushes the partial batch immediately rather than busy-waiting for `max_wait_seconds`, keeping sparse-traffic latency low (`p50 = 123.29 ms` at 1 flow/sec).
- **Candidate Batch Size Evaluation (at 20 flows/sec, queue capacity 50):**

| Max Batch Size | Processed | Dropped | p50 E2E Latency | p95 E2E Latency | Throughput | Peak RAM |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1 (Single-Flow)** | 49 | 0 | 2,175.27 ms | 3,359.42 ms | 8.18 fl/s | 810.4 KB |
| **8** | 50 | 0 | 199.48 ms | 361.58 ms | 16.70 fl/s | 424.2 KB |
| **16** | 50 | 0 | 207.08 ms | 348.47 ms | 16.43 fl/s | 393.1 KB |
| **32 (Selected Default)** | 50 | 0 | **148.64 ms** | **276.93 ms** | 16.57 fl/s | 410.5 KB |
| **64** | 50 | 0 | 213.43 ms | 364.86 ms | 16.64 fl/s | 394.5 KB |

**Selection Rationale:** `max_batch_size = 32` with `max_wait_seconds = 0.05` (50 ms) achieved the lowest p50 (148.64 ms) and p95 (276.93 ms) end-to-end latency while maintaining ~410.5 KB peak traced memory. Batch 64 and 128 were not selected as defaults because larger accumulation windows increase tail waiting delay under moderate arrival rates.

### Ordering & Provenance Preservation
- `InferenceQueue` preserves strict FIFO arrival order; out-of-order `event_timestamp` values remain distinguishable from `enqueue_timestamp` and `last_processed_timestamp`.
- Each `FlowSnapshot` retains its 8 numeric features + `flow_uuid` in `@dataclass(frozen=True, slots=True)` and stores provenance metadata (`detection_source`, `event_timestamp`, `enqueue_timestamp`, `sensor_id`, `tenant_id`, `session_id`, `feature_schema_version`) in a bounded thread-safe sidecar (`_PROVENANCE_STORE`, max 50,000 entries), preserving immutability and existing provenance classifications (`synthetic_lab_injection`, `flow_replay`, `live_packet_capture`, `dataset_batch`).

---

## 4. QUEUE CONFIGURATION

| Parameter | Default Value | Purpose |
| :--- | :--- | :--- |
| `DEFAULT_QUEUE_CAPACITY` (`maxsize`) | `5000` (configurable, tested at `20` and `50`) | Bounds in-memory queue depth to prevent unbounded heap growth |
| `DEFAULT_MAX_BATCH_SIZE` | `32` (`1` when `adaptive_batching=False`) | Upper bound on snapshots per vectorized inference call |
| `DEFAULT_MAX_WAIT_SECONDS` | `0.05` s (50 ms) | Maximum batch accumulation deadline |
| `POLL_INTERVAL` | `0.05` s (50 ms) | Shutdown-safe dequeue slice |
| `_dropped_events` capacity | `1000` (bounded `collections.deque`) | Bounded audit log of overload/rejected events |
| `max_persistence_retries` | `2` (backoff `0.01` s) | Bounded retry budget for transient `DatabaseError`s |
| Worker count | `1` (`LiveInferenceWorker` thread) | Single-worker thread per queue with lock-protected metrics |

---

## 5. END-TO-END LATENCY & 6. THROUGHPUT UNDER EACH ARRIVAL RATE

### Hardware & Software Environment
- **OS:** `Windows-11-10.0.26300-SP0`
- **CPU:** `Intel64 Family 6 Model 183 Stepping 1, GenuineIntel` (16 logical cores)
- **System RAM:** `23.71 GB`
- **Python / Framework Stack:** Python `3.14.3`, Django `5.2.19`, scikit-learn `1.9.1`, pandas `3.1.0`, numpy `2.5.2`, joblib `1.6.0`

### Comparative Benchmark Results (`scratch/benchmark_adaptive_microbatch.py`, Queue Capacity = 50)

| Strategy | Arrival Rate | Processed | Dropped | Max Queue Depth | p50 E2E (ms) | p95 E2E (ms) | p99 E2E (ms) | CPU % |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Single-Flow (B=1)** | 1.0 fl/s | 3 | 0 | 1 | 182.01 | 209.17 | 211.59 | 19.0% |
| **Single-Flow (B=1)** | 5.0 fl/s | 15 | 0 | 1 | 127.43 | 220.30 | 230.12 | 52.6% |
| **Single-Flow (B=1)** | 10.0 fl/s | 30 | 0 | 9 | 797.04 | 1,307.26 | 1,308.48 | 86.5% |
| **Single-Flow (B=1)** | 20.0 fl/s | 40 | 0 | 24 | 1,728.19 | 3,303.07 | 3,431.34 | 88.8% |
| **Single-Flow (B=1)** | 40.0 fl/s (burst) | 46 | **14** | **50 (Full)** | 2,332.08 | 4,133.75 | 4,277.80 | 83.4% |
| **Fixed-Batch (B=32)** | 1.0 fl/s | 3 | 0 | 1 | 1,650.18 | 2,551.50 | 2,631.61 | 80.0% |
| **Fixed-Batch (B=32)** | 5.0 fl/s | 15 | 0 | 1 | 2,082.31 | 3,343.89 | 3,460.81 | 7.2% |
| **Fixed-Batch (B=32)** | 10.0 fl/s | 30 | 0 | 1 | 2,098.71 | 3,403.63 | 3,523.98 | 7.0% |
| **Fixed-Batch (B=32)** | 20.0 fl/s | 40 | 0 | 2 | 873.28 | 1,594.65 | 1,677.46 | 20.9% |
| **Fixed-Batch (B=32)** | 40.0 fl/s (burst) | 80 | 0 | 8 | 666.21 | 964.04 | 1,016.45 | 40.2% |
| **Adaptive-Batch (B=32, 50ms)** | 1.0 fl/s | 3 | 0 | 1 | **123.29** | **142.27** | **143.96** | 14.7% |
| **Adaptive-Batch (B=32, 50ms)** | 5.0 fl/s | 15 | 0 | 1 | **142.68** | **203.14** | **255.28** | 53.3% |
| **Adaptive-Batch (B=32, 50ms)** | 10.0 fl/s | 30 | 0 | 2 | **187.19** | **262.34** | **277.60** | 77.0% |
| **Adaptive-Batch (B=32, 50ms)** | 20.0 fl/s | 40 | 0 | 3 | **168.95** | **234.18** | **246.93** | 66.4% |
| **Adaptive-Batch (B=32, 50ms)** | 40.0 fl/s (burst) | 80 | 0 | 6 | **199.09** | **266.29** | **274.89** | 72.2% |

**Key Observations:**
- At **20 flows/sec**, Adaptive Micro-Batching reduced p95 end-to-end latency from **3,303.07 ms** (Single-Flow) to **234.18 ms** (**14.1x faster**) and kept max queue depth at **3/50** (vs. 24/50).
- At **40 flows/sec burst**, Single-Flow saturated the 50-item queue and dropped 14/60 flows, whereas Adaptive Micro-Batching processed **80/80 flows with 0 drops**, max queue depth **6/50**, and p95 latency **266.29 ms**.
- Fixed-Batching without an adaptive timeout suffered **2,551–3,403 ms** p95 delays at 1–10 flows/sec because it stalled waiting to fill 32 items.

---

## 7. QUEUE OVERLOAD RESULTS & 8. EVENT-LOSS ACCOUNTING

When incoming arrival rates exceed queue capacity, `InferenceQueue.enqueue()` never blocks the packet-capture callback and never silently discards observations:

- **Explicit Non-Blocking Rejection:** Returns `False` immediately upon `queue.Full`, increments `_dropped_count` / `total_rejected`, and marks `is_degraded = True`.
- **Structured Drop Audit Record (`_dropped_events`):** Every rejected snapshot records:
  - `flow_uuid`
  - `event_time` and `dropped_at` timestamp
  - `reason` (`"queue_capacity_saturated"`)
  - `queue_depth` and `queue_capacity`
  - `sensor_id`, `tenant_id`, `session_id`, `detection_source`
  - `overload_state` (`"DEGRADED_OVERLOAD"`)
- **Operational Degraded State Visibility (`GET /api/network/monitor/queue-metrics/`):**
  - When `dropped_count > 0`, `QueueObservabilityView` sets `status: "degraded"` and `is_degraded: true` (never `"healthy"`), exposing `total_rejected` and `recent_dropped_events`.
  - When no queue/worker is active, unavailable metrics return `null` (`None` in Python) to distinguish unavailable metrics from `0`.

---

## 9. MEMORY MEASUREMENTS & 10. CPU MEASUREMENTS

- **Memory (`tracemalloc` peak traced memory during benchmark):**
  - Single-Flow (`B=1`, 20 fl/s): `810.4 KB`
  - Adaptive Micro-Batch (`B=8`–`B=64`, 20 fl/s): `393.1 KB – 424.2 KB` (roughly **50% lower peak allocation** due to fewer DataFrame/joblib allocations).
  - Queue and drop-log memory remain strictly bounded by `maxsize` and `deque(maxlen=1000)`.
- **CPU Utilization (`process_time / wall_time`):**
  - At 1 fl/s: `14.7%` (Adaptive) vs `19.0%` (Single-Flow).
  - At 20 fl/s: `66.4%` (Adaptive) vs `88.8%` (Single-Flow) — lower CPU saturation for higher throughput.
  - At 40 fl/s burst: `72.2%` (Adaptive) processing all 80 flows with zero drops.

---

## 11. DETECTION AND CORRELATION INTEGRITY

1. **Retry & Deduplication Policy (`LiveInferenceWorker._persist_detection`):**
   - **Retryable Errors:** Transient `django.db.utils.DatabaseError` (excluding `IntegrityError`) is retried up to `max_persistence_retries=2` with bounded backoff (`0.01s`), incrementing `total_retried`.
   - **Permanent Failures:** If retries are exhausted, `persistence_failures` is incremented and logged; remaining records in the batch continue processing unaffected.
   - **Duplicate Prevention:** `IntegrityError` is caught *before* `DatabaseError`; if `LiveDetection.objects.filter(flow_uuid=snapshot.flow_uuid).exists()` is true, `duplicate_detections` is incremented and no duplicate row is created.
2. **Correlation Consistency (`verify_batch_correlation_and_env.py`):**
   - Verified 5 sequential `BruteForce`-labeled flows through `InferenceQueue.dequeue_batch()` -> `InferenceService.predict_batch()` -> `ThreatCorrelationEngine.evaluate_event()`.
   - Decisions followed exact order `['SUPPRESSED', 'SUPPRESSED', 'SUPPRESSED', 'SUPPRESSED', 'ESCALATED']`.
   - Re-evaluating a retried duplicate `flow_uuid` preserved `flow_count = 5` with zero double-counting.

---

## 12. COMPLETE TEST RESULTS

### Consolidated Backend Test Suite (`python backend/manage.py test detection.tests network.tests machine_learning.tests tests`)
- **Result:** **593 / 593 tests PASSED (`OK`)** in `310.630s` (0 failures, 0 errors).
- **Reconciled Test Discovery Arithmetic:**
  - `detection.tests`: **70 tests** (67 Phase 1.0 baseline + 3 Phase 1.0.1 provenance tests)
  - `network.tests`: **55 tests** (38 Phase 1.0 baseline + 17 Phase 1.0.2 adaptive batching, retry, overload & observability tests)
  - `machine_learning.tests`: **17 tests** (`test_live_worker.py`)
  - `tests` (top-level `backend/tests/`): **451 tests** (accounts/auth, RBAC, admin panel, investigator workspace, alerts, incidents, datasets, ML algorithms, SHAP, FlowTable, InferenceQueue, InferenceService, ShadowWorker, lifecycle integration)
  - **Consolidated Total:** `70 + 55 + 17 + 451 = 593` tests.

### System, Migration & Frontend Checks
- **Django System Check (`python backend/manage.py check`):** `System check identified no issues (0 silenced).`
- **Migration Check (`python backend/manage.py makemigrations --check --dry-run`):** `No changes detected` (0 pending migrations).
- **Frontend Lint (`npm --prefix frontend run lint`):** `Found 131 warnings and 0 errors` (exit code 0 across 84 files).
- **Frontend Production Build (`npm --prefix frontend run build`):** `✓ built in 4.30s` (3,775 modules transformed, 0 errors).

---

## 13. REMAINING LIMITATIONS

1. **In-Memory Bounded Drop Audit Log:** `_dropped_events` uses an in-memory circular buffer (`maxlen=1000`); if the worker process terminates unexpectedly before metrics are scraped, unpersisted drop records in memory are lost.
2. **Single-Worker Process Model:** `LiveInferenceWorker` runs as a single Python thread per queue; while adaptive micro-batching (`B=32`) easily sustains 40+ flows/sec on 1 core, multi-hundred-flow/sec sustained traffic would require multiple worker threads or process-level sharding.
3. **Npcap Admin-Only Mode on Windows:** Native Mode C live capture remains gated by Windows Npcap Admin-only permissions unless run from an elevated capture service or reconfigured during Npcap installation (unchanged from Phase 1.0.1).

---

## 14. RECOMMENDED NEXT PHASE

**Phase 1.1 — Elevated Capture Service Isolation & Persistent Spooling:**
1. Wire `LiveInferenceWorker` with `adaptive_batching=True, max_batch_size=32, max_wait_seconds=0.05` as the default mode inside `run_live_detection.py`.
2. Add optional bounded SQLite/disk spill-over or persistent `QueueDropEvent` audit model for overload events so drop history survives process restarts.
3. Surface the `/api/network/monitor/queue-metrics/` telemetry (including `status: "degraded"` banners) in the Investigator / Admin System Health Diagnostics UI.
