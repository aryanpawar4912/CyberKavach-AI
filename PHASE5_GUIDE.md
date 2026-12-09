# CyberKavach AI — Phase 5 Architecture, Operations & Verification Guide

**Repository:** `D:\Development\CyberKavachAI`  
**Branch:** `feature/phase-5-validated-live-detection`  
**Status:** Phase 5.1–5.4.4 Implemented & Verified (Safe Defaults Enforced)

---

## 1. Phase 5 Overview and Objectives

Phase 5 introduces a validated, non-blocking, fail-safe machine learning detection pipeline on top of CyberKavach AI's Phase 4 zero-payload packet capture and flow-aggregation layer.

Key objectives:
1. **Leak-Free Model Evaluation & Pinning (Phase 5.1–5.2):** Evaluate the CICIDS2017 dataset using group-stratified splits to eliminate feature-vector leakage, and produce a SHA-256-pinned Random Forest v2 benchmark bundle (`random_forest_v2_validated_bb006b727697.joblib`).
2. **Contract-Validated Inference Service (Phase 5.3.2):** Load the pinned model lazily with cryptographic SHA-256 verification, strict 8-feature schema validation, and immutable `PredictionResult` outputs.
3. **Bounded Ingestion & Shadow Mode (Phase 5.3.3–5.3.5):** Decouple flow finalization from inference via thread-safe bounded `InferenceQueue`s and run a read-only `ShadowInferenceWorker` that records metrics without writing alerts or DB records.
4. **Live Detection Persistence & Orchestration (Phase 5.4.1–5.4.4):** Add `LiveDetection` persistence (`detection` migrations `0004`–`0006`), `LiveInferenceWorker`, the `run_live_detection` Django management command, bounded/retryable shutdown lifecycle guarantees, and controlled synthetic E2E integration tests.

---

## 2. Architecture and Component Responsibilities

```text
Scapy AsyncSniffer (PacketCaptureEngine)
        │  _packet_callback() [strips Raw layer, zero payload]
        ▼
    FlowTable (thread-safe 5-tuple aggregation + FlowRecord.flow_uuid)
        │  reap_expired_flows() / finalize_flow() / finalize_all_flows()
        ▼
FeatureExtractor  ──►  FlowSnapshot (frozen dataclass, validated 8 features + flow_uuid)
        │
        ├──► inference_queue (Shadow InferenceQueue) ──► ShadowInferenceWorker ──► ShadowWorkerMetrics (in-memory only)
        │
        └──► live_queue (Live InferenceQueue)        ──► LiveInferenceWorker   ──► LiveDetection (Django ORM, non-BENIGN)
                                                                ▲
                                                                │
                                                  InferenceService.get_instance()
```

| Component | Module | Responsibility |
| :--- | :--- | :--- |
| `PacketCaptureEngine` | `backend/network/capture/packet_capture.py` | Wraps Scapy `AsyncSniffer`, enforces `Raw` payload stripping, manages capture + housekeeping shutdown lifecycle. |
| `FlowTable`, `FlowRecord` | `backend/network/capture/flow_table.py` | Aggregates bidirectional flows by canonical 5-tuple, assigns `flow_uuid`, runs housekeeping reaping, detaches & dispatches snapshots. |
| `FeatureExtractor` | `backend/network/capture/feature_extractor.py` | Computes the 8 canonical CICIDS2017 features (`BENCHMARK_8_FEATURES`). |
| `FlowSnapshot` | `backend/network/capture/flow_snapshot.py` | Immutable (`frozen=True, slots=True`) validated feature container carrying `flow_uuid`. |
| `InferenceQueue` | `backend/network/capture/inference_queue.py` | Bounded (`maxsize=5000` default) non-blocking enqueue, poll-sliced dequeue, drain/discard `close()`. |
| `InferenceService` | `backend/machine_learning/inference_service.py` | Singleton/cached SHA-256-verified model loader, strict input/probability validator, thread-safe `predict()`. |
| `ShadowInferenceWorker` | `backend/machine_learning/shadow_worker.py` | Daemon worker consuming `inference_queue` for metrics/observability only; zero DB or alert side effects. |
| `LiveInferenceWorker` | `backend/machine_learning/live_worker.py` | Non-daemon worker consuming `live_queue`, filtering out `BENIGN`, persisting attacks to `LiveDetection`. |
| `LiveDetection` | `backend/detection/models.py` | Django model storing non-benign detections with DB `CheckConstraint`s and unique `flow_uuid`. |
| `run_live_detection` | `backend/network/management/commands/run_live_detection.py` | CLI orchestrator for migration preflight, service/queue/worker/engine startup, and state-driven shutdown. |

---

## 3. Flow Capture, Feature Extraction, and `FlowSnapshot`

- **Zero-payload capture:** `PacketCaptureEngine._packet_callback()` calculates transport payload length via `FlowTable._calculate_packet_payload_len(packet)`, deletes `packet['Raw']`, and passes the packet to `FlowTable.add_packet(packet)`.
- **Flow detachment:** `FlowTable` copies scalar fields into `_DetachedFlowSource` under `self._lock`, releases the lock, extracts the 8 features via `FeatureExtractor.extract_flow_features(detached)`, and builds `FlowSnapshot.from_copy(feature_dict, flow_uuid=detached.flow_uuid)`.
- **`FlowSnapshot.from_copy()`:** Validates inputs using `InferenceService().validate_features(raw_features)`. `InferenceService.__init__()` only initializes configuration and locks—it does **not** load the `.joblib` model file from disk.
- **`FlowSnapshot.to_dataframe()`:** Produces a 1-row `pandas.DataFrame` with columns ordered strictly as `BENCHMARK_8_FEATURES` (excluding `flow_uuid` from model input).

---

## 4. Independent Inference Queues and Queue Lifecycle

`FlowTable` accepts two independent optional `InferenceQueue` instances: `inference_queue` (shadow) and `live_queue` (live).

- **Fan-out:** `FlowTable._enqueue_snapshot(snapshot)` enqueues the same immutable `FlowSnapshot` instance to both configured queues non-blockingly (`put_nowait`). Failure or saturation in one queue is isolated and does not block or drop the other queue.
- **Type & lifecycle guards:**
  - `enqueue()` raises `QueueItemTypeError` for non-`FlowSnapshot` items and `QueueClosedError` after `close()`.
  - Full queues drop the incoming snapshot, increment `dropped_count`, and return `False` without blocking.
- **Shutdown-safe dequeue:** `dequeue(timeout)` uses 50 ms poll slicing (`POLL_INTERVAL = 0.05`) and returns `None` when `is_closed and empty()`.
- **Closing:** `close(discard_remaining=False)` stops new enqueues while allowing workers to drain buffered items; `close(discard_remaining=True)` clears buffered items immediately.

---

## 5. Machine Learning Evaluation and Validated Random Forest Model

Offline evaluation (`phase5_stage5_2_5_final_test_report.md`) assessed `random_forest_v2_validated_bb006b727697.joblib` against a held-out, group-stratified CICIDS2017 test partition (392,630 raw flows across 291,376 unique feature-vector groups, zero group overlap with train/validation):

- **Observation-Weighted Accuracy:** `99.61%` (Balanced Accuracy: `99.79%`, Macro F1: `94.18%`, Weighted F1: `99.65%`).
- **Attack Detection Rate:** `99.9604%` (`45,454 / 45,472` attack flows detected; `0` cross-attack confusions).
- **Benign False Alarm Rate (FPR):** `0.4338%` (`1,506 / 347,158` benign flows).
- **Legacy baseline preserved:** `backend/trained_models/random_forest_1.joblib` remains untouched.

---

## 6. Model Features, Classes, Checksum, and Metadata

Verified directly against `backend/machine_learning/inference_service.py` and `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib`:

- **Artifact Path:** `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib`
- **Pinned SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7`
- **Bundle Metadata:** `model_name="random_forest"`, `model_version="v2_validated"`, `n_features_in_=8`, containing `RandomForestClassifier` + fitted `StandardScaler`.
- **Expected Classes (`EXPECTED_CLASSES`):** `("BENIGN", "BruteForce", "DDoS", "PortScan")`
- **Canonical 8 Features (`BENCHMARK_8_FEATURES`):**
  1. `Destination Port` (`int`, `[0, 65535]`)
  2. `Flow Duration` (`float`, `>= 0`, microseconds)
  3. `Total Fwd Packets` (`int`, `>= 0`)
  4. `Total Backward Packets` (`int`, `>= 0`)
  5. `Total Length of Fwd Packets` (`float`, `>= 0`, transport payload bytes)
  6. `Flow IAT Mean` (`float`, `>= 0`, microseconds)
  7. `Init Win Bytes Fwd` (`int`, `[-1, 65535]`; `-1` for non-TCP)
  8. `SYN Flag Count` (`int`, `>= 0`; `0` for non-TCP)

---

## 7. Shadow Inference Pipeline

- **Worker:** `ShadowInferenceWorker(queue=..., inference_service=..., poll_interval=0.05, drain_on_shutdown=True)` runs a daemon thread (`ShadowInferenceWorker`).
- **Gating:** `start_if_enabled()` starts only when both `ML_INFERENCE_ENABLED` and `ML_SHADOW_MODE_ENABLED` are `True`.
- **Behavior:** Dequeues `FlowSnapshot`, runs `inference_service.predict(snapshot.to_dataframe())`, updates lock-protected `ShadowWorkerMetrics` (`processed_count`, `failed_count`, `last_latency_ms`, `last_predicted_class`, `current_state`, `is_running`). Never writes alerts or database rows.
- **Shutdown:** `stop(timeout=5.0, drain=None) -> bool` signals `_stop_event`, drains remaining items up to a 2.0 s deadline when `drain=True`, and joins the thread.

---

## 8. Live Inference Pipeline and Database Persistence

- **Worker:** `LiveInferenceWorker(queue: InferenceQueue)` runs a **non-daemon** thread (`daemon=False`) that exits only when `queue.is_closed and queue.empty()`.
- **Processing (`_process_snapshot`):**
  1. Rejects non-`FlowSnapshot` items (`inference_failures += 1`).
  2. Skips items with `flow_uuid is None` (`missing_uuid_skipped += 1`).
  3. Calls `InferenceService.get_instance().predict(snapshot.to_dataframe())`.
  4. Rejects classes outside `{"BruteForce", "DDoS", "PortScan", "BENIGN"}` and missing probability entries.
  5. Skips `"BENIGN"` predictions (`benign_skipped += 1`).
  6. Persists non-benign predictions inside `transaction.atomic()` to `LiveDetection.objects.create(...)`.
  7. Catches `IntegrityError`: checks `LiveDetection.objects.filter(flow_uuid=snapshot.flow_uuid).exists()` to separate `duplicate_detections` from `persistence_failures`.
  8. Calls `django.db.close_old_connections()` in `finally`.

---

## 9. Django Models and Migrations `0004`–`0006`

Defined in `backend/detection/models.py`:

- **`PredictedClass` (`TextChoices`):** `BruteForce`, `DDoS`, `PortScan`.
- **`LiveDetection`:**
  - `flow_uuid`: `UUIDField(unique=True, editable=False)`
  - `predicted_class`: `CharField(max_length=20, choices=PredictedClass.choices)`
  - `predicted_class_probability`: `FloatField(validators=[MinValueValidator(0.0), MaxValueValidator(1.0)])`
  - `model_sha256`: `CharField(max_length=64, validators=[RegexValidator(regex=r'^[0-9a-fA-F]{64}$')])`
  - `detected_at`: `DateTimeField(default=timezone.now)`
  - `latency_ms`: `FloatField(validators=[MinValueValidator(0.0)])`
- **Database Constraints & Migrations:**
  - `detection/migrations/0004_livedetection.py` (depends on `detection.0003_detectionrecord_trained_model`): creates `LiveDetection`.
  - `detection/migrations/0005_alter_livedetection_flow_uuid.py`: alters `flow_uuid` to `UUIDField(editable=False, unique=True)`.
  - `detection/migrations/0006_livedetection_live_detection_probability_range_and_more.py`: adds DB `CheckConstraint`s `live_detection_probability_range` (`[0.0, 1.0]`), `live_detection_latency_non_negative` (`>= 0.0`), and `live_detection_predicted_class_allowed` (`['BruteForce', 'DDoS', 'PortScan']`).

---

## 10. Management Command and Safe Execution Procedure

Command: `python manage.py run_live_detection` (`backend/network/management/commands/run_live_detection.py`)

**CLI Flags:**
- `--interface`: Network interface name/description (default: auto-select).
- `--bpf-filter`: BPF filter string (default: `'ip or ip6'`).
- `--duration`: Run duration in seconds (`0` = run until `KeyboardInterrupt`).
- `--shutdown-timeout`: Bounded join/stop timeout in seconds (default: `5`).

**Execution & Safety Sequence:**
1. Evaluates `shadow_enabled` and `live_enabled` from Django settings.
2. When `live_enabled` is `True`, runs `MigrationExecutor` preflight on `leaf_nodes("detection")` and raises `CommandError` if any migration in the dependency plan is unapplied (does **not** auto-migrate).
3. When either mode is enabled, initializes `InferenceService.get_instance()`.
4. Creates `shadow_queue` / `live_queue` only for enabled modes, constructs `FlowTable`, `PacketCaptureEngine(..., shadow_worker=None)`, starts enabled workers, then starts `engine.start(...)`.
5. On exit (`finally`), executes state-driven shutdown:
   - Calls `engine.stop(shutdown_timeout=shutdown_timeout)`.
   - Inspects `capture_running`, `housekeeping_running`, and `capture_stop_confirmed`.
   - **Only** when `capture_running is False and housekeeping_running is False and capture_confirmed is True` does it call `flow_table.finalize_all_flows()` and `queue.close(discard_remaining=False)`.
   - Always attempts `worker.join(timeout=shutdown_timeout)` on started workers and logs metrics.
   - Emits exactly one final status log (`"Live detection command shutdown complete."` or `"Live detection command shutdown incomplete."`).

**Safe Verification Procedure (no live sniffing, no global ML activation):**
Run unit/integration tests using mocks and synthetic Scapy packets against Django's isolated in-memory test DB (see Section 13). Do **not** run `run_live_detection` on a live interface unless Npcap permissions, migrations, and explicit settings are intentionally prepared.

---

## 11. Configuration Flags and Default Disabled State

In `backend/config/settings.py`:
- `ML_INFERENCE_ENABLED = False` (line 184)
- `ML_SHADOW_MODE_ENABLED = False` (line 185)
- `ML_LIVE_MODE_ENABLED` is not set in `settings.py`; `run_live_detection.py` reads `getattr(settings, "ML_LIVE_MODE_ENABLED", False)`, so it is effectively `False`.

Effective mode gating requires `settings.ML_INFERENCE_ENABLED` **and** the specific mode flag (`ML_SHADOW_MODE_ENABLED` or `ML_LIVE_MODE_ENABLED`) to both be `True`. With default settings, real packet capture and live ML inference remain **disabled**.

---

## 12. Queue Saturation, Error Handling, Shutdown, and Resilience

- **Queue saturation:** `InferenceQueue` drops snapshots non-blockingly when full (`dropped_count` incremented); `FlowTable.finalize_all_flows()` tracks per-queue `success`/`drop`/`failure` deltas and checks the one-hot invariant (`a + b + c == 1`).
- **Exception isolation:** Both `ShadowInferenceWorker` and `LiveInferenceWorker` catch per-snapshot inference/validation/persistence exceptions, increment failure counters, and continue processing subsequent items.
- **Bounded & retryable shutdown:**
  - `PacketCaptureEngine.stop(shutdown_timeout)` uses Scapy `sniffer.stop(join=False)` + `sniffer.join(timeout=shutdown_timeout)` outside `self._lock`.
  - Missing `sniffer.thread`/`sniffer.running` attributes or inspection exceptions fail-safe to `capture_alive = True` and `_capture_stop_confirmed = False`.
  - `FlowTable.stop_housekeeping(timeout)` returns `bool` (`False` if thread remains alive, retaining `_housekeeping_thread`).
  - `PacketCaptureEngine.stop()` combines `flow_table.housekeeping_running` with `hk_stop_confirmed` (`stop_housekeeping(...) is True`) and allows retrying unfinished housekeeping shutdown without re-stopping an already confirmed capture.

---

## 13. Phase 5 Test Suites and Execution Commands

Run from `D:\Development\CyberKavachAI\backend`:

```powershell
python manage.py test tests.test_phase5_full_lifecycle_integration -v 2
python manage.py test tests.test_phase5_dual_queue_integration -v 2
python manage.py test tests.test_phase5_shadow_pipeline_real_model -v 2
python manage.py test tests.test_phase5_live_pipeline_integration -v 2
python manage.py test tests.test_phase5_shadow_pipeline_integration -v 2
python manage.py test tests.test_shadow_worker -v 2
python manage.py test machine_learning.tests.test_live_worker -v 2
python manage.py test tests.test_finalize_all_flows -v 2
python manage.py test tests.test_flow_snapshot -v 2
python manage.py test network.tests.test_run_live_detection -v 2
```

Run from `D:\Development\CyberKavachAI` (repo root) for the two suites that import via `backend.network.*`:

```powershell
$env:PYTHONPATH="D:\Development\CyberKavachAI;D:\Development\CyberKavachAI\backend"
python -m django test backend.tests.test_packet_capture_engine_shutdown backend.tests.test_flow_table_housekeeping --settings=config.settings -v 2
```

---

## 14. Reported 151/151 Test Baseline

The following results were **previously reported** during Phase 5.4.4.5 verification (treat as the previously reported baseline until independently rerun):

| Suite | Previously Reported Passed / Discovered |
| :--- | :---: |
| `tests.test_phase5_full_lifecycle_integration` | `5 / 5` |
| `tests.test_phase5_dual_queue_integration` | `1 / 1` |
| `tests.test_phase5_shadow_pipeline_real_model` | `2 / 2` |
| `tests.test_phase5_live_pipeline_integration` | `2 / 2` |
| `tests.test_phase5_shadow_pipeline_integration` | `7 / 7` |
| `tests.test_shadow_worker` | `15 / 15` |
| `machine_learning.tests.test_live_worker` | `17 / 17` |
| `tests.test_finalize_all_flows` | `19 / 19` |
| `tests.test_flow_snapshot` | `10 / 10` |
| `network.tests.test_run_live_detection` | `38 / 38` |
| `backend.tests.test_packet_capture_engine_shutdown` | `24 / 24` |
| `backend.tests.test_flow_table_housekeeping` | `11 / 11` |
| **Total** | **`151 / 151`** |

---

## 15. Development Database Migration Status and Production Considerations

- **Development DB (`backend/db.sqlite3`):** `detection` migrations `0001`–`0003` are applied; **`0004_livedetection`, `0005_alter_livedetection_flow_uuid`, and `0006_livedetection_live_detection_probability_range_and_more` remain unapplied (`[ ]`)**. All `LiveDetection` integration tests use Django's isolated in-memory test database (`file:memorydb_default?mode=memory&cache=shared`).
- **Production considerations:**
  - Before enabling `ML_LIVE_MODE_ENABLED`, apply `detection` migrations (`python manage.py migrate`)—otherwise `run_live_detection` will block with `CommandError`.
  - Under SQLite, concurrent writes from `LiveInferenceWorker` share the DB file; for high-throughput production deployments, use a client-server database (e.g., PostgreSQL) and ensure `close_old_connections()` remains active.

---

## 16. Security Precautions and Limitations

- **Zero-payload guarantee:** `Raw` packet layers are stripped in `PacketCaptureEngine._packet_callback()` before flow aggregation; no packet payloads are persisted.
- **No automated network enforcement:** Phase 5 only classifies and records `LiveDetection` rows; active firewall blocking / IPS enforcement is **not** implemented.
- **No REST/UI live-detection endpoints in Phase 5 scope:** `LiveDetection` persistence is internal to `LiveInferenceWorker` and the Django ORM; API/dashboard exposure and real-time alerting integration remain future/planned work.
- **Integrity & privileges:** Model loading refuses any `.joblib` artifact whose SHA-256 differs from `PINNED_MODEL_SHA256`. Live capture on Windows requires Npcap and appropriate capture privileges.

---

## 17. Phase 5 Completion Summary

- **Implemented & Verified:** Group-stratified model validation (`random_forest_v2_validated_bb006b727697.joblib`), SHA-256-verified `InferenceService`, immutable `FlowSnapshot`, bounded `InferenceQueue`, `ShadowInferenceWorker`, `LiveInferenceWorker`, `LiveDetection` schema/constraints (migrations `0004`–`0006`), state-driven `run_live_detection` shutdown, bounded/retryable `PacketCaptureEngine` & `FlowTable` shutdown, and synthetic E2E integration suites (live, real-model shadow, dual-queue, and full resilience/lifecycle).
- **Safe Default State Preserved:** `ML_INFERENCE_ENABLED=False`, `ML_SHADOW_MODE_ENABLED=False`, `ML_LIVE_MODE_ENABLED` disabled, `backend/db.sqlite3` unmigrated for `0004`–`0006`, and no live capture started.
