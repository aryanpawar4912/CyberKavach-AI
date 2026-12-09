# CyberKavach AI — Official VIT Synopsis Alignment Audit & Implementation Roadmap

**Project:** `D:\Development\CyberKavachAI`  
**Audited Baseline:** `v1.0.0-academic-demo` (Commit `eced12c42e5afe0ce326a1e76e9eb6dd2bc20beb`, branch `feature/phase-7-tactical-soc-interface`)  
**Validated Benchmark Artifact:** `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib`  
**SHA-256:** `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7`  
**Audit Date:** December 3, 2026  
**Scope:** Audit and planning only. Zero code, database, model artifact, or Git branch modifications were performed.

---

## 1. Approved Synopsis Summary

**Approved Title:**  
*CyberKavach AI: An Intelligent Web-Based Intrusion Detection and Threat Prevention System Using Machine Learning*

### Official Objectives
1. Design an intelligent threat detection system.
2. Detect known and unknown/zero-day attacks.
3. Improve detection accuracy and reduce false positives.
4. Enable real-time monitoring and analysis.
5. Build a scalable and efficient framework.
6. Implement adaptive learning capabilities.
7. Use standard cybersecurity datasets: **NSL-KDD**, **UNSW-NB15**, and **CICIDS2017**.
8. Provide alert and reporting mechanisms.

### Key Technical & Governance Topics in the Synopsis
- **ML Paradigms & Algorithms:** Decision Trees, Random Forest, Support Vector Machines (SVM), Neural Networks, supervised learning, and unsupervised learning.
- **Threat Scope:** Malware and abnormal network behavior; real-time threat analysis.
- **Prevention & Operations:** Automated response and threat prevention.
- **Security, Privacy & Resilience:** Privacy and data security, model security, backup and recovery, consent/data minimization, and auditability.

---

## 2. Objective-by-Objective Mapping

| # | Synopsis Objective | Classification | Summary of Current State |
|---|---|---|---|
| **1** | Design an intelligent threat detection system | **FULLY IMPLEMENTED** | End-to-end React + Vite SOC frontend, Django + DRF backend, validated Random Forest v2 (`bb006b727697...`), SHAP TreeExplainer, detection provenance, and 3-tier RBAC workspaces. |
| **2** | Detect known and unknown/zero-day attacks | **PARTIALLY IMPLEMENTED** | **Known attacks** (4-class CICIDS2017: `BENIGN`, `BruteForce`, `DDoS`, `PortScan`) are strongly implemented. **Unknown/zero-day attacks** are **NOT IMPLEMENTED**: no unsupervised anomaly detector (`IsolationForest`, `OneClassSVM`), no open-set/novelty scoring, and no unknown-attack holdout evaluation exist. |
| **3** | Improve detection accuracy and reduce false positives | **PARTIALLY IMPLEMENTED** | Group-split evaluation on CICIDS2017 (`test_metrics.json`: 99.61% accuracy, 0.9418 macro-F1), `ThreatCorrelationEngine` (`v1.0-5in60s` sliding window for `BruteForce`), and persistent `CorrelationEvidenceRecord` exist. However, correlation defaults to `simulation` mode (`TEMPORAL_CORRELATION_MODE='simulation'`), `BruteForce` precision is 62.97% (1,405 FPs on test), and `LinearSVC` lacks probability calibration. |
| **4** | Enable real-time monitoring and analysis | **PARTIALLY IMPLEMENTED** | `PacketCaptureEngine` (Scapy + Npcap), `FlowTable`, `FeatureExtractor`, `InferenceQueue`, `LiveInferenceWorker`, and `run_live_detection` management command are implemented and unit/integration-tested. However, live Npcap capture on host NICs is unvalidated in production/lab runs, and the REST monitor API (`network/views_monitor.py`) instantiates a standalone `PacketCaptureEngine()` not wired to `InferenceQueue` / `LiveInferenceWorker`. |
| **5** | Build a scalable and efficient framework | **FULLY IMPLEMENTED** (Academic Scope) | Bounded `InferenceQueue` (`maxsize=5000`, non-blocking `put_nowait`, drop tracking), adaptive micro-batching in `LiveInferenceWorker` (`DEFAULT_MAX_BATCH_SIZE=32`, `50ms` flush), `QueueObservabilityView` (`/api/v1/network/monitor/queue-metrics/`), bounded pagination (`BoundedPageNumberPagination`), and memory-capped CSV ingestion (`nrows=25000` in training). |
| **6** | Implement adaptive learning capabilities | **PARTIALLY IMPLEMENTED** | Admins can trigger supervised retraining via `POST /api/v1/models/train/` (`ModelTrainView`) and the `ModelManagement.jsx` UI. However, there is no controlled lifecycle: no dataset approval gate, no automatic evaluation regression check, no model promotion/activation state, no rollback mechanism, and `InferenceService` is hardcoded to the pinned `random_forest_v2` SHA-256. |
| **7** | Use standard cybersecurity datasets (NSL-KDD, UNSW-NB15, CICIDS2017) | **PARTIALLY IMPLEMENTED** | **CICIDS2017** is rigorously implemented and verified (2,830,743 records inventoried; 8-feature contract; group-split benchmark). **NSL-KDD** and **UNSW-NB15** only have header-sniffing heuristics in `backend/datasets/adapters.py` (`detect_schema`) and generic one-hot preprocessing—no dedicated adapters, label taxonomies, or trained/evaluated benchmark artifacts. |
| **8** | Provide alert and reporting mechanisms | **FULLY IMPLEMENTED** | Full `SecurityAlert` lifecycle (`new` -> `investigating` -> `resolved`/`false_positive`/`dismissed`), immutable `AlertAuditHistory`, `Incident` workspace, `ReportSummaryView`, and CWE-1236-safe CSV export (`ReportExportView`). |
| **—** | Automated response and threat prevention | **NOT IMPLEMENTED** | Zero prevention/mitigation actions exist in backend or frontend. `InferenceService` explicitly guarantees *"zero auto-enforcement"*. No recommended-action engine, dry-run simulation, approval queue, or reversible lab firewall/rate-limit adapter exists. |
| **—** | Neural Networks & Unsupervised Learning | **NOT IMPLEMENTED** | `TrainedModel.MODEL_CHOICES` and `build_model_instance()` only support `random_forest`, `decision_tree`, `svm`, `knn`, `logistic_regression`, and `naive_bayes`. No `MLPClassifier`, PyTorch, TensorFlow, `IsolationForest`, or `OneClassSVM` exists. |
| **—** | Host-based malware binary analysis / kernel-level IPS | **NOT PRACTICAL FOR CURRENT ACADEMIC SCOPE** | Flow-based network IDS cannot inspect encrypted payloads (zero-payload policy strips `Raw` layers) or execute host AV/EDR binary sandboxing. |

---

## 3. Existing Implementation Evidence (Verified from Source)

All findings below were verified directly against the current source files in `D:\Development\CyberKavachAI`:

### 3.1 Machine Learning & Explainability
- **Pinned Inference Service (`backend/machine_learning/inference_service.py`):**
  - `InferenceService` singleton lazily loads `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib` and verifies SHA-256 `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` before `joblib.load`.
  - Enforces `BENCHMARK_8_FEATURES`: `Destination Port`, `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Flow IAT Mean`, `Init Win Bytes Fwd`, `SYN Flag Count`.
  - Predicts 4 classes: `BENIGN`, `BruteForce`, `DDoS`, `PortScan`.
- **Verified Benchmark Metrics (`phase5_evaluation_workspace/final_test_evaluation/test_metrics.json` & `validation_metrics.json`):**
  - Test partition (392,630 observations across 291,376 unique feature groups): **Accuracy = 99.61%**, **Balanced Accuracy = 99.79%**, **Macro-F1 = 94.18%**, **Weighted-F1 = 99.65%**.
  - Per-class test F1: `BENIGN` 99.78%, `DDoS` 99.97%, `PortScan` 99.79%, `BruteForce` 77.16% (Precision 62.97%, Recall 99.62%, 1,405 false positives).
  - Exposed via `GET /api/v1/models/benchmark-status/` (`BenchmarkModelStatusView` in `backend/machine_learning/views.py`).
- **Training Pipeline (`backend/machine_learning/pipeline.py`):**
  - `build_model_instance()` supports 6 Scikit-learn classifiers: `random_forest`, `decision_tree`, `svm` (`LinearSVC`), `knn`, `logistic_regression`, `naive_bayes` (`GaussianNB`).
  - `train_threat_model()` reads up to 25,000 CSV rows, splits 80/20 stratified before fitting `ColumnTransformer` (`SimpleImputer` + `OneHotEncoder`) and `StandardScaler(with_mean=False)`.
  - `is_live_monitoring_eligible()` restricts live monitoring strictly to `random_forest` matching the exact 8 CICIDS2017 features and 4 target classes.
- **SHAP Explainability (`backend/machine_learning/shap_engine.py`):**
  - Uses `shap.TreeExplainer` (with `_FallbackTreeExplainer` if C-extension unavailable) on tree models, verifies additive efficiency (`base_value + sum(SHAP) == predicted_proba` within `1e-4`), and caches by detection ID + artifact SHA-256 + feature hash.

### 3.2 Real-Time Capture, Correlation & Provenance
- **Capture & Flow Aggregation (`backend/network/capture/`):**
  - `packet_capture.py`: `PacketCaptureEngine` wraps Scapy `AsyncSniffer` with `store=False`, BPF filter `'ip or ip6'`, Windows Npcap detection (`check_npcap_status()`), and immediate `del packet['Raw']` zero-payload stripping.
  - `flow_table.py`: `FlowTable` aggregates bidirectional 5-tuple flows (`DEFAULT_IDLE_TIMEOUT = 5.0s`, `DEFAULT_ACTIVE_TIMEOUT = 120.0s`, `DEFAULT_MAX_FLOWS = 10000`) and emits immutable `FlowSnapshot` objects.
  - `feature_extractor.py`: `FeatureExtractor.extract_flow_features()` computes the exact 8 CICIDS2017 features (including `-1` sentinel for non-TCP `Init Win Bytes Fwd`).
- **Queue & Workers:**
  - `inference_queue.py`: Bounded `InferenceQueue(maxsize=5000)` with non-blocking `enqueue()`, drop counters, and overload tracking.
  - `live_worker.py`: `LiveInferenceWorker` supports adaptive micro-batching (`max_batch_size`, `max_wait_seconds`), skips `BENIGN`, and persists non-benign detections to `LiveDetection`.
  - `shadow_worker.py`: `ShadowInferenceWorker` runs inference without DB/alert side effects (gated by `ML_SHADOW_MODE_ENABLED = False`).
  - `run_live_detection.py`: Django management command wiring `PacketCaptureEngine` -> `FlowTable` -> `InferenceQueue` -> `LiveInferenceWorker`/`ShadowInferenceWorker`.
- **Temporal Correlation & Provenance (`backend/detection/`):**
  - `threat_correlation.py`: `ThreatCorrelationEngine` (`v1.0-5in60s`, 60s sliding window, min 5 flows for `BruteForce`) defaults to `TEMPORAL_CORRELATION_MODE = 'simulation'`.
  - `models.py`: `DetectionRecord` stores `source_type`, `provenance_status`, `artifact_fingerprint`, `feature_schema_version`, `flow_uuid`, `sensor_id`, `tenant_id`; `CorrelationEvidenceRecord` persists correlation decisions.

### 3.3 Alerts, Incidents, Reports & Security Controls
- **Alerts & Incidents (`backend/alerts/`, `backend/incidents/`):**
  - `SecurityAlertViewSet` enforces `VALID_STATUS_TRANSITIONS`, blocks `DELETE` and `PUT`, logs immutable `AlertAuditHistory`, and supports `POST /api/v1/alerts/from-detection/` escalation from `LiveDetection`.
  - `Incident` model (`backend/incidents/models.py`) tracks `open`/`investigating`/`resolved`/`closed` incidents with analyst notes.
- **Reports (`backend/reports/views.py`):**
  - `ReportSummaryView` and `ReportExportView` (with `csv_safe_cell()` CWE-1236 formula-injection neutralization and `limit` bounds `1..5000`).
- **RBAC, Auth & Audit (`backend/accounts/`, `backend/audit/`, `backend/config/settings.py`):**
  - 3 distinct roles (`UserRole`: `standard_user`, `investigator`, `administrator`) enforced by `IsApplicationAdministrator`, `IsInvestigator`, `IsInvestigatorOnly`, `IsInvestigatorOrReadOnlyAdministrator`, `IsStandardUser`, `IsOwner`.
  - `CyberKavachJWTAuthentication` with `token_version` revocation, `InvestigatorInvitation` hashed tokens, `AuditLog`, `CorsMiddleware`, HSTS/secure cookie flags when `DEBUG=False`, and `50 MB` upload cap.

### 3.4 Test Suite Evidence
- `backend/tests/` contains 30+ test modules covering RBAC (`test_rbac_security.py`, `test_administrator_security_and_workspace.py`, `test_investigator_security_and_workspace.py`, `test_standard_user_security_and_workspace.py`), ML contract & evaluation (`test_phase5_diagnostic_eval.py`, `test_phase5_train_benchmark.py`, `test_phase5_final_test_eval.py`, `test_shap_explainability.py`), capture/flow/queue (`test_stage4_2_capture_and_flow_table.py`, `test_inference_queue.py`, `test_adaptive_batching_and_queue_reliability.py`), and correlation/provenance (`test_threat_correlation.py`, `test_detection_provenance_and_persistence.py`).

---

## 4. Missing Functionality & Gap Analysis

### 4.1 Machine Learning Gap

| Capability / Algorithm | Actual Codebase Status | Gap Details | Recommended Practical Algorithm & Evaluation |
|---|---|---|---|
| **Random Forest** | **Implemented & Validated** | `random_forest_v2_validated` (`n_estimators=150`, `max_depth=24`) is pinned and verified. | Maintain as primary production baseline. |
| **Decision Tree** | **Implemented (Generic Training Only)** | Available in `pipeline.py` (`max_depth=12`), artifact exists in `backend/trained_models/`, but not group-split benchmarked on CICIDS2017 8-feature contract and rejected by `is_live_monitoring_eligible()`. | Run group-split CICIDS2017 benchmark (`train_benchmark.py`) for comparative baseline metrics. |
| **Support Vector Machine (SVM)** | **Partially Implemented** | Implemented as `LinearSVC(max_iter=2000)` in `pipeline.py`. Lacks `predict_proba()` (returns `confidences=None`, falling back to static severity mapping in `determine_alert_severity()`), and no RBF/calibrated benchmark exists. | Wrap `LinearSVC` in `CalibratedClassifierCV(cv=3)` for probability calibration; evaluate on group-split CICIDS2017/NSL-KDD/UNSW-NB15. |
| **Neural Network** | **NOT IMPLEMENTED** | Zero neural network code in `pipeline.py`, `models.py`, or `requirements.txt`. Frontend `MLAnalytics.jsx` only lists 6 classical algorithms. | Add `sklearn.neural_network.MLPClassifier` (e.g., `(128, 64)`, `early_stopping=True`, `random_state=42`) to `pipeline.py` and `TrainedModel.MODEL_CHOICES`. Avoid heavy PyTorch/TensorFlow dependencies unless GPU/deep packet inspection is required. |
| **Supervised Learning** | **Implemented (with Gaps)** | `train_threat_model()` uses random `train_test_split` (no group-aware deduplication like `phase5_evaluation_workspace`) and caps at `nrows=25000`. | Integrate optional group-aware splitting and full-dataset chunked evaluation for benchmark runs. |
| **Unsupervised Anomaly Detection** | **NOT IMPLEMENTED** | Zero occurrences of `IsolationForest`, `OneClassSVM`, `LocalOutlierFactor`, or autoencoder in `backend/`. | Add experimental `IsolationForest` and `OneClassSVM` (with `StandardScaler`) trained strictly on `BENIGN` flows, evaluated via unknown-attack holdout. |

### 4.2 Dataset Gap
- **CICIDS2017:** Fully inventoried (`dataset_inventory.json`, 8 raw CSVs, 2,830,743 records) and mapped in `backend/machine_learning/evaluation/prepare_dataset.py` & `label_mapping.py`. However, 10+ attack labels (`Bot`, `DoS Hulk`, `DoS GoldenEye`, `DoS slowloris`, `DoS Slowhttptest`, `Heartbleed`, `Infiltration`, `Web Attack XSS`, `Web Attack SQL Injection`) are currently excluded from the 4-class benchmark.
- **NSL-KDD:** Only `NSL_KDD_KEY_COLS` schema detection in `backend/datasets/adapters.py` (`duration`, `protocol_type`, `service`, `flag`, `src_bytes`, `dst_bytes`, `class`, `label`). No 41-feature parser, no handling of headerless `KDDTrain+.txt`/`KDDTest+.txt`, no `difficulty_level` column stripping, and no 5-class (`Normal`, `DoS`, `Probe`, `R2L`, `U2R`) label mapper.
- **UNSW-NB15:** Only `UNSW_KEY_COLS` schema detection in `adapters.py`. No 49-feature / 45-feature schema handler, no `id` / `attack_cat` vs binary `label` disambiguation (preventing label leakage if `label` is left in `X` when `attack_cat` is selected as target!), and no 10-class taxonomy mapper.

### 4.3 Unknown-Attack, Real-Time, Prevention, Adaptive Learning & Governance Gaps
1. **Unknown-Attack Detection:** No anomaly scorer, no threshold calibration on `BENIGN` validation data, no `UNKNOWN_ANOMALY` provenance/alert path.
2. **Real-Time Monitoring:** `views_monitor.py` creates a bare `PacketCaptureEngine()` without `InferenceQueue` or `LiveInferenceWorker`; `MonitorFlowsView` references non-existent `FlowRecord` attributes (`f.src_ip`, `f.dst_ip`, `f.packet_count`) in its fallback branch; no documented Npcap non-admin/admin validation run on real host traffic.
3. **Threat Prevention:** No recommended-action generator, no simulation/dry-run log, no human-approval workflow, no reversible lab action executor.
4. **Adaptive Learning:** `ModelTrainView` creates `TrainedModel` rows without approval status, active-model pointer, regression gates, or rollback.
5. **Safety & Ethical:** No automated DB/model backup & restore command or UI; no explicit data-retention / PII-minimization / IP-anonymization policy or cleanup job; `DEBUG=True` default in `settings.py` if `.env` is absent.

---

## 5. Proposed Architecture Extensions

To preserve `v1.0.0-academic-demo` stability and avoid unnecessary technologies, extend the existing Django + DRF + React + Scikit-learn architecture with five modular components:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        React + Vite SOC Frontend                        │
│  [Dataset Adapters UI] [ML Benchmark & MLP] [Anomaly Lab] [Response]   │
└───────────────┬─────────────────────────────┬───────────────────────────┘
                │ REST API (JWT + RBAC)       │
┌───────────────▼─────────────────────────────▼───────────────────────────┐
│                      Django + DRF Backend Services                      │
│                                                                         │
│  1. datasets/adapters_registry.py   (CICIDS2017, NSL-KDD, UNSW-NB15)    │
│  2. machine_learning/                                                   │
│     ├── pipeline.py                 (+ MLPClassifier, CalibratedSVM)    │
│     ├── anomaly_service.py          (Experimental IForest / OneClassSVM)│
│     └── registry_service.py         (Version, Eval Gate, Activate,      │
│                                      Rollback — replaces hardcoded path)│
│  3. network/capture/ + views_monitor.py                                 │
│     └── Unified CaptureCoordinator  (wires Engine->FlowTable->Queue->   │
│                                      LiveWorker; fixes MonitorFlowsView)│
│  4. response/                       (New Django app: Recommendation,    │
│     ├── models.py                    Simulation, Approval, Reversible   │
│     └── executors/lab_firewall.py    Lab Action + TTL Rollback + Audit) │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 6. Dataset Strategy (Schema-Preserving Adapters)

**Core Principle:** Never force CICIDS2017, NSL-KDD, and UNSW-NB15 into a single incompatible feature schema. Each dataset has distinct semantics (8/78 CICFlowMeter features vs. 41 KDD connection features vs. 45+ UNSW-NB15 Argus/Bro features).

### Proposed `backend/datasets/adapters_registry.py` Architecture
1. **`BaseDatasetAdapter` (Abstract Interface):**
   - `schema_id`: `'cicids2017' | 'nsl_kdd' | 'unsw_nb15' | 'generic'`
   - `validate_headers(df) -> ValidationResult`
   - `extract_features_and_labels(df, target_mode='multiclass') -> (X_df, y_series, metadata)`
   - `map_label(raw_label) -> canonical_label`
   - `get_feature_groups(df) -> group_keys` (for leakage-free group splitting)
2. **`CICIDS2017Adapter`:**
   - Supports both the canonical 8-feature live contract and full 78-feature offline benchmark mode.
   - Maps 4 core classes (`BENIGN`, `BruteForce`, `DDoS`, `PortScan`) **plus** an optional `extended_benchmark` mode preserving `DoS`, `Bot`, `Infiltration`, `Heartbleed`, and `Web Attack` for unknown-attack holdout experiments.
3. **`NSLKDDAdapter`:**
   - Handles both headered CSVs and headerless 42/43-column `KDDTrain+.txt` / `KDDTest+.txt` (assigning standard 41 feature names + `label` + optional `difficulty_level` dropped before training).
   - Preserves categorical columns (`protocol_type`, `service`, `flag`) for `OneHotEncoder` inside `ColumnTransformer`.
   - Maps 23+ fine-grained attack strings to the 5 standard NSL-KDD super-classes: `Normal`, `DoS`, `Probe`, `R2L`, `U2R`.
4. **`UNSWNB15Adapter`:**
   - Strips `id` (row index) and prevents **target leakage** by dropping `label` (binary 0/1) when `attack_cat` (10-class) is the target, and vice versa.
   - Normalizes whitespace/case in `attack_cat` (e.g., `Fuzzers`, `Analysis`, `Backdoor`, `DoS`, `Exploits`, `Generic`, `Reconnaissance`, `Shellcode`, `Worms`, `Normal`).
   - Preserves categorical columns (`proto`, `service`, `state`).

---

## 7. Machine Learning Strategy

1. **Add Neural Network (`MLPClassifier`):**
   - Register `'mlp': 'Neural Network (MLP)'` in `TrainedModel.MODEL_CHOICES` and `build_model_instance()` (`MLPClassifier(hidden_layer_sizes=(128, 64), activation='relu', max_iter=50, early_stopping=True, random_state=42)`).
   - Keep Scikit-learn-only to avoid adding TensorFlow/PyTorch bloat while fulfilling the synopsis Neural Network requirement.
2. **Calibrate SVM (`CalibratedClassifierCV`):**
   - Wrap `LinearSVC` in `CalibratedClassifierCV(estimator=LinearSVC(...), cv=3, method='sigmoid')` (or `CalibratedLinearSVC` option) so SVM produces calibrated `predict_proba()` scores for alert severity and ROC-AUC evaluation.
3. **Standardized Multi-Dataset Benchmark Runner:**
   - Extend `backend/machine_learning/evaluation/` with a dataset-agnostic `train_and_evaluate_suite()` that benchmarks **Decision Tree, Random Forest, Calibrated SVM, and MLP** across:
     - **CICIDS2017** (group-split 70/15/15),
     - **NSL-KDD** (official `KDDTrain+` -> `KDDTest+` split),
     - **UNSW-NB15** (official training/testing CSV split).
   - Report Accuracy, Balanced Accuracy, Macro-F1, Weighted-F1, Per-Class Precision/Recall/F1, and False Positive Rate (FPR) on benign traffic.
4. **BruteForce Precision Improvement:**
   - Activate `TEMPORAL_CORRELATION_MODE='active'` in lab validation to suppress isolated single-flow `BruteForce` false positives (currently 1,405 FPs on CICIDS2017 test) while preserving `v1.0-5in60s` audit evidence.

---

## 8. Unknown-Attack Experimental Methodology

**Principle:** Producing an anomaly score does **not** prove zero-day detection. Unknown-attack capability must be isolated as an experimental module and proven via strict holdout testing.

### 8.1 Component Design (`backend/machine_learning/anomaly_service.py`)
- **Algorithms:**
  1. `IsolationForest(n_estimators=200, contamination='auto', random_state=42)` — fast, scales linearly to large flow tables.
  2. `OneClassSVM(kernel='rbf', nu=0.05, gamma='scale')` — boundary-based baseline trained on a stratified/subsampled `BENIGN` set (since `OneClassSVM` scales quadratically with $N$, cap training fit at e.g. 20,000–50,000 benign groups).
- **Isolation:** Runs in shadow/experimental mode alongside the supervised Random Forest (`AnomalyAssessment` attached to `DetectionRecord` metadata or a separate `AnomalyEvaluation` table); never auto-blocks traffic.

### 8.2 Unknown-Attack Holdout Protocol
1. **Training Set:** Fit scaler + `IsolationForest` / `OneClassSVM` **exclusively on `BENIGN`** flows from the training partition (zero attack labels seen during fit).
2. **Threshold Calibration:** On the **Validation `BENIGN`** partition, compute anomaly scores (`decision_function`) and set thresholds corresponding to target False Positive Rates (e.g., **1% FPR** and **5% FPR**).
3. **Unknown-Attack Test Set:** Evaluate on held-out **Test `BENIGN`** + CICIDS2017 attack families **completely excluded** from the supervised 4-class model (`Bot`, `Infiltration`, `Heartbleed`, `DoS Hulk`, `DoS GoldenEye`, `Web Attack XSS`, `Web Attack SQL Injection` from `label_mapping.py`).
4. **Required Metrics:**
   - **Benign FPR** at calibrated threshold (must measure false-alarm burden).
   - **Unknown-Attack Detection Rate (Recall)** per held-out attack family.
   - **AUROC & AUPRC** (threshold-independent separability).

### 8.3 Explainability Limitations (Documented Honestly)
- `shap.TreeExplainer` in `shap_engine.py` **cannot** explain `OneClassSVM` (kernel-based) or probability-free `IsolationForest` anomaly decisions with additive class-probability guarantees.
- For anomaly alerts, provide **standardized feature z-score deviations** against the benign baseline (`(x - μ_benign) / σ_benign`) as lightweight, deterministic attribution, and explicitly label `shap_supported: false` in the UI.

---

## 9. Real-Time Monitoring Plan

### 9.1 Current Wiring Discrepancy
- `backend/network/management/commands/run_live_detection.py` properly wires `PacketCaptureEngine` -> `FlowTable` -> `InferenceQueue` -> `LiveInferenceWorker` / `ShadowInferenceWorker`.
- `backend/network/views_monitor.py` instantiates a bare `engine = PacketCaptureEngine()` with `inference_queue=None` and `live_queue=None`, and its `MonitorFlowsView` fallback references non-existent attributes (`f.src_ip`, `f.dst_ip`, `f.packet_count` instead of `f.initiator_ip`, `f.responder_ip`, `f.total_packets`).

### 9.2 Remediation & Achievable Validation Plan
1. **Unify Capture Coordinator:** Create a thread-safe `LiveCaptureCoordinator` in `backend/network/capture/coordinator.py` used by both `views_monitor.py` and `run_live_detection.py`, wiring `FlowTable` -> `InferenceQueue` -> `LiveInferenceWorker`, and fixing `MonitorFlowsView` serialization using `FeatureExtractor.extract_flow_metadata()`.
2. **Authorized Npcap Configuration (Windows):**
   - Install Npcap in WinPcap API-compatible mode (or standard Npcap) with non-admin capture disabled/enabled per lab policy; verify via `PacketCaptureEngine.check_npcap_status()`.
3. **3-Step Validation Plan:**
   - **Step 1 (Interface & Permission Check):** Run `MonitorInterfacesView` / `list_interfaces()` and confirm active loopback/LAN adapter resolution.
   - **Step 2 (Controlled Loopback/LAN Replay):** Replay benign HTTP/DNS traffic and a controlled local port-scan/SYN-burst (e.g., `nmap` or Scapy script targeting `127.0.0.1` or an isolated lab VM) while `run_live_detection` is active.
   - **Step 3 (End-to-End Verification):** Verify zero-payload stripping (`Raw` absent), `FlowSnapshot` emission, `InferenceQueue` depth/latency metrics (`QueueObservabilityView`), `LiveDetection` persistence, and `SecurityAlert` escalation in `LiveMonitoring.jsx`.

---

## 10. Threat Prevention & Response Plan

**Principle:** Automated blocking without human oversight in an academic/lab environment risks self-DoS (locking out localhost, gateway, or DNS). Implement a **5-stage reversible response lifecycle** in a new `backend/response/` app:

1. **Stage 1 — Recommended Response:**
   - Map `SecurityAlert` severity + class + correlation evidence to a structured `ResponseRecommendation` (e.g., `RATE_LIMIT_IP`, `BLOCK_SOURCE_IP`, `ISOLATE_PORT`, `MONITOR_ONLY`), never executed automatically.
2. **Stage 2 — Simulation (Dry-Run):**
   - `dry_run=True` mode evaluates safety guardrails (rejects `127.0.0.1`, `::1`, private gateway IPs, and DNS servers) and logs the exact command that *would* run into `ResponseActionLog`.
3. **Stage 3 — Human Approval:**
   - Only `Investigator` or `Administrator` (RBAC-enforced) can approve a pending `ResponseAction` via `POST /api/v1/response/actions/{id}/approve/`.
4. **Stage 4 — Reversible Lab Action:**
   - Execute strictly scoped, **TTL-bounded** (e.g., 5–15 minute auto-expiry) rules in an isolated lab adapter (e.g., Windows `netsh advfirewall firewall` rule prefixed `CyberKavach_LAB_` or Linux `iptables` chain `CYBERKAVACH_LAB`, gated behind `RESPONSE_ENFORCEMENT_ENABLED=False` by default).
5. **Stage 5 — Audit & Rollback:**
   - Every recommendation, approval, execution, TTL expiry, and manual rollback (`POST /api/v1/response/actions/{id}/rollback/`) writes to `ResponseActionLog` and `AuditLog`.

---

## 11. Adaptive Learning Strategy (Controlled Model Lifecycle)

Uncontrolled automatic retraining risks **model poisoning**, **catastrophic forgetting**, and **silent accuracy regression**. Replace ad-hoc training with a **7-stage governed lifecycle**:

1. **Approved Training Datasets:** Only `Dataset` records marked `is_approved_for_training=True` by an `Administrator` (with verified schema and minimum class counts) can enter training.
2. **Model Training:** `ModelTrainView` produces a candidate `TrainedModel` with `lifecycle_status='candidate'` and records dataset ID, hyperparameters, and SHA-256.
3. **Automated Evaluation Gate:** Evaluate candidate against a pinned held-out validation set (and check against current active model's Macro-F1 and Benign FPR). Flag `evaluation_passed=True/False`.
4. **Versioning & Provenance:** Store immutable artifact filename with version + SHA-256 prefix, `model_version`, `parent_model` link, and `training_metadata` JSON.
5. **Administrator Approval:** `POST /api/v1/models/{id}/approve/` (restricted to `IsApplicationAdministrator`) transitions `candidate` -> `approved` with `AuditLog` entry.
6. **Model Activation:** `POST /api/v1/models/{id}/activate/` atomically updates the active `ModelRegistry` pointer and reloads `InferenceService` (with SHA-256 verification), replacing the hardcoded path in `inference_service.py` while keeping `random_forest_v2_validated` as the seeded default.
7. **Rollback:** `POST /api/v1/models/{id}/rollback/` immediately restores the previous `active` model artifact and logs the rollback reason.

---

## 12. Safety, Privacy & Ethical Improvements

| Requirement | Current Implementation Evidence | Identified Gap | Recommended Improvement |
|---|---|---|---|
| **Authentication & RBAC** | `UserRole` (3 roles), `CyberKavachJWTAuthentication`, `token_version` revocation, `InvestigatorInvitation` hashed tokens. | `ALLOW_PUBLIC_REGISTRATION` defaults to `True` when `DEBUG=True`. | Enforce `DEBUG=False` & `ALLOW_PUBLIC_REGISTRATION=False` checklist in production deployment; add rate limiting on `/api/v1/auth/login/`. |
| **Dataset Privacy** | `DatasetViewSet` isolates `StandardUser` uploads (`uploaded_by=user`); 50 MB + null-byte CSV validation. | Uploaded CSVs and `DetectionRecord.source_ip` are stored in plaintext on disk/DB. | Add optional IP anonymization/hashing (`anonymize_ips` flag) on CSV ingestion and retention-window purge command. |
| **Secure Communication** | `CorsMiddleware`, `SECURE_HSTS_SECONDS`, `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE` when `DEBUG=False`. | Local dev runs over HTTP (`localhost:8000` / `5173`). | Document TLS reverse-proxy (Nginx/Render) requirements and enforce HTTPS in non-local deployments. |
| **Model Integrity** | `InferenceService` verifies SHA-256 (`PINNED_MODEL_SHA256`) before `joblib.load()`. | `ModelTrainView` artifacts in `backend/trained_models/` are not SHA-256 verified on load in `predict_with_artifact()`. | Store `artifact_sha256` on `TrainedModel` and verify checksum before every `joblib.load()`. |
| **Auditability** | `AuditLog` and immutable `AlertAuditHistory` (`on_delete=PROTECT`, `DELETE` blocked). | `AuditLog` has no tamper-evident hash chaining or export endpoint. | Add `GET /api/v1/audit/export/` (CSV-safe) and optional SHA-256 log chaining. |
| **Consent & Data Minimization** | `PacketCaptureEngine` strips `Raw` packet payloads immediately in memory (`Zero-payload`). | No explicit capture consent banner/acknowledgment or automated flow/detection retention TTL. | Add admin capture-authorization acknowledgment in `PlatformSetting` and a `purge_expired_telemetry` management command. |
| **Backup & Recovery** | Manual `.sqlite3.backup_*` files exist in `backend/`. | No automated backup/restore command, no model-bundle backup verification. | Add `manage.py backup_system` (DB + `trained_models/` + manifest SHA-256) and `restore_system` dry-run/verify command. |
| **Responsible Response** | `InferenceService` has zero auto-enforcement. | No safe response framework yet. | Implement the 5-stage human-approved, TTL-bounded, loopback-safe response module (Section 10). |

---

## 13. Prioritized Implementation Roadmap

| Priority | Feature | Synopsis Objective | Existing Components Reused | New Files / Services Required | Complexity | Required Datasets | Dependencies | Acceptance Tests | Research Evaluation Requirements |
|---|---|---|---|---|---|---|---|---|---|
| **P1** | **Multi-Dataset Adapters (NSL-KDD, UNSW-NB15, CICIDS2017)** | Obj 7 | `datasets/adapters.py`, `datasets/views.py`, `evaluation/label_mapping.py` | `datasets/adapters_registry.py` (`NSLKDDAdapter`, `UNSWNB15Adapter`, `CICIDS2017Adapter`) | **Medium** | CICIDS2017, NSL-KDD (`KDDTrain+`/`KDDTest+`), UNSW-NB15 | `pandas`, `scikit-learn` (existing) | Unit tests for headerless NSL-KDD, UNSW leakage prevention, schema detection | Per-dataset class distribution & feature-count verification |
| **P2** | **MLP Neural Network & Calibrated SVM** | Obj 1, 3 | `machine_learning/pipeline.py`, `models.py`, `MLAnalytics.jsx` | Update `pipeline.py`, `models.py` migration, `ALGORITHMS` in `MLAnalytics.jsx` | **Low** | CICIDS2017, NSL-KDD, UNSW-NB15 | `scikit-learn` (`MLPClassifier`, `CalibratedClassifierCV`) | Training & inference tests for `mlp` and calibrated `svm` | Cross-dataset comparison table (DT, RF, SVM, MLP: Acc, Macro-F1, FPR) |
| **P3** | **Unknown-Attack Anomaly Lab (`IsolationForest` / `OneClassSVM`)** | Obj 2 | `evaluation/prepare_dataset.py`, `label_mapping.py`, `detection/models.py` | `machine_learning/anomaly_service.py`, `evaluation/anomaly_eval.py`, API endpoint | **Medium** | CICIDS2017 (`BENIGN` + excluded attack families) | `scikit-learn` (existing) | Holdout test verifying benign-only fit and threshold calibration | AUROC, AUPRC, Benign FPR (1%/5%), recall on unseen `Bot`/`Infiltration`/`DoS Hulk`/`Web Attack` |
| **P4** | **Unified Live Capture Coordinator & Npcap Validation** | Obj 4, 5 | `packet_capture.py`, `flow_table.py`, `inference_queue.py`, `live_worker.py`, `views_monitor.py` | `network/capture/coordinator.py`, fixes to `views_monitor.py` | **Medium** | Live / loopback / LAN test traffic | Scapy, Npcap (authorized Windows install) | Integration test for `views_monitor` -> `InferenceQueue` -> `LiveDetection` | Packet drop rate, p50/p95/p99 latency, throughput (flows/sec) |
| **P5** | **Governed Adaptive Learning & Model Registry** | Obj 6 | `TrainedModel`, `InferenceService`, `ModelTrainView`, `ModelManagement.jsx` | `machine_learning/registry_service.py`, `Model` lifecycle fields & approve/activate/rollback APIs | **Medium** | Approved CSV datasets | `hashlib`, `joblib` (existing) | Tests for regression gate, SHA-256 verification, atomic switch & rollback | Before/after model comparison & zero-downtime reload verification |
| **P6** | **Safe 5-Stage Threat Prevention & Response** | Synopsis Prevention | `SecurityAlert`, `AuditLog`, `accounts/permissions.py` | New `response/` Django app (`models.py`, `views.py`, `lab_firewall.py`), frontend action drawer | **High** | Live/simulated `SecurityAlert` records | OS firewall CLI (lab-only, gated) | Tests for dry-run, loopback/gateway protection, RBAC approval, TTL rollback | Dry-run accuracy & 100% rollback verification in isolated lab |
| **P7** | **Backup, Recovery & Privacy Hardening** | Synopsis Security | `AuditLog`, `PlatformSetting`, `datasets/views.py` | `accounts/management/commands/backup_system.py`, `purge_telemetry.py`, SHA-256 check in `pipeline.py` | **Low** | N/A | Standard library (`shutil`, `sqlite3`, `hashlib`) | Backup/restore round-trip & checksum mismatch rejection tests | Integrity verification report |

---

## 14. Final Realistic Synopsis-Alignment Assessment

- **Where CyberKavach AI v1.0.0 Already Excels:**  
  The released `v1.0.0-academic-demo` baseline already delivers a production-grade academic SOC architecture: a 3-role RBAC React/Django platform, a cryptographically pinned Random Forest v2 benchmark (99.61% test accuracy on 392,630 CICIDS2017 observations), mathematically verified SHAP TreeExplainer explanations, bounded micro-batched inference queues, temporal correlation, detection provenance, and immutable alert/incident audit trails.
- **What Is Needed for Full Practical Synopsis Alignment:**  
  Executing **P1–P5** (multi-dataset adapters for NSL-KDD & UNSW-NB15, `MLPClassifier` + calibrated SVM, experimental `IsolationForest`/`OneClassSVM` unknown-attack holdout evaluation, unified live-capture API wiring with Npcap lab validation, and a governed approve/activate/rollback model registry) is **fully achievable** within the existing Django + Scikit-learn + React stack without introducing fragile or heavyweight dependencies. Adding **P6** (human-approved, TTL-bounded, dry-run-first lab prevention) and **P7** (backup/recovery + privacy controls) completes the threat-prevention and governance pillars safely.
- **Explicit Academic Scope Boundary:**  
  Kernel-level inline IPS packet dropping and host-based binary malware sandboxing remain outside the practical scope of a Python/Scapy web-based flow IDS and should be documented as future enterprise extensions rather than simulated.
