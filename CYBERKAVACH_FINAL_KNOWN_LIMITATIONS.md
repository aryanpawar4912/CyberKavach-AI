# CyberKavach AI — Final Known Limitations

1. **Model Benchmark Scope & Feature Contract:**
   - The pinned production/demo artifact (`random_forest_v2_validated_bb006b727697.joblib`) is trained strictly on **8 canonical CICIDS2017 features** and **4 classes** (`BENIGN`, `BruteForce`, `DDoS`, `PortScan`). It is not a general-purpose zero-day detector or production IPS.
   - Untrained algorithms (`decision_tree`, `svm`, `knn`, `logistic_regression`, `naive_bayes`) are unavailable for Standard User inference until explicitly trained by an Administrator on a labeled multi-class dataset.
2. **SHAP Explainability Scope:**
   - `TreeExplainer` supports tree ensembles (`RandomForestClassifier`, `DecisionTreeClassifier`); non-tree models (e.g., `SVC`) return an honest `HTTP 422` unavailable state.
   - `DetectionRecord`s without a valid `TrainedModel` or `PINNED_MODEL_SHA256` fingerprint are rejected (`HTTP 409`).
3. **Dataset-Derived & Synthetic Provenance:**
   - CICIDS2017 CSV records lack wall-clock packet timestamps (`Flow Duration` and `Flow IAT` are relative metrics) and are labeled `dataset_batch` / `provisional` rather than verified live network telemetry.
   - Synthetic lab injections remain labeled `synthetic_lab_injection` / `provisional` and must never be presented as real-world attacks.
4. **Temporal Threat Correlation Limitations:**
   - `ThreatCorrelationEngine` (`v1.0-5in60s`, `60.0s` window, `5` flows, `target_classes={'BruteForce'}`) runs in `simulation` mode with process-local sliding-window buffers; historical evidence is persisted in SQLite (`CorrelationEvidenceRecord`), while NAT traversal and multi-worker correlation are out of scope.
5. **Native Packet Capture (Npcap) Restriction:**
   - Live Npcap packet capture on Windows requires Administrator driver privileges and is not bypassed; `/investigator/live-monitoring` and `/admin-panel/system-health` report inactive capture honestly.
6. **In-Memory Queue & Retry Durability:**
   - `InferenceQueue` (`DEFAULT_QUEUE_CAPACITY=5000`) and `LiveInferenceWorker` (`DEFAULT_MAX_BATCH_SIZE=32`, `DEFAULT_MAX_WAIT_SECONDS=0.05` s, `max_persistence_retries=2`) buffer retries in memory and do not provide durable crash recovery across process restarts.
7. **Environment & Dependency Notes:**
   - Development CORS permits explicit local Vite ports (`5173`, `5174`) and `ML_INFERENCE_ENABLED` defaults to `True` only in `DEBUG=True` runtime; production (`DEBUG=False`) remains fail-closed unless explicitly configured via environment variables.
   - `frontend` carries 1 transitive critical advisory in `cross-spawn@7.0.6` (`@react-three/drei -> cross-env -> cross-spawn`, build/dev tooling only, not bundled in browser runtime) and `131` pre-existing `oxlint` warnings (`0` errors).
