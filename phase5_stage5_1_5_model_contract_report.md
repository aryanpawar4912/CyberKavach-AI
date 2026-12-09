# CyberKavach AI – Stage 5.1.5: Final Model Input and Label Contract Validation Report

## Executive Summary

This report establishes the final, mathematically verified model input and label contract for the CyberKavach AI system. It reconciles the authentic CICIDS2017 preservation dataset, the existing 8-feature Random Forest benchmark artifact (`backend/trained_models/random_forest_1.joblib`), and the live network feature extraction pipeline (`backend/network/capture/feature_extractor.py`).

All evaluations are based on the verified dataset baseline established in Stage 5.1.4:
- **Total Preserved Files**: 8 raw CSV files
- **Total Physical Lines**: 2,830,751
- **Total Header Lines**: 8
- **Total Valid Data Records**: 2,830,743
- **Malformed Records**: 0
- **Empty Records**: 0

Live threat inference remains strictly disabled (`ML_INFERENCE_ENABLED = False`).

---

## 1. Existing Artifact Verification

Inspection of `backend/trained_models/random_forest_1.joblib` confirms the exact estimator architecture and bundle components:

- **File Path**: `backend/trained_models/random_forest_1.joblib`
- **File Size**: 1,760,839 bytes
- **SHA-256 Checksum**: `7ef6b8edd1f7c293c0020e497c620c320adcdbcdf670748e896cce60e4bf1459`
- **Bundle Format**: Python dictionary (`dict`) with keys `['model', 'scaler', 'features', 'classes', 'model_name']`
- **Estimator Class**: `sklearn.ensemble._forest.RandomForestClassifier`
- **Ensemble Hyperparameters**: `n_estimators = 50`, `max_depth = 12`, `random_state = 42`
- **Input Feature Count (`n_features_in_`)**: 8
- **Prediction Methods**:
  - `predict()`: Available (`True`)
  - `predict_proba()`: Available (`True`)
  - `decision_function()`: Unavailable (`False`)
- **Estimator Classes (`model.classes_`)**:
  `['BENIGN', 'BruteForce', 'DDoS', 'PortScan']`
- **Scaler Type**: `sklearn.preprocessing._data.StandardScaler`
- **Scaler Dimensionality**: 8 features (`scaler.n_features_in_ = 8`)
- **Scaler Parameters**:
  - `Scaler mean_`:
    `[1755.28833, 14926.327, 12.9375, 10.0391667, 1218.3537, 499.00073, 25666.6275, 0.143333333]`
  - `Scaler scale_`:
    `[2862.63371, 14794.1344, 3.39464192, 3.0696307, 395.406434, 513.815212, 24647.9994, 0.350412455]`
- **Feature Names in Scaler & Bundle**:
  1. `Destination Port`
  2. `Flow Duration`
  3. `Total Fwd Packets`
  4. `Total Backward Packets`
  5. `Total Length of Fwd Packets`
  6. `Flow IAT Mean`
  7. `Init Win Bytes Fwd`
  8. `SYN Flag Count`

---

## 2. Initial TCP Window Sentinel Compatibility Analysis

### 2.1 The `-1` Sentinel in CICFlowMeter vs. Live Extraction
In the raw CICIDS2017 dataset, `Init_Win_bytes_forward` exhibits three distinct data regimes across the 2,830,743 records:
- **Negative (`-1`)**: 1,001,189 records (35.37%)
- **Zero (`0`)**: 99,771 records (3.52%)
- **Positive (`> 0`)**: 1,729,783 records (61.11%)

1. **Origin of `-1` in CICFlowMeter**:
   In the upstream Java implementation of CICFlowMeter, the forward window accumulator is initialized to `-1`. When a flow contains no TCP packets in the forward direction (e.g. UDP traffic, ICMP messages), or represents a mid-stream TCP flow where no initial window was observed, the variable remains `-1`. It serves as a missing/not-applicable sentinel.
2. **Behavior of Live FlowRecord & FeatureExtractor**:
   In `backend/network/capture/flow_table.py` and `feature_extractor.py`, non-TCP flows (protocol $\neq$ 6) assign `init_win_bytes_fwd = 0`. For TCP flows where an initial forward window is observed, the actual advertised window is recorded.
3. **Distinction of Non-TCP vs. Window = 0**:
   The live extractor currently maps both non-TCP traffic and true zero-window TCP advertisements to `0`.

### 2.2 Model and Tree-Split Reaction to `0` vs. `-1`
To determine whether substituting `0` for the training sentinel `-1` causes misclassification or prediction divergence, all 50 decision trees within `random_forest_1.joblib` were mathematically audited:

- Scaler Mean: $\mu = 25666.6275$
- Scaler Scale: $\sigma = 24647.9994$
- Standardized value for $-1$:
  $$z_{-1} = \frac{-1 - 25666.6275}{24647.9994} = -1.04136758$$
- Standardized value for $0$:
  $$z_{0} = \frac{0 - 25666.6275}{24647.9994} = -1.04132701$$
- Difference in standardized space:
  $$\Delta z = 4.057 \times 10^{-5}$$

**Tree Split Audit Results**:
- Total splits across all 50 trees on feature `Init Win Bytes Fwd`: **678 splits**
- **Splits between $z_{-1}$ and $z_{0}$**: **0 (Zero)**
- Minimum split threshold in the forest (raw equivalent): **4,608.0**
- Maximum split threshold in the forest (raw equivalent): **47,367.5**

**Conclusion**:
Because the lowest split threshold in the entire Random Forest is **4,608.0**, any input value $\le 4608$ (including $-1$, $0$, or small window sizes) follows the exact same left branch in every single tree in the forest. Substituting $0$ for $-1$ produces **zero change** in tree traversal, probabilities, or predicted classes.

### 2.3 Recommended Normalization Contract
- **For Current Benchmark Inference**: The current mapping of non-TCP flows to $0$ is **safe and functionally identical** to passing $-1$.
- **For Future Retraining**: To maintain strict mathematical provenance, feature extractors and training pipelines should standardize non-TCP flows to a consistent sentinel (such as $-1$ or an explicit missing indicator) prior to fitting or scaling.

---

## 3. Full Label Mapping Audit

The verified 2,830,743 data records contain 15 unique raw class labels. The benchmark artifact recognizes exactly four classes: `BENIGN`, `BruteForce`, `DDoS`, and `PortScan`.

### 3.1 Raw Label Inventory and Proposed Mapping Taxonomy

| Raw Label | Record Count | % of Dataset | Target Class | Semantic Category | Mapping Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `BENIGN` | 2,273,097 | 80.2999% | `BENIGN` | Normal Traffic | **Retained** (Exact match) |
| `DoS Hulk` | 231,073 | 8.1630% | *Excluded* | Single-source Volumetric DoS | **Excluded** from 4-class |
| `PortScan` | 158,930 | 5.6144% | `PortScan` | Reconnaissance / Probing | **Retained** (Exact match) |
| `DDoS` | 128,027 | 4.5227% | `DDoS` | Distributed Denial of Service | **Retained** (Exact match) |
| `DoS GoldenEye` | 10,293 | 0.3636% | *Excluded* | Single-source HTTP Keep-Alive DoS | **Excluded** from 4-class |
| `FTP-Patator` | 7,938 | 0.2804% | `BruteForce` | Protocol Credential Brute Force | **Retained** (Aggregated into BruteForce) |
| `SSH-Patator` | 5,897 | 0.2083% | `BruteForce` | Protocol Credential Brute Force | **Retained** (Aggregated into BruteForce) |
| `DoS slowloris` | 5,796 | 0.2048% | *Excluded* | Low-and-Slow Application DoS | **Excluded** from 4-class |
| `DoS Slowhttptest` | 5,499 | 0.1943% | *Excluded* | Slow Request Body/Read DoS | **Excluded** from 4-class |
| `Bot` | 1,966 | 0.0695% | *Excluded* | Command & Control / Heartbeat | **Excluded** (Do NOT map to BruteForce) |
| `Web Attack  Brute Force` | 1,507 | 0.0532% | `BruteForce` | Web Application Login Brute Force | **Retained** (Aggregated into BruteForce) |
| `Web Attack  XSS` | 652 | 0.0230% | *Excluded* | Cross-Site Scripting Injection | **Excluded** from 4-class |
| `Infiltration` | 36 | 0.0013% | *Excluded* | Post-exploitation / Privilege Escalation | **Excluded** from 4-class |
| `Web Attack  Sql Injection` | 21 | 0.0007% | *Excluded* | Database Query Injection | **Excluded** from 4-class |
| `Heartbleed` | 11 | 0.0004% | *Excluded* | TLS Memory Leak Exploit | **Excluded** from 4-class |

### 3.2 Aggregation and Retention Calculations

#### Strict 4-Class Benchmark Taxonomy (Pure Semantics)
- `BENIGN`: 2,273,097 (80.2999%)
- `PortScan`: 158,930 (5.6144%)
- `DDoS`: 128,027 (4.5227%)
- `BruteForce`:
  $$7,938 \text{ (FTP)} + 5,897 \text{ (SSH)} + 1,507 \text{ (Web)} = 15,342 \text{ (0.5420\%)}$$
- **Total Retained for 4-Class Evaluation**:
  $$2,273,097 + 158,930 + 128,027 + 15,342 = \mathbf{2,575,396} \quad (\mathbf{90.9796\%})$$
- **Total Excluded**:
  $$231,073 + 10,293 + 5,796 + 5,499 + 1,966 + 652 + 36 + 21 + 11 = \mathbf{255,347} \quad (\mathbf{9.0204\%})$$
- **Reconciliation**:
  $$2,575,396 + 255,347 = 2,830,743 \quad (100.0\%)$$

### 3.3 Semantic Risk Analysis of Mapping Choices

1. **`Bot` $\to$ `BruteForce` (CRITICAL RISK - REJECTED)**:
   Mapping `Bot` (1,966 records) to `BruteForce` is semantically flawed. In CICIDS2017, the Botnet scenario (Friday morning) represents ARES command-and-control (C2) beaconing, centralized controller check-ins, and automated scanning. Credential brute-forcing (FTP-Patator, SSH-Patator) consists of rapid dictionary authentication attempts with repeated error packets. Merging Bot into BruteForce forces the model to treat periodic C2 communication as password guessing, degrading detection precision and corrupting decision boundaries. `Bot` must be **excluded** from the 4-class evaluation.
2. **`DoS` Variants $\to$ `DDoS` (HIGH RISK - REJECTED)**:
   DoS variants (`DoS Hulk`, `DoS GoldenEye`, `DoS slowloris`, `DoS Slowhttptest`, totaling 252,661 records) were generated on Wednesday using a single attacker machine against a web server. DDoS (128,027 records) was generated on Friday afternoon using LOIC/HOIC across multiple bot machines. Collapsing DoS into DDoS would inflate the DDoS class by nearly 200% with single-source traffic profiles, contaminating the distributed traffic feature space. DoS variants must be **excluded** from 4-class DDoS evaluation.
3. **`Web Attack` Variants, `Infiltration`, and `Heartbleed`**:
   Application-layer vulnerabilities (XSS, SQL Injection), host compromise (Infiltration), and protocol buffer over-read (Heartbleed) cannot be semantically classified as PortScan, BruteForce, or DDoS. They must be cleanly **excluded** during 4-class model benchmarking.

---

## 4. Complete Eight-Feature Statistics

Computed via chunked streaming across all **2,830,743** valid records:

| Feature Name | Count | Missing | Invalid | Min | Max | Mean | Std (Sample) | Median | 25th % | 75th % |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Destination Port** | 2,830,743 | 0 | 0 | 0.0 | 65,535.0 | 8,071.4825 | 18,283.6322 | 80.0 | 53.0 | 443.0 |
| **Flow Duration** | 2,830,743 | 0 | 0 | -13.0 | 119,999,998.0 | 14,785,663.9295 | 33,653,744.0859 | 31,316.0 | 155.0 | 3,204,828.5 |
| **Total Fwd Packets** | 2,830,743 | 0 | 0 | 1.0 | 219,759.0 | 9.3612 | 749.6728 | 2.0 | 2.0 | 5.0 |
| **Total Backward Packets** | 2,830,743 | 0 | 0 | 0.0 | 291,922.0 | 10.3938 | 997.3883 | 2.0 | 1.0 | 4.0 |
| **Total Length of Fwd Packets** | 2,830,743 | 0 | 0 | 0.0 | 12,900,000.0 | 549.3024 | 9,993.5892 | 62.0 | 12.0 | 187.0 |
| **Flow IAT Mean** | 2,830,743 | 0 | 0 | -13.0 | 120,000,000.0 | 1,298,448.7087 | 4,507,944.1738 | 11,438.8421 | 63.6667 | 337,426.6 |
| **Init Win Bytes Fwd** | 2,830,743 | 0 | 0 | -1.0 | 65,535.0 | 6,989.8374 | 14,338.7258 | 251.0 | -1.0 | 8,192.0 |
| **SYN Flag Count** | 2,830,743 | 0 | 0 | 0.0 | 1.0 | 0.0464 | 0.2105 | 0.0 | 0.0 | 0.0 |

---

## 5. Final Feature Compatibility Matrix

| # | Raw CSV Header | Artifact Feature Name | Live Extractor Source | Unit | Data Type | Directionality | Missing Semantics | Compatibility Verdict | Future Correction |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `Destination Port` | `Destination Port` | `flow.responder_port` | Port [0–65535] | `int64` | Responder | None | **Compatible** | None required |
| 2 | `Flow Duration` | `Flow Duration` | `(last - first) * 1e6` | $\mu s$ | `float64` | Bidirectional | Live clamps $\ge 0.0$; CSV has $-13 \mu s$ jitter | **Compatible** | None required |
| 3 | `Total Fwd Packets` | `Total Fwd Packets` | `flow.fwd_packets` | Count | `int64` | Forward | $\ge 1$ | **Compatible** | None required |
| 4 | `Total Backward Packets` | `Total Backward Packets` | `flow.bwd_packets` | Count | `int64` | Backward | $\ge 0$ | **Compatible** | None required |
| 5 | `Total Length of Fwd Packets` | `Total Length of Fwd Packets` | `flow.fwd_bytes` | Bytes | `float64` | Forward | $\ge 0$ | **Compatible** | None required |
| 6 | `Flow IAT Mean` | `Flow IAT Mean` | `(last - first) / (N - 1) * 1e6` | $\mu s$ | `float64` | Bidirectional | Live clamps $\ge 0.0$; CSV has $-13 \mu s$ jitter | **Compatible** | None required |
| 7 | `Init_Win_bytes_forward` | `Init Win Bytes Fwd` | `flow.init_win_bytes_fwd` | Bytes [0–65535] | `int64` | Forward | CSV: $-1$; Live: $0$ for non-TCP | **Functionally Compatible** (Tree splits $\ge 4608$) | Standardize non-TCP sentinel in future retraining |
| 8 | `SYN Flag Count` | `SYN Flag Count` | `flow.syn_flags` | Count | `int64` | Bidirectional | $0$ for non-TCP | **Compatible** | None required |

---

## 6. Final Recommendations and Decisions

| Dimension | Verdict | Justification |
| :--- | :---: | :--- |
| **1. Artifact Structural Compatibility** | **VERIFIED** | Model, scaler, feature dimensions (8), feature names, and probability prediction are fully verified on disk. |
| **2. Initial TCP Window Compatibility** | **VERIFIED** | Mathematical analysis of all 50 ensemble trees confirms 0 splits between $-1$ and $0$. Small window/sentinel divergence does not alter inference paths. |
| **3. Label Mapping Correctness** | **CONDITIONAL GO** | **GO** when using the strict 4-class taxonomy (BENIGN, BruteForce [FTP/SSH/Web], DDoS, PortScan) with 2,575,396 records (90.98%). **NO-GO** for merging Bot or DoS into BruteForce/DDoS. |
| **4. Dataset Feature Suitability** | **VERIFIED** | All 8 features are present, non-null, and clean across 2,830,743 preservation records. |
| **5. Offline Model Evaluation Readiness** | **GO** | System is ready to proceed to Phase 5.2 offline evaluation using the strict 4-class evaluation dataset. |
| **6. Live Inference Readiness** | **NO-GO** | Live threat detection must remain disabled (`ML_INFERENCE_ENABLED = False`) until offline evaluation metrics and alert threshold validations complete successfully in Phase 5.2. |

---

**Report Status**: COMPLETED  
**Implementation Stage 5.2**: STOPPED (Awaiting user authorization)
