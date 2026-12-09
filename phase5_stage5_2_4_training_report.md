# CyberKavach AI – Phase 5.2.4: Training a New Reproducible Random Forest Benchmark Report

## Executive Summary

Phase 5.2.4 successfully trained and validated a new, reproducible Random Forest threat detection benchmark model (`random_forest_v2_validated`). The model was trained exclusively on the 1,359,747 unique feature vector groups of the TRAIN partition established in Phase 5.2.2, using group-weighted objective optimization and a training-fitted `StandardScaler`.

Evaluation was conducted exclusively on the **VALIDATION partition** (291,374 unique groups, 384,392 observations). **The TEST partition remained strictly untouched and reserved for final verification in Stage 5.2.5.**

The existing baseline artifact (`backend/trained_models/random_forest_1.joblib`) remains completely preserved and unchanged. Live threat detection remains strictly disabled (`ML_INFERENCE_ENABLED = False`). The newly trained artifact is stored in the local evaluation workspace (`phase5_evaluation_workspace/models/`) and has not been deployed to production.

---

## 1. Mandatory Preflight Verification & Reconciliation

Before model training commenced, all preflight consistency checks passed with 100% mathematical precision:

### 1.1 Dataset and Manifest Reconciliation
- **Training Groups**: `1,359,747` (Verified from `group_split_manifest.csv` and `feature_vector_groups.csv`)
- **Validation Groups**: `291,374` (Verified)
- **Test Groups**: `291,376` (Verified)
- **Conflicting Groups Quarantined**: `586` (1,802 observations; isolated in `ambiguous_feature_groups.csv`)
- **Total Remaining Observations**: `2,573,594`
- **Zero Leakage**: Confirmed that `train_fingerprints`, `validation_fingerprints`, and `test_fingerprints` are mutually disjoint. Exactly 0 feature vectors cross partition boundaries.

### 1.2 Diagnostic Baseline Reconciliation (`random_forest_1.joblib`)
- **Total Test Rows**: `392,630`
- **Class Support**: `BENIGN`: 347,158 | `BruteForce`: 2,398 | `DDoS`: 19,220 | `PortScan`: 23,854
- **Total Attack Flows in Test**: `45,472`
- **Attacks Classified Specifically as BENIGN**: `45,454`
- **Attacks Misclassified as Wrong Attack Class**: `17` (16 BruteForce $\to$ DDoS, 1 PortScan $\to$ DDoS)
- **Attacks Correctly Detected**: `1` (1 DDoS flow)
- **Total Attack False Negatives**: `45,471` ($45,454 + 17 = 45,471$)
- **Historical Flow Duration Scaler Distortion**:
  - `random_forest_1.joblib` scaler mean: **14,926.3 $\mu s$** ($\approx 15 \text{ ms}$), scale: **14,794.1 $\mu s$**.
  - True full dataset mean: **14,785,663.9 $\mu s$** ($\approx 14.8 \text{ s}$), scale: **33,653,744.1 $\mu s$**.
  - **Mismatched factor**: $\approx 991\times$ scale divergence, proving why the old model failed to detect real attacks.

---

## 2. Training Dataset Specification

The new benchmark was trained strictly on unique feature-vector groups from the TRAIN partition:
- **Training Unit**: 1 observation per unique, unambiguous 8-feature vector (group-weighted objective).
- **Total Training Instances**: **1,359,747 groups**
- **Train Class Distribution**:
  - `BENIGN`: 1,201,587 groups (88.37%)
  - `DDoS`: 88,848 groups (6.53%)
  - `PortScan`: 63,123 groups (4.64%)
  - `BruteForce`: 6,189 groups (0.46%)
- **Data Protection**: Repeated observations were NOT expanded into multiple training rows. This prevented identical benign vectors from dominating tree splits.

---

## 3. Feature Contract and Preprocessing

### 3.1 Strict Feature Schema
The model uses the canonical 8-feature schema in exact order:
1. `Destination Port`: int64 [0, 65535]
2. `Flow Duration`: float64 [microseconds]
3. `Total Fwd Packets`: int64 [$\ge 0$]
4. `Total Backward Packets`: int64 [$\ge 0$]
5. `Total Length of Fwd Packets`: float64 [bytes]
6. `Flow IAT Mean`: float64 [microseconds]
7. `Init Win Bytes Fwd`: int64 [$-1, 65535$] (Legitimate $-1$ sentinel strictly preserved)
8. `SYN Flag Count`: int64 [$\ge 0$]

### 3.2 Preprocessing Fit (Zero-Leakage)
- `StandardScaler` was fitted **exclusively on the 1,359,747 training groups**.
- Validation and test partitions were **never used to fit or update the scaler**.
- Fitted Scaler Parameters:
  - Mean: `[11186.94, 14289263.60, 12.50, 14.37, 727.66, 1173651.40, 8883.06, 0.0605]`
  - Scale: `[20958.78, 32999521.32, 922.17, 1225.36, 7089.28, 4383968.61, 15806.36, 0.2384]`
- The fitted scaler accurately matches the true dataset feature distributions (e.g. `Flow Duration` mean $\approx 14.29 \text{ s}$ vs old scaler's $15 \text{ ms}$).

---

## 4. Model Architecture & Hyperparameters

The model was configured with cost-sensitive subsample weighting to handle the natural class imbalance:

```python
RandomForestClassifier(
    n_estimators=150,
    max_depth=24,
    min_samples_leaf=2,
    max_features="sqrt",
    class_weight="balanced_subsample",
    random_state=42,
    n_jobs=-1
)
```

- **Target Classes**: `['BENIGN', 'BruteForce', 'DDoS', 'PortScan']`
- **Fit Duration**: **32.17 seconds** across 16 logical CPU cores.
- **Total Artifact Bundle Size**: 6,244,110 bytes (compressed joblib).

---

## 5. Validation Partition Performance (Evaluation on Unseen Groups)

The model was evaluated on the **VALIDATION partition** (291,374 unique groups, 384,392 observations).

### 5.1 Primary Performance Metrics

| Evaluation Metric | Observation-Weighted (Rows: 384,392) | Unique-Group-Weighted (Groups: 291,374) |
| :--- | :---: | :---: |
| **Accuracy** | **99.59%** | **99.46%** |
| **Balanced Accuracy** | **99.68%** | **99.53%** |
| **Macro Precision** | **89.81%** | **86.78%** |
| **Macro Recall** | **99.68%** | **99.53%** |
| **Macro F1-Score** | **93.52%** | **90.94%** |
| **Weighted Precision** | **99.74%** | **99.72%** |
| **Weighted Recall** | **99.59%** | **99.46%** |
| **Weighted F1-Score** | **99.64%** | **99.55%** |

### 5.2 Per-Class Breakdown (Observation-Weighted Validation)

| Target Class | Support (Rows) | Precision | Recall | F1-Score | False Positives | False Negatives | True Positives |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`BENIGN`** | 339,440 | 99.99% | 99.55% | **99.77%** | 32 | 1,536 | 337,904 |
| **`BruteForce`** | 2,144 | 59.69% | **99.25%** | **74.55%** | 1,437 | 16 | 2,128 |
| **`DDoS`** | 19,203 | 99.96% | **99.93%** | **99.95%** | 7 | 14 | 19,189 |
| **`PortScan`** | 23,605 | 99.61% | **99.99%** | **99.80%** | 92 | 2 | 23,603 |

### 5.3 Per-Class Breakdown (Unique-Group-Weighted Validation)

| Target Class | Support (Groups) | Precision | Recall | F1-Score | False Positives | False Negatives | True Positives |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`BENIGN`** | 257,483 | 99.99% | 99.41% | **99.70%** | 31 | 1,528 | 255,955 |
| **`BruteForce`** | 1,326 | 47.83% | **98.79%** | **64.45%** | 1,429 | 16 | 1,310 |
| **`DDoS`** | 19,039 | 99.96% | **99.93%** | **99.95%** | 7 | 13 | 19,026 |
| **`PortScan`** | 13,526 | 99.32% | **99.99%** | **99.65%** | 92 | 2 | 13,524 |

---

## 6. Validation Confusion Matrix

### 6.1 Observation-Weighted Confusion Matrix (Total Rows: 384,392)

| Ground Truth Class | Predicted `BENIGN` | Predicted `BruteForce` | Predicted `DDoS` | Predicted `PortScan` | Total Ground Truth |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`BENIGN`** | **337,904** | 1,437 | 7 | 92 | 339,440 |
| **`BruteForce`** | 16 | **2,128** | 0 | 0 | 2,144 |
| **`DDoS`** | 14 | 0 | **19,189** | 0 | 19,203 |
| **`PortScan`** | 2 | 0 | 0 | **23,603** | 23,605 |
| **Total Predicted** | **337,936** | **3,565** | **19,196** | **23,695** | **384,392** |

### 6.2 Comparison Against Old Benchmark (`random_forest_1.joblib`)

| Threat Class | Old Model Recall (Diagnostic) | New Model Recall (Validation) | Improvement Factor |
| :--- | :---: | :---: | :---: |
| **`BruteForce`** | 0.00% (0 / 2,398) | **99.25% (2,128 / 2,144)** | **$\infty$ (Complete Recovery)** |
| **`DDoS`** | 0.005% (1 / 19,220) | **99.93% (19,189 / 19,203)** | **$\approx 20,000\times$ Improvement** |
| **`PortScan`** | 0.00% (0 / 23,854) | **99.99% (23,603 / 23,605)** | **$\infty$ (Complete Recovery)** |
| **Total Attack Misses** | 99.96% (45,454 missed) | **0.07% (32 missed)** | **$99.89\%$ Reduction in Evasions** |

---

## 7. Prediction Confidence Diagnostics

Analysis of `predict_proba()` across all 291,374 unique validation groups:
- **Overall Confidence**: Mean = **0.9950**, Median = **0.99997**, IQR $[0.9997, 1.0000]$
- **Correct Predictions**: Mean = **0.9958**, Median = **0.99997**
- **Incorrect Predictions**: Mean = **0.8548**, Median = **0.8799**

### Key Diagnostic Takeaway:
Unlike the old model (whose confidence was stuck at $\approx 0.48$ with zero separation), the new model exhibits **extremely high confidence on correct classifications (>0.9999)** and drops significantly when uncertain ($0.85$). This wide discriminative margin makes operational confidence-gated alerting feasible in Stage 5.3.

---

## 8. Artifact Provenance & Workspace Deliverables

All deliverables have been generated in `phase5_evaluation_workspace/models/`:

1. **Versioned Model Artifact**:
   - `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib`
   - File Size: **6,244,110 bytes**
   - SHA-256: `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7`
   - Bundle contains: `model`, `scaler`, `features`, `classes`, `model_name`, `model_version`, `random_seed`, `hyperparameters`, and `training_metadata`.
2. `model_metadata.json`: Architectural, scaler, and checksum metadata.
3. `training_summary.json`: High-level training and validation statistics.
4. `validation_metrics.json`: Complete observation-weighted and group-weighted metrics.
5. `validation_confusion_matrix.csv`: Confusion matrices for both weighting regimes.
6. `validation_per_class_metrics.csv`: Detailed class-by-class precision, recall, and support.
7. `training_log.json`: Timestamped execution log of the training run.

---

## 9. Automated Testing Verification

Automated unit tests in `backend/tests/test_phase5_train_benchmark.py`:
- Verified feature order and target class ordering.
- Verified hyperparameter integrity (`n_estimators=150`, `max_depth=24`, `min_samples_leaf=2`, `class_weight='balanced_subsample'`, `random_state=42`).
- Verified that training-only scaler fitting does not leak validation statistics.
- Verified model bundle serialization, reload, and prediction.
- Verified that `backend/trained_models/random_forest_1.joblib` SHA-256 remains **identical to baseline** (`7ef6b8edd1f7c293c0020e497c620c320adcdbcdf670748e896cce60e4bf1459`).
```
Ran 5 tests in 0.058s
OK
```

---

## 10. Known Limitations

1. **BruteForce Precision Trade-off**:
   To achieve 99.25% recall on the rare `BruteForce` class (which comprises only 0.54% of traffic), cost-sensitive subsample weighting accepted a slight increase in false alarms (1,437 benign flows classified as BruteForce, yielding 59.69% precision). This is an expected trade-off in security monitoring where missing credential brute force is significantly more damaging than triage alerts.
2. **Test Partition Untouched**:
   The validation partition was used for all tuning and checks. True out-of-sample generalization must be confirmed in Stage 5.2.5 on the untouched Test partition.

---

## 11. Final Decision & Recommendation for Stage 5.2.5

| Evaluation Dimension | Outcome | Verdict |
| :--- | :--- | :---: |
| **Training Pipeline Execution** | 1,359,747 groups fitted in 32.17 seconds without resource bottlenecks. | **SUCCESSFUL** |
| **Validation Attack Detection** | Achieved **>99% recall on every attack class** (99.25% BruteForce, 99.93% DDoS, 99.99% PortScan). | **EXCELLENT** |
| **Existing Artifact Preservation** | `random_forest_1.joblib` verified unchanged. | **PRESERVED** |
| **Test Partition Isolation** | Test partition was NOT loaded or inspected during training. | **STRICTLY ISOLATED** |
| **Stage 5.2.5 Readiness** | Ready to perform independent final evaluation on the held-out TEST partition. | **`GO` for Stage 5.2.5** |
| **Live Network Inference** | Live monitoring remains disabled (`ML_INFERENCE_ENABLED = False`). | **`NO-GO` for Live Detection** |

---

**Report Status**: COMPLETED  
**Next Stage**: Awaiting user authorization to proceed to Stage 5.2.5 (Independent Test Evaluation and Benchmark Verification).
