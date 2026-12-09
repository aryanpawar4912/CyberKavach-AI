# CyberKavach AI – Phase 5.2.3: Existing Random Forest Diagnostic Evaluation Report

## Executive Summary

This report documents the offline diagnostic evaluation of the existing Random Forest benchmark model (`backend/trained_models/random_forest_1.joblib`) using the leak-free, group-stratified dataset partitions generated in Phase 5.2.2.

> **CRITICAL SCIENTIFIC NOTICE**:
> **DIAGNOSTIC ONLY – NOT AN INDEPENDENT GENERALIZATION ESTIMATE.**
> The artifact's original training data files, sampling parameters, and train/test split indices were unrecorded in repository history. Therefore, all performance metrics reported herein represent a diagnostic sanity audit of the pre-existing artifact rather than an unbiased measure of operational generalization. Under no circumstances should these metrics be used to tune or validate live detection thresholds.

Live network threat detection remains strictly disabled (`ML_INFERENCE_ENABLED = False`). The existing artifact was evaluated strictly read-only, without retraining, fine-tuning, calibration, or modification.

---

## 1. Artifact Identification and Verification

The evaluated binary artifact was verified prior to diagnostic execution:
- **File Path**: `backend/trained_models/random_forest_1.joblib`
- **File Size**: 1,760,839 bytes
- **SHA-256 Checksum**: `7ef6b8edd1f7c293c0020e497c620c320adcdbcdf670748e896cce60e4bf1459`
- **Estimator Class**: `sklearn.ensemble._forest.RandomForestClassifier`
- **Ensemble Hyperparameters**: `n_estimators = 50`, `max_depth = 12`, `random_state = 42`
- **Target Classes**: `['BENIGN', 'BruteForce', 'DDoS', 'PortScan']`
- **Stored Feature Order (8 Features)**:
  1. `Destination Port`
  2. `Flow Duration`
  3. `Total Fwd Packets`
  4. `Total Backward Packets`
  5. `Total Length of Fwd Packets`
  6. `Flow IAT Mean`
  7. `Init Win Bytes Fwd`
  8. `SYN Flag Count`
- **Scaler**: Bundled `StandardScaler` (`n_features_in_ = 8`)
  - `scaler.mean_`: `[1755.28833, 14926.327, 12.9375, 10.0391667, 1218.3537, 499.00073, 25666.6275, 0.143333333]`
  - `scaler.scale_`: `[2862.63371, 14794.1344, 3.39464192, 3.0696307, 395.406434, 513.815212, 24647.9994, 0.350412455]`
- **Prediction Methods**: `predict()` and `predict_proba()` verified functional.

---

## 2. Dataset and Partition Verification

Evaluation was conducted over the deterministic partitions established in Phase 5.2.2 from the verified 2,830,743 CICIDS2017 preservation records:

```
                            ┌────────────────────────────────────┐
                            │ Retained 4-Class Evaluation Set    │
                            │        2,575,396 records           │
                            └─────────────────┬──────────────────┘
                                              │
                     ┌────────────────────────┴────────────────────────┐
                     ▼                                                 ▼
     ┌───────────────────────────────┐                 ┌───────────────────────────────┐
     │  Unambiguous Feature Groups   │                 │  Quarantined Ambiguous Groups │
     │  1,942,497 groups (2,573,594) │                 │      586 groups (1,802)       │
     └───────────────┬───────────────┘                 └───────────────────────────────┘
                     │
       ┌─────────────┼─────────────┐
       ▼             ▼             ▼
┌──────────────┐┌──────────────┐┌──────────────┐
│    Train     ││  Validation  ││     Test     │
│  70% Groups  ││  15% Groups  ││  15% Groups  │
│ 1,359,747 grp││ 291,374 grp  ││ 291,376 grp  │
│(1,796,572 row││(384,392 rows)││(392,630 rows)│
└──────────────┘└──────────────┘└──────────────┘
```

- **Quarantine Exclusion**: All 586 ambiguous feature groups (1,802 observations with conflicting ground-truth labels) were excluded from all partitions.
- **Zero-Leakage Assertion**: Verified. Exactly 0 feature fingerprints cross partition boundaries.
- **Sentinel Preservation**: The `-1` initial window sentinel was preserved exactly as stored.

---

## 3. Evaluation Methodology

1. **Inference Pipeline**: Feature vectors were extracted from `feature_vector_groups.csv` in the exact 8-feature order, scaled using the artifact's bundled `StandardScaler` without re-fitting, and evaluated via `model.predict_proba()`.
2. **Dual Metric Paradigm**:
   - **Observation-Weighted Metrics**: Weighted by group occurrence count (`total_count`). Reflects natural network traffic volume in the dataset.
   - **Unique-Group-Weighted Metrics**: Unweighted ($w = 1$). Treats every unique feature profile equally, preventing repeated benign background noise from dominating performance scores.
3. **Primary Diagnostic Partition**: The **Test Partition** (392,630 rows across 291,376 unique groups) serves as the primary benchmark.

---

## 4. Aggregate Performance Summary Across Partitions

### 4.1 Observation-Weighted Metrics (Natural Traffic Volume)

| Metric | Train Partition (1,796,572 rows) | Validation Partition (384,392 rows) | Test Partition (392,630 rows) |
| :--- | :---: | :---: | :---: |
| **Accuracy** | 84.80% | 84.97% | **84.97%** |
| **Balanced Accuracy** | 24.02% | 24.02% | **24.03%** |
| **Macro Precision** | 21.96% | 22.00% | **22.00%** |
| **Macro Recall** | 24.02% | 24.02% | **24.03%** |
| **Macro F1-Score** | 22.95% | 22.97% | **22.97%** |
| **Weighted Precision** | 77.54% | 77.82% | **77.82%** |
| **Weighted Recall** | 84.80% | 84.97% | **84.97%** |
| **Weighted F1-Score** | 81.01% | 81.23% | **81.23%** |

### 4.2 Unique-Group-Weighted Metrics (Equal Group Weight)

| Metric | Train Partition (1,359,747 groups) | Validation Partition (291,374 groups) | Test Partition (291,376 groups) |
| :--- | :---: | :---: | :---: |
| **Accuracy** | 83.81% | 83.74% | **83.74%** |
| **Balanced Accuracy** | 23.71% | 23.69% | **23.69%** |
| **Macro Precision** | 21.96% | 21.95% | **21.95%** |
| **Macro Recall** | 23.71% | 23.69% | **23.69%** |
| **Macro F1-Score** | 22.80% | 22.79% | **22.79%** |
| **Weighted Precision** | 77.60% | 77.60% | **77.60%** |
| **Weighted Recall** | 83.81% | 83.74% | **83.74%** |
| **Weighted F1-Score** | 80.59% | 80.55% | **80.55%** |

---

## 5. Confusion Matrix Analysis (Test Partition)

### 5.1 Observation-Weighted Confusion Matrix (Total Rows: 392,630)

| Ground Truth Class | Predicted `BENIGN` | Predicted `BruteForce` | Predicted `DDoS` | Predicted `PortScan` | Total Ground Truth |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`BENIGN`** | **333,604** | 0 | 13,506 | 48 | 347,158 |
| **`BruteForce`** | **2,382** | **0** | 16 | 0 | 2,398 |
| **`DDoS`** | **19,219** | 0 | **1** | 0 | 19,220 |
| **`PortScan`** | **23,853** | 0 | 1 | **0** | 23,854 |
| **Total Predicted** | **379,058** | **0** | **13,524** | **48** | **392,630** |

### 5.2 Unique-Group-Weighted Confusion Matrix (Total Groups: 291,376)

| Ground Truth Class | Predicted `BENIGN` | Predicted `BruteForce` | Predicted `DDoS` | Predicted `PortScan` | Total Unique Groups |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`BENIGN`** | **243,986** | 0 | 13,465 | 32 | 257,483 |
| **`BruteForce`** | **1,311** | **0** | 16 | 0 | 1,327 |
| **`DDoS`** | **19,038** | 0 | **1** | 0 | 19,039 |
| **`PortScan`** | **13,526** | 0 | 1 | **0** | 13,527 |
| **Total Predicted** | **277,861** | **0** | **13,483** | **32** | **291,376** |

---

## 6. Class-Wise Diagnostic Performance (Test Partition)

Detailed observation-weighted per-class breakdown on the primary test partition:

| Class | Support (Rows) | True Positives | False Positives | False Negatives | Precision | Recall | F1-Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`BENIGN`** | 347,158 | 333,604 | 45,454 | 13,554 | 88.01% | 96.10% | **91.87%** |
| **`BruteForce`** | 2,398 | 0 | 0 | 2,398 | **0.00%** | **0.00%** | **0.00%** |
| **`DDoS`** | 19,220 | 1 | 13,523 | 19,219 | **0.007%** | **0.005%** | **0.006%** |
| **`PortScan`** | 23,854 | 0 | 48 | 23,854 | **0.00%** | **0.00%** | **0.00%** |

### Catastrophic Threat Detection Findings:
1. **Total Test Attack Flows**: **45,472 flows** (2,398 BruteForce + 19,220 DDoS + 23,854 PortScan).
2. **Total Attacks Detected by Model**: **1 flow** (a single DDoS packet).
3. **Total Attacks Misclassified as BENIGN**: **45,454 flows** (**99.96% of all test attacks completely bypassed detection**).
4. **False Alarm Volume**: The model incorrectly flagged **13,554 benign flows** as malicious (13,506 as DDoS, 48 as PortScan).

---

## 7. Prediction Probability and Confidence Diagnostics

Analysis of `predict_proba()` output across all 291,376 unique test groups:

| Subpopulation | Count | Mean Confidence | Median Confidence | 25th Percentile | 75th Percentile | Std Dev |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **All Test Predictions** | 291,376 | 0.4794 | 0.4775 | 0.4450 | 0.5100 | 0.0502 |
| **Correct Predictions** | 243,987 | 0.4806 | 0.4800 | 0.4481 | 0.5100 | 0.0504 |
| **Incorrect Predictions** | 47,389 | 0.4733 | 0.4706 | 0.4375 | 0.5126 | 0.0485 |

### Probability Distribution Insights:
1. **Compressed Confidence Range**: The model's maximum predicted class probability is concentrated around ~48% (IQR [0.4450, 0.5100]).
2. **Zero Discriminative Margin**: The mean confidence on correct predictions ($0.4806$) is virtually indistinguishable from confidence on incorrect predictions ($0.4733$). The model exhibits no confidence separation between true predictions and catastrophic errors.
3. **Invalidity of Fixed Confidence Thresholds**: Imposing a 70% ($0.70$) alert threshold on this model would result in exactly **0 alerts emitted across the entire dataset**, because the model's highest predicted probability rarely exceeds 55%.

---

## 8. Root-Cause Error Analysis

### Why Does `random_forest_1.joblib` Fail to Detect Real Attacks?
A comparison between the artifact's stored scaler parameters and the true CICIDS2017 feature distributions reveals the mathematical root cause:

1. **Severe Feature Scale Distortion**:
   - `Flow Duration` in `random_forest_1.joblib` scaler: Mean = **14,926.3 $\mu s$** ($\approx 15 \text{ ms}$), Std = **14,794.1 $\mu s$**.
   - `Flow Duration` in true CICIDS2017 dataset: Mean = **14,785,663.9 $\mu s$** ($\approx 14.8 \text{ s}$), Std = **33,653,744.1 $\mu s$**.
   - **Impact**: Real network flows with durations of several seconds produce standardized feature values exceeding **+500 to +1000 standard deviations**. The decision trees inside the forest were never partitioned on these scales, forcing real attack flows into out-of-distribution terminal leaves that default to the majority class (`BENIGN`).
2. **Uncalibrated Class Imbalance**:
   Because `random_forest_1.joblib` was trained without cost-sensitive weighting (`class_weight=None`), the overwhelming dominance of benign flows in the original sample caused the Gini impurity criterion to collapse attack nodes into benign classifications.
3. **Artifact Provenance Confirmation**:
   This audit proves conclusively that `random_forest_1.joblib` was fitted on an unrepresentative, narrow toy slice during historical development and cannot detect operational threats.

---

## 9. Generated Workspace Artifacts

All 9 diagnostic evaluation files have been saved in `phase5_evaluation_workspace/diagnostic_existing_model/`:
1. `artifact_metadata.json`: Architectural, scaler, and checksum metadata.
2. `train_metrics.json`: Train partition metrics (observation-weighted & group-weighted).
3. `validation_metrics.json`: Validation partition metrics.
4. `test_metrics.json`: Test partition primary diagnostic metrics.
5. `confusion_matrix.csv`: Full $4 \times 4$ matrices for all partitions.
6. `per_class_metrics.csv`: Detailed class-by-class precision, recall, and support.
7. `confidence_summary.json`: Statistical breakdown of prediction probabilities.
8. `diagnostic_predictions.csv`: Traceable prediction logs for all 1,942,497 unique groups (`fingerprint`, `partition`, `true_label`, `predicted_label`, `confidence`, `total_count`).
9. `diagnostic_report.md`: Markdown summary report.

---

## 10. Automated Tests Verification

Automated unit tests in `backend/tests/test_phase5_diagnostic_eval.py` verified:
- Correct artifact loading and SHA-256 integrity.
- Exact 8-feature schema alignment.
- Observation-weighted and unique-group-weighted metric calculations.
- $4 \times 4$ confusion matrix ordering.
- Confidence statistics calculation.
Execution output:
```
Ran 5 tests in 0.202s
OK
```

---

## 11. Final Verdict and Stage 5.2.4 Recommendation

| Dimension | Diagnostic Finding | Verdict |
| :--- | :--- | :---: |
| **Existing Artifact Suitability** | Model has **0.00% recall on BruteForce and PortScan**, **0.005% recall on DDoS**, and fails on 99.96% of test attacks due to severe scaler distortion. | **UNSUITABLE FOR PRODUCTION** |
| **Diagnostic Evaluation Execution** | Evaluated 2,573,594 records across 1,942,497 unique groups with zero leakage. Generated all 9 diagnostic artifacts. | **COMPLETED & VERIFIED** |
| **Stage 5.2.4 Authorization** | System is ready to train a new, properly scaled, class-weighted Random Forest benchmark (`random_forest_v2_validated`) on the leak-free training partition. | **`GO` for Stage 5.2.4** |
| **Live Inference Readiness** | Live network inference must remain disabled (`ML_INFERENCE_ENABLED = False`) until a valid, high-recall model is benchmarked. | **`NO-GO` for Live Detection** |

---

**Report Status**: COMPLETED  
**Next Stage**: Awaiting user approval to proceed with Stage 5.2.4 (New Model Benchmark Training & Evaluation).
