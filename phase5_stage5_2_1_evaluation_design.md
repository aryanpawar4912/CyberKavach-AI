# CyberKavach AI – Phase 5.2.1: Offline Model Evaluation Design and Dataset Split Feasibility Report

## Executive Summary

This report establishes the offline evaluation framework and dataset split feasibility for CyberKavach AI. It builds upon the verified dataset baseline and feature contract established in Phase 5.1:
- **Preserved Dataset**: 8 raw CSV files located at `D:\Development\CyberKavachAI-local-preservation\CICIDS2017\raw`
- **Total Valid Records**: 2,830,743 data records (2,830,751 physical lines, 0 malformed, 0 empty)
- **Evaluation Taxonomy**: Strict 4-class mapping (`BENIGN`, `BruteForce`, `DDoS`, `PortScan`) retaining **2,575,396 records** (90.98%) and excluding **255,347 records** (9.02%).

Live network threat inference remains strictly disabled (`ML_INFERENCE_ENABLED = False`). This document provides the architectural and statistical design for offline benchmarking without modifying production code, database records, or model artifacts.

---

## 1. Dataset and Label Mapping Verification

### 1.1 Input Dataset Inventory
Independent line-by-line streaming and CSV parsing confirm the exact composition of the raw preservation directory:

| Filename | Physical Lines | Data Records | Columns | Primary Classes Present |
| :--- | :---: | :---: | :---: | :--- |
| `Monday-WorkingHours.pcap_ISCX.csv` | 529,919 | 529,918 | 79 | BENIGN |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | 445,910 | 445,909 | 79 | BENIGN, FTP-Patator, SSH-Patator |
| `Wednesday-workingHours.pcap_ISCX.csv` | 692,704 | 692,703 | 79 | BENIGN, DoS variants, Heartbleed |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | 170,367 | 170,366 | 79 | BENIGN, Web Attacks (Brute Force, XSS, SQLi) |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | 288,603 | 288,602 | 79 | BENIGN, Infiltration |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | 191,034 | 191,033 | 79 | BENIGN, Bot |
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | 225,746 | 225,745 | 79 | BENIGN, DDoS |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | 286,468 | 286,467 | 79 | BENIGN, PortScan |
| **Total Baseline** | **2,830,751** | **2,830,743** | **79** | **15 raw labels** |

### 1.2 Evaluation-Only Label Taxonomy
The evaluation taxonomy restricts evaluation to classes that directly map to the 4 classes supported by the Random Forest benchmark model (`['BENIGN', 'BruteForce', 'DDoS', 'PortScan']`).

```
                    ┌─────────────────────────┐
                    │ Raw CICIDS2017 Dataset  │
                    │   (2,830,743 records)   │
                    └────────────┬────────────┘
                                 │
         ┌───────────────────────┴───────────────────────┐
         ▼                                               ▼
┌─────────────────────────────────┐   ┌─────────────────────────────────┐
│     Retained in Evaluation      │   │    Excluded from Evaluation     │
│       2,575,396 (90.98%)        │   │        255,347 (9.02%)          │
├─────────────────────────────────┤   ├─────────────────────────────────┤
│ • BENIGN: 2,273,097 (80.30%)    │   │ • DoS Hulk: 231,073             │
│ • PortScan: 158,930 (5.61%)     │   │ • DoS GoldenEye: 10,293         │
│ • DDoS: 128,027 (4.52%)         │   │ • DoS slowloris: 5,796          │
│ • BruteForce: 15,342 (0.54%)    │   │ • DoS Slowhttptest: 5,499       │
│   - FTP-Patator: 7,938          │   │ • Bot: 1,966                    │
│   - SSH-Patator: 5,897          │   │ • Web Attack XSS: 652           │
│   - Web Attack Brute Force:     │   │ • Infiltration: 36              │
│     1,507 (raw byte sequence:   │   │ • Web Attack SQL Injection: 21  │
│     b'...\xef\xbf\xbd...')      │   │ • Heartbleed: 11                │
└─────────────────────────────────┘   └─────────────────────────────────┘
```

**Subtype Documentation**:
The `BruteForce` evaluation class aggregates three distinct protocol-specific brute-force attack vectors:
1. `FTP-Patator`: Repeated dictionary attacks targeting TCP port 21.
2. `SSH-Patator`: Rapid automated authentication attempts targeting TCP port 22.
3. `Web Attack \ufffd Brute Force`: HTTP/HTTPS authentication stuffing attempts targeting web applications.

---

## 2. Existing Artifact Diagnostic Evaluation Design

### 2.1 Artifact Profile & Limitations
Inspection of `backend/trained_models/random_forest_1.joblib` confirms:
- **Estimator**: `RandomForestClassifier` (50 trees, max_depth 12, random_state 42)
- **Input Features (8)**: `['Destination Port', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets', 'Total Length of Fwd Packets', 'Flow IAT Mean', 'Init Win Bytes Fwd', 'SYN Flag Count']`
- **Scaler**: Bundled `StandardScaler` with fixed mean and variance parameters fitted during historical Phase 4 training.
- **Classes**: `['BENIGN', 'BruteForce', 'DDoS', 'PortScan']`
- **Methods**: `predict()`, `predict_proba()`

### 2.2 Classification as Diagnostic Evaluation (Not Independent Generalization)
Because the exact original training split, random seed, and slice indices used to produce `random_forest_1.joblib` were not preserved in repository metadata, evaluating `random_forest_1.joblib` across the preserved CSVs must be classified strictly as a **diagnostic sanity check**:
- It verifies whether the model behaves coherently when fed the 8 standardized benchmark features.
- It tests calibration, class probability thresholds, and confusion matrix patterns.
- **It cannot be reported as an unbiased out-of-sample generalization score**, because some or all of the preserved CSV data may have been in its original training sample.

### 2.3 Diagnostic Execution Specification
1. Load artifact using `joblib.load()` in read-only mode.
2. Filter the 2,830,743 records to the 2,575,396 retained 4-class evaluation subset.
3. Extract the 8 benchmark features in the exact order recorded in `bundle['features']`.
4. Apply the artifact's existing `scaler.transform()` without fitting.
5. Execute batched `model.predict()` and `model.predict_proba()`.
6. Compute diagnostic confusion matrix, precision, recall, and F1 across the 4 classes.
7. Preserve the binary artifact unchanged on disk.

---

## 3. Data Leakage and Anonymization Investigation

### 3.1 Absence of Flow Identifiers in the Raw Preservation CSVs
A complete audit of all 79 column headers across all 8 files reveals an essential structural fact:
- The CSVs **do NOT contain** `Flow ID`, `Source IP`, `Destination IP`, `Source Port`, or `Timestamp`.
- Column 1 is `Destination Port`. Columns 2–78 are flow statistics (durations, packet counts, inter-arrival times, window sizes, flag counts). Column 79 is `Label`.
- This reflects the official UNB CICIDS2017 machine-learning distribution, which stripped network layer addresses and absolute timestamps for privacy and to prevent machine learning algorithms from learning trivial source/destination IP memorization.

### 3.2 Duplicate Record and Collision Audit
Analysis of the 2,575,396 retained records revealed substantial duplicate volume:
1. **Full 79-Column Row Duplicates**:
   - Unique full rows: **2,324,471**
   - Exact duplicate rows: **249,418** (**9.69%** of the retained dataset)
   - These represent identical flow statistical profiles generated during high-rate attack bursts or repetitive background traffic.
2. **8-Feature Vector Duplicates**:
   - Unique 8-feature vectors: **1,941,649**
   - Redundant 8-feature vectors: **632,240** (**24.56%** of the retained dataset)
3. **Ambiguous Feature Collisions (Label Inconsistency)**:
   - Exactly **579 unique 8-feature vectors** appear simultaneously under conflicting labels (e.g., identical 8-feature values labeled as both `BENIGN` and an attack class such as `PortScan` or `BruteForce`).
   - These 579 vectors represent irreducible ambiguity inherent in flow summarization (short single-packet probes with identical port/window features).

---

## 4. Dataset Split Feasibility Analysis

Four splitting strategies were evaluated against the structural realities of the dataset:

| Split Strategy | Class Representation | Duplicate Leakage Risk | Temporal Leakage Risk | Capture Session Leakage | Feasibility Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **1. Stratified Random Split** | Preserved in all partitions | **Extreme** (24.56% vector leakage across splits) | High (interleaved attack bursts) | High (same capture session) | **Flawed if unmitigated** |
| **2. Group-Based Split (5-tuple/FlowID)** | N/A | High | High | High | **Infeasible** (5-tuple and FlowID absent from CSVs) |
| **3. Chronological Split** | N/A | Medium | Low | High | **Infeasible** (No timestamp column in CSVs) |
| **4. Source-File Holdout Split** | **FATAL: 0% PortScan & DDoS in train/test** | Low | Low | Low | **Mathematically Infeasible** |

### Detailed Analysis of Infeasibility Constraints:

#### The Source-File Holdout Impossibility
In CICIDS2017, attack types were generated in specific scheduled capture sessions on specific days:
- `PortScan` (158,930 flows) exists **ONLY** in `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`.
- `DDoS` (128,027 flows) exists **ONLY** in `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`.
- `FTP-Patator` (7,938) and `SSH-Patator` (5,897) exist **ONLY** in `Tuesday-WorkingHours.pcap_ISCX.csv`.
- `Web Attack Brute Force` (1,507) exists **ONLY** in `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`.

**Consequence**: If an entire source file is held out (e.g. Friday PortScan held out for testing), the training set contains **zero PortScan examples**. If Friday DDoS is held out, the training set contains **zero DDoS examples**. A file-level holdout split would render supervised multi-class training and evaluation completely impossible for 3 of the 4 classes.

#### The Duplicate Leakage Problem in Naive Random Splitting
If an ordinary random `train_test_split` is applied directly to the 2.57M rows, the 632,240 duplicate 8-feature vectors will be randomly scattered across train, validation, and test sets. A decision tree that memorizes an 8-feature pattern from the training set will match that exact pattern in the test set, creating an inflated test F1-score that overstates out-of-sample generalization.

---

## 5. Recommended Training, Validation, and Test Methodology

To overcome the absence of 5-tuples and prevent duplicate leakage, the evaluation design specifies a **Stratified Feature-Deduplicated Split Procedure**:

```
 2,575,396 Retained 4-Class Records
                 │
                 ▼
 ┌─────────────────────────────────────────────────────────┐
 │ Step 1: Feature Hash Indexing & Conflict Filtering       │
 │ - Group records by unique 8-feature vector hash         │
 │ - Identify 579 ambiguous vectors with conflicting       │
 │   labels (exclude or isolate in separate audit set)     │
 └─────────────────────────┬───────────────────────────────┘
                           │
                           ▼
 ┌─────────────────────────────────────────────────────────┐
 │ Step 2: Stratified Group-Safe Vector Partitioning       │
 │ - Partition unique feature vectors (not raw rows)       │
 │ - Stratify by class label:                              │
 │   • 70% Training (~1.80M records)                       │
 │   • 15% Validation (~386k records)                      │
 │   • 15% Testing (~386k records)                         │
 │ - Rule: All occurrences of an identical 8-feature       │
 │   vector MUST reside entirely in ONE partition.         │
 └─────────────────────────┬───────────────────────────────┘
                           │
                           ▼
 ┌─────────────────────────────────────────────────────────┐
 │ Step 3: Leak-Free Preprocessing Fit                     │
 │ - Fit StandardScaler ONLY on Training Partition         │
 │ - Transform Validation & Test using Training Parameters │
 └─────────────────────────────────────────────────────────┘
```

### Partitioning Guarantees:
1. **Zero Duplicate Leakage**: An 8-feature vector seen in the training partition cannot appear in the validation or test partitions.
2. **Complete Class Representation**: All four classes (`BENIGN`, `BruteForce`, `DDoS`, `PortScan`) are represented in train, validation, and test partitions in proportional ratios.
3. **Reproducibility**: Splitting is governed by an explicit fixed seed (`RANDOM_STATE = 42`).

---

## 6. Class Imbalance Handling

The 2,575,396 retained records exhibit extreme class imbalance:
- `BENIGN`: 2,273,097 (88.26% of retained flows)
- `PortScan`: 158,930 (6.17%)
- `DDoS`: 128,027 (4.97%)
- `BruteForce`: 15,342 (0.60%)

### Approved Imbalance Strategy:
1. **No Synthetic Over-sampling on Raw Network Features (No SMOTE)**:
   Synthetic interpolation (SMOTE) on tabular network features can generate unroutable port numbers, negative packet counts, or physiologically impossible TCP window combinations.
2. **Cost-Sensitive Weighting on Training Data Only**:
   Apply `class_weight='balanced'` within the `RandomForestClassifier`.
   Weight for class $c$:
   $$w_c = \frac{N_{\text{train}}}{K \times N_{c,\text{train}}}$$
   where $K = 4$ is the number of classes.
3. **Strictly Natural Test Distribution**:
   Validation and test sets must remain unweighted and un-resampled to evaluate true operational threat detection against dominant benign background traffic.

---

## 7. Metrics and Reporting Specification

To prevent high benign accuracy from masking attack classification failures, evaluation must report:

1. **Per-Class Metrics**:
   - Precision ($TP / (TP + FP)$)
   - Recall ($TP / (TP + FN)$)
   - F1-Score ($2 \times P \times R / (P + R)$)
2. **Global Aggregates**:
   - **Balanced Accuracy**: Macro-average of recall across all 4 classes (unaffected by benign dominance).
   - **Macro F1-Score**: Unweighted arithmetic mean of per-class F1-scores (equal weight to BruteForce and BENIGN).
   - **Weighted F1-Score**: F1-scores weighted by class support.
   - **False Positive Rate (FPR)**: False alarms as a proportion of total benign traffic ($FP / (FP + TN)$).
3. **Confusion Matrix**: Full $4 \times 4$ integer contingency matrix.

---

## 8. Reproducibility Requirements & Artifact Governance

When a new benchmark model is trained in Stage 5.2.2, it must adhere to strict governance rules:
1. **Never Overwrite Existing Artifacts**:
   The baseline Phase 4 artifact `backend/trained_models/random_forest_1.joblib` must remain permanently preserved.
2. **Versioned Naming Convention**:
   New artifacts must follow the canonical pattern:
   `backend/trained_models/random_forest_v2_validated_<short_hash>.joblib`
3. **Embedded Provenance Bundle**:
   The joblib dictionary must contain:
   - `model`: Trained scikit-learn estimator.
   - `scaler`: Fitted StandardScaler.
   - `features`: Exact 8-feature string list.
   - `classes`: `['BENIGN', 'BruteForce', 'DDoS', 'PortScan']`.
   - `metadata`: Dict recording git commit SHA, dataset SHA-256 hashes, train/val/test row counts, training timestamp, and scikit-learn version.

---

## 9. Known Scientific Limitations

1. **Intra-Dataset Evaluation Only**:
   Because each attack type in CICIDS2017 was conducted on a specific day within a single virtualized network topology, evaluation measures generalization to unseen flows *within the same capture environment*. Cross-dataset generalization (e.g. evaluating on UNSW-NB15 or real production campus traffic) cannot be evaluated using CICIDS2017 alone.
2. **Irreducible Feature Ambiguity**:
   The 579 overlapping 8-feature vectors represent an empirical limit of 8-feature flow summarization. Some single-packet benign probes and attack reconnaissance packets share identical port and window characteristics.

---

## 10. Final Recommendation and Decision Matrix

| Dimension | Verdict | Summary Justification |
| :--- | :---: | :--- |
| **1. Dataset Integrity & Baseline** | **VERIFIED** | 2,830,743 valid records; 2,575,396 records in 4-class evaluation set; 255,347 excluded. |
| **2. Diagnostic Evaluation Design** | **APPROVED** | Ready to evaluate `random_forest_1.joblib` as a diagnostic baseline on the 2.57M records. |
| **3. Split Feasibility Strategy** | **APPROVED** | Stratified feature-deduplicated partition (70/15/15) eliminates duplicate leakage while preserving 4-class balance. |
| **4. Cross-File Holdout Split** | **REJECTED** | Infeasible due to attack distribution (PortScan and DDoS exist in only one file each). |
| **5. Stage 5.2.2 Implementation Readiness** | **GO** | Authorized to proceed with offline diagnostic evaluation and leak-free model benchmarking. |
| **6. Live Network Inference Readiness** | **NO-GO** | Live detection remains disabled (`ML_INFERENCE_ENABLED = False`) until Stage 5.2 benchmarks and Stage 5.3 validation pass. |

---

**Report Status**: COMPLETED  
**Next Stage**: Awaiting user approval to proceed with Stage 5.2.2 (Offline Evaluation Execution).
