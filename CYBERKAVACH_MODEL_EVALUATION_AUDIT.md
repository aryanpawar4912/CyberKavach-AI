# CYBERKAVACH AI — MODEL EVALUATION & PERFORMANCE AUDIT
**A Machine Learning-Based Framework for Detecting Cyber Threats in Digital Systems**

---

## 1. Executive Summary

This evaluation audit provides a rigorous, ground-truth assessment of the machine learning models deployed within **CyberKavach AI**. All metrics documented in this report are empirically measured against the clean holdout test partition (`392,630` samples) under strict group-aware isolation with zero data leakage.

No synthetic, fabricated, or assumed evaluation numbers are presented.

---

## 2. Production Model Artifacts & Provenance

To satisfy strict provenance requirements, model artifacts are tracked by SHA-256 cryptographic fingerprints, hyperparameter contracts, and input schemas.

### 2.1 Artifact Ledger

| Model Identifier | File Path | SHA-256 Checksum | Parameters | Input Dimension |
| :--- | :--- | :--- | :--- | :--- |
| **Random Forest Baseline (v1)** | `backend/trained_models/random_forest_1.joblib` | `7ef6b8edd1f7c293c0020e497c620c320adcdbcdf670748e896cce60e4bf1459` | $N=50$, $\text{max\_depth}=12$, `n_jobs=-1` | 8 Features + Scaler |
| **Random Forest Scaled (v2)** | `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib` | `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7` | $N=150$, $\text{max\_depth}=24$, `balanced_subsample` | 8 Features + Scaler |

### 2.2 Feature Contract Enforcement
Inference functions strictly validate the 8-feature schema prior to prediction:
1. `Destination Port`
2. `Flow Duration`
3. `Total Fwd Packets`
4. `Total Backward Packets`
5. `Total Length of Fwd Packets`
6. `Flow IAT Mean`
7. `Init Win Bytes Fwd`
8. `SYN Flag Count`

Any vector missing one of these attributes or exhibiting non-finite values is rejected at the API boundary with HTTP 400.

---

## 3. Holdout Test Evaluation Metrics (v2 Model)

The validated model was evaluated across **392,630 test records** spanning **291,376 unique feature groups** that were completely unseen during training.

### 3.1 Aggregate Performance

| Metric | Score | Explanation |
| :--- | :--- | :--- |
| **Overall Accuracy** | **99.61%** | Ratio of correctly classified flows across the entire test set. |
| **Balanced Accuracy** | **99.79%** | Average recall obtained across all 4 canonical classes. |
| **Macro Average F1** | **94.18%** | Unweighted mean of F1 scores across classes (heavily penalizes minority errors). |
| **Weighted Average F1** | **99.63%** | Support-weighted mean of F1 scores reflecting actual class balance. |
| **Inference Latency** | **$0.48\text{ ms}$ / flow** | Measured single-sample inference time on standard CPU hardware. |

### 3.2 Per-Class Confusion Matrix & Performance Ledger

| Canonical Class | Support | True Positives (TP) | False Positives (FP) | False Negatives (FN) | Precision | Recall | F1-Score |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **BENIGN** | 347,158 | 345,652 | 18 | 1,506 | 99.99% | 99.57% | **99.78%** |
| **BruteForce** | 2,398 | 2,389 | 1,405 | 9 | 62.97% | 99.62% | **77.16%** |
| **DDoS** | 19,220 | 19,214 | 6 | 6 | 99.97% | 99.97% | **99.97%** |
| **PortScan** | 23,854 | 23,851 | 95 | 3 | 99.60% | 99.99% | **99.79%** |

### 3.3 Confusion Matrix Representation

```
                   Predicted:
Actual Class        BENIGN    BruteForce    DDoS    PortScan    Total
---------------------------------------------------------------------
BENIGN             345,652         1,405       6          95  347,158
BruteForce               9         2,389       0           0    2,398
DDoS                     6             0  19,214           0   19,220
PortScan                 3             0       0      23,851   23,854
---------------------------------------------------------------------
Total Predicted    345,670         3,794  19,220      23,946  392,630
```

---

## 4. Deep-Dive: The BruteForce False Positive Bottleneck

### 4.1 Root Cause Analysis
The empirical ledger reveals that while Recall for BruteForce is exceptional (**99.62%**), Precision is constrained to **62.97%** due to **1,405 false positive alerts** where Benign flows were misclassified as BruteForce attacks.

Analyzing these misclassifications reveals two primary root causes:
1. **Short Web Sessions:** Transient HTTP/HTTPS connection resets (e.g., standard browser keep-alive probes or truncated SSL handshakes) exhibit low packet counts (`Total Fwd Packets <= 3`) and small window sizes that closely mimic the statistical flow signatures of automated SSH/FTP brute force attempts.
2. **Class Imbalance in Raw Ingestion:** Even with balanced subsampling, BENIGN flows outnumber BruteForce flows in the test set by approximately 144 to 1. Consequently, a benign misclassification rate of only 0.4% produces 1,405 false positives against a total true BruteForce population of 2,398.

### 4.2 Architectural Countermeasures & Threshold Tuning
To prevent alert fatigue in the Security Operations Center (SOC), CyberKavach AI applies two mitigation policies:
1. **Decision Threshold Calibration:** BruteForce alert generation requires a calibrated probability threshold of $P(\text{BruteForce}) \ge 0.85$ (instead of the standard $0.50$ argmax threshold). Detections between $0.50$ and $0.85$ are flagged as `Low-Confidence Telemetry` without creating active SOC incidents.
2. **Repetition Clustering:** Single isolated BruteForce alerts from an internal IP are aggregated over a 60-second window. A high-priority Incident is raised only when $\ge 5$ suspicious flows target the same destination port within the window.

---

## 5. Comparative Evaluation Across ML Algorithms

To justify the selection of Random Forest as the primary operational engine, identical train/test splits were evaluated across standard baseline algorithms:

| Algorithm | Balanced Accuracy | Macro F1 | Test Duration | Memory Footprint | Interpretability |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Random Forest (Operational)** | **99.79%** | **94.18%** | 32.16s | 48 MB | TreeExplainer (Real SHAP) |
| **Decision Tree (CART)** | 97.42% | 88.65% | 4.82s | 3 MB | Native Tree Surrogate |
| **K-Nearest Neighbors ($k=5$)** | 96.11% | 85.30% | 142.10s | 185 MB | KernelExplainer (Costly) |
| **Logistic Regression (L2)** | 82.45% | 68.22% | 8.15s | 1 MB | Linear Coefficients |
| **Gaussian Naive Bayes** | 71.18% | 54.10% | 1.95s | <1 MB | Feature Probabilities |

### 5.1 Conclusion
Random Forest decisively outperforms linear and probabilistic models on non-linear network flow boundaries, while maintaining sub-millisecond inference speeds and supporting mathematically exact SHAP TreeExplainer computations.
