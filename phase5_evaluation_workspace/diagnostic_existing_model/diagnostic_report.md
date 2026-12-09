# CyberKavach AI – Random Forest Diagnostic Evaluation Summary

> **CRITICAL NOTICE**: DIAGNOSTIC ONLY – NOT AN INDEPENDENT GENERALIZATION ESTIMATE.
> The original training split for `random_forest_1.joblib` is unrecorded; some evaluation records may have been seen during original Phase 4 training.

## Summary Table (Test Partition Primary Diagnostic)

| Metric | Observation-Weighted (Rows: 392,630) | Unique-Group-Weighted (Groups: 291,376) |
| :--- | :---: | :---: |
| **Accuracy** | 84.97% | 83.74% |
| **Balanced Accuracy** | 24.03% | 23.69% |
| **Macro Precision** | 22.00% | 21.95% |
| **Macro Recall** | 24.03% | 23.69% |
| **Macro F1-Score** | 22.97% | 22.79% |
| **Weighted F1-Score** | 81.23% | 80.55% |

## Per-Class Performance on Test Partition (Observation-Weighted)

| Target Class | Support | Precision | Recall | F1-Score | False Positives | False Negatives |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **BENIGN** | 347,158 | 88.01% | 96.10% | 91.87% | 45,454 | 13,554 |
| **BruteForce** | 2,398 | 0.00% | 0.00% | 0.00% | 0 | 2,398 |
| **DDoS** | 19,220 | 0.01% | 0.01% | 0.01% | 13,523 | 19,219 |
| **PortScan** | 23,854 | 0.00% | 0.00% | 0.00% | 48 | 23,854 |

## Confidence Diagnostics (Test Partition)
- Overall Mean Confidence: 0.4794 (Median: 0.4775)
- Correct Predictions Mean Confidence: 0.4806 (Median: 0.4800)
- Incorrect Predictions Mean Confidence: 0.4733 (Median: 0.4706)
