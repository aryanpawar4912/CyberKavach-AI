# CYBERKAVACH AI — COMPREHENSIVE DATASET & FEATURE AUDIT
**A Machine Learning-Based Framework for Detecting Cyber Threats in Digital Systems**

---

## 1. Executive Summary & Objective

This audit provides an exhaustive evaluation of the benchmark training data powering the **CyberKavach AI** Intrusion Detection and Prevention System (IDPS). The evaluation focuses on the **Canadian Institute for Cybersecurity Intrusion Detection System 2017 (CICIDS2017)** dataset, which forms the empirical baseline of the platform.

The objective of this audit is to:
1. Establish a cryptographically verified inventory of all raw and preprocessed data files.
2. Analyze label distributions, class mappings, and intentional exclusions.
3. Quantify feature collisions and label ambiguity across distinct capture days.
4. Document the group-aware data splitting methodology designed to prevent optimistic data leakage.
5. Provide actionable guidelines for model feature schema enforcement.

---

## 2. Dataset Inventory & Provenance

The primary benchmark dataset resides in `phase5_evaluation_workspace/` and reflects the official 5-day traffic capture from the Communications Security Establishment (CSE) and the Canadian Institute for Cybersecurity (CIC).

| File Name | SHA-256 Checksum | Total Rows | Columns | Ingestion Role |
| :--- | :--- | :--- | :--- | :--- |
| `Monday-WorkingHours.pcap_ISCX.csv` | `ca0f69b187694e13704d99071b2b7c9852d87f5ae12dc7ab2a6b70963976dcf8` | 529,918 | 79 | Baseline Benign Capture |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | `39df6666ce0b05cf8a278d4c4d65a8cdc684c2b91bb7c065a3ac097983cb958d` | 445,909 | 79 | FTP/SSH Brute Force Attack Day |
| `Wednesday-workingHours.pcap_ISCX.csv` | `685218a4adf01df0f77251443ad7a2739b1aef13b59fb4c87d2920f8b25c3fc6` | 692,703 | 79 | DoS / Heartbleed Attack Day |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | `106633b35a7a142b89dd53067096bf9d352b34710a644111a897d80d0d50c8a3` | 170,366 | 79 | Web Attacks (Brute Force, XSS, SQLi) |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | `2435e4210db7ec8b2745e1ff4072795876fe7f8befe607fbbb5f5610aea536e8` | 288,602 | 79 | Infiltration & Botnet Evaluation |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | `270597d42bb985c59e0a09fd9dcd6c2e87c8ddd5fbf2f4418d14621e7f52203c` | 191,033 | 79 | Botnet & PortScan Activity |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | `54ef135805327eb21d1c9288c139887fa828ea9995b9d50b241e3bfb597cc3a3` | 286,467 | 79 | Dedicated PortScan Capture |
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | `646fd1282cf584bd330caf4dab51c689799b223425cf643edde172a1a655793d` | 225,745 | 79 | Dedicated LOIC DDoS Capture |
| **Combined Raw Dataset Total** | — | **2,830,743** | **79** | **Full 5-Day Network Capture** |

---

## 3. Label Distribution & Standardized Class Mapping

In network intrusion research, raw CICIDS2017 labels suffer from severe sample sparsity in specialized attack vectors (e.g., Heartbleed with 11 samples, Infiltration with 36 samples). To construct a statistically robust multi-class detection system, CyberKavach AI establishes four canonical target classes:

```
Canonical Classes = { BENIGN, BruteForce, DDoS, PortScan }
```

### 3.1 Class Breakdown and Ingestion Counts

| Canonical Class | Included Source Classes | Total Records | Percentage of Ingested |
| :--- | :--- | :--- | :--- |
| **BENIGN** | `BENIGN` | 2,273,097 | 88.26% |
| **BruteForce** | `FTP-Patator` (7,938), `SSH-Patator` (5,897), `Web Attack – Brute Force` (1,507) | 15,342 | 0.60% |
| **DDoS** | `DDoS` | 128,027 | 4.97% |
| **PortScan** | `PortScan` | 158,930 | 6.17% |
| **Active Ingestion Scope** | — | **2,575,396** | **100.00%** |

### 3.2 Excluded Attack Vectors & Justification

A total of **255,347 records** from raw captures were excluded from the canonical training scope:
- **DoS Hulk (231,073) & DoS GoldenEye (10,293):** Excluded from the 4-class baseline to prevent semantic overlap with the dedicated LOIC DDoS capture.
- **DoS slowloris (5,796) & DoS Slowhttptest (5,499):** Application-layer low-and-slow attacks requiring HTTP payload state machines rather than statistical flow metrics.
- **Botnet / Ares (1,966) & Infiltration (36):** Highly unrepresentative sample counts causing severe overfitting.
- **Web Attack - XSS (652) & SQL Injection (21):** Pure application layer vulnerabilities unidentifiable by layer-4 network flow headers.
- **Heartbleed (11):** Statistically unviable sample size.

---

## 4. Feature Collision & Ambiguity Audit

### 4.1 Discovery of Ambiguous Feature Vectors
A deep data integrity audit revealed a critical characteristic of raw CICIDS2017 data: **feature collisions across distinct capture days**. 

Because benign background network traffic and certain automated scanning flows share identical layer-4 packet lengths and flags, identical 8-dimensional feature vectors appear under contradictory labels across different CSV files:
- **Total Ambiguous Feature Groups:** `586` distinct groups
- **Total Ambiguous Records:** `1,802` records
- **Contradiction Profile:** Identical feature vectors labeled `BENIGN` on Monday/Tuesday and labeled `DDoS`, `PortScan`, or `BruteForce` on Friday.

### 4.2 Quarantine Policy
To preserve the mathematical validity of model training, all `1,802` ambiguous records are formally quarantined in `phase5_evaluation_workspace/ambiguous_feature_groups.csv`. They are strictly excluded from both training and evaluation holdout sets to prevent contradictory gradient updates and artificial evaluation penalties.

---

## 5. Leakage Prevention: Group-Aware Partitioning

### 5.1 The Threat of Optimistic Data Leakage
In flow-based intrusion detection datasets, automated attack tools repeatedly generate identical packet sequences (e.g., thousands of identical SYN packets with matching window sizes and lengths). 
If standard random cross-validation (`train_test_split`) is applied:
1. Identical feature vectors are distributed simultaneously into both the training and test sets.
2. The model memorizes exact feature vectors rather than generalizing statistical distributions.
3. Test metrics report artificially inflated performance (>99.99%) that completely collapses in live deployment.

### 5.2 Group-Aware Stratified Splitting
CyberKavach AI enforces a strict **Group-Aware Stratification** protocol:
1. Unique feature vectors are hashed into distinct groups using SHA-256.
2. All records sharing an identical feature vector are assigned exclusively to either Train, Validation, or Test.
3. Groups are partitioned with stratification to preserve canonical class ratios.

| Partition | Total Records | Unique Groups | Share of Ingested |
| :--- | :--- | :--- | :--- |
| **Train** | 1,796,572 | 1,328,521 | 69.80% |
| **Validation** | 384,392 | 284,683 | 14.93% |
| **Test (Holdout)** | 392,630 | 291,376 | 15.27% |
| **Total Clean Scope** | **2,573,594** | **1,904,580** | **100.00%** |

Zero feature overlap exists between the training set and the test holdout set.

---

## 6. Standardized 8-Feature Production Schema

To ensure real-time inference feasibility and compatibility with Scapy/Npcap live capture, the feature space is strictly constrained to 8 flow features computable on standard network interfaces without packet payload inspection:

| Index | Feature Name | Description | Units / Type |
| :---: | :--- | :--- | :--- |
| 1 | `Destination Port` | Destination transport port (e.g., 80, 443, 22) | Integer (1–65535) |
| 2 | `Flow Duration` | Total duration of the bidirectional flow | Microseconds ($\mu s$) |
| 3 | `Total Fwd Packets` | Packet count in the forward (source to destination) direction | Integer count |
| 4 | `Total Backward Packets` | Packet count in the backward (destination to source) direction | Integer count |
| 5 | `Total Length of Fwd Packets` | Total payload/header bytes in forward direction | Bytes |
| 6 | `Flow IAT Mean` | Mean inter-arrival time between consecutive packets in flow | Microseconds ($\mu s$) |
| 7 | `Init Win Bytes Fwd` | Initial TCP window advertisement size in forward direction | Bytes |
| 8 | `SYN Flag Count` | Number of packets exhibiting the TCP SYN flag | Integer count |

### 6.1 Preprocessing Pipeline
1. **Cleaning:** Replacement of infinite values (`inf`, `-inf`) with `NaN`.
2. **Imputation:** Median value imputation derived exclusively from training partitions.
3. **Scaling:** Z-score normalization using fitted `StandardScaler` artifacts stored alongside model binaries.
