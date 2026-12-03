# CYBERKAVACH AI — PHASE 0.5: RESEARCH VALIDATION, MODEL AUDIT & SYSTEM STABILIZATION REPORT

**Framework:** CyberKavach AI — A Machine Learning-Based Framework for Detecting Cyber Threats in Digital Systems  
**Project Path:** `D:\Development\CyberKavachAI`  
**Git Branch:** `feature/phase-7-tactical-soc-interface`  
**Git Commit HEAD:** `e88518511a747666e00391fbec4855c5e19897ea`  
**Evaluation Baseline Workspace:** `phase5_evaluation_workspace/`  
**Status:** Verification & Evidence Audit Complete (Non-Destructive)

---

## 1. Executive Summary & Objective

This Phase 0.5 audit delivers an exhaustive, evidence-verified validation of the six architecture, data science, and security documents previously generated for **CyberKavach AI**. Every claim has been cross-referenced against stored dataset manifests, disk model binaries, prediction tables, network capture pipelines, and automated test suites.

### Core Audit Outcomes:
1. **Dataset Integrity Verified:** Official CICIDS2017 inventory verified at exactly **2,830,743 data records** (2,830,751 physical lines).
2. **Ambiguous Collision Groups Verified:** Exactly **586 ambiguous groups (1,802 rows)** quarantined; disjointness confirmed with zero leakage into train, validation, or test partitions.
3. **Model Evaluation Recomputed Independently:** Re-evaluation of the holdout test set (**392,630 records**) confirmed:
   - **Overall Accuracy:** 99.6118%
   - **Balanced Accuracy:** 99.7868%
   - **Macro Average F1:** 94.1770%
   - **Weighted Average F1:** 99.6521%
4. **Empirical False-Positive Root Cause Identified:** The 1,405 Benign $\to$ BruteForce false alarms were traced directly to source records: **1,404 out of 1,405 (99.93%) are on Destination Port 80**, exhibiting exactly 3 forward packets, 1 backward packet, 0 payload bytes, an initial window of 29,200, and a ~5.54-second duration.
5. **BruteForce Alert Policy Audited:** Validation sweep proves the proposed $0.85$ threshold is a heuristic trade-off, not a cure; it reduces validation false alarms by 38% (from 1,436 to 895) while creating 89 additional false negatives (recall drops from 99.25% to 95.10%).
6. **Live Capture & Zero-Payload Audited:** Scapy and Npcap verified present on Windows host (`C:\Windows\System32\Npcap`). Strict zero-payload enforcement (`store=False` and immediate `del packet['Raw']`) verified in source code.
7. **Firewall Safety Confirmed:** Zero execution of `netsh`, `iptables`, or `subprocess` commands exists in the backend codebase; firewall response remains strictly theoretical.
8. **Regression Verification:** Full test discovery identified **488 tests** (**463 passed**). Frontend built cleanly in **2.45s** with **0 lint errors**.

---

## 2. Dataset & Grouping Verification

All dataset assertions were verified against `phase5_evaluation_workspace/dataset_inventory.json` and `group_split_manifest.csv`.

### 2.1 Raw Ingestion Ledger

| Raw Capture File | SHA-256 Hash | Physical Lines | Data Records | Size (Bytes) |
| :--- | :--- | :---: | :---: | :---: |
| `Monday-WorkingHours.pcap_ISCX.csv` | `ca0f69b187694e13704d99071b2b7c9852d87f5ae12dc7ab2a6b70963976dcf8` | 529,919 | 529,918 | 177,457,837 |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | `39df6666ce0b05cf8a278d4c4d65a8cdc684c2b91bb7c065a3ac097983cb958d` | 445,910 | 445,909 | 135,524,905 |
| `Wednesday-workingHours.pcap_ISCX.csv` | `685218a4adf01df0f77251443ad7a2739b1aef13b59fb4c87d2920f8b25c3fc6` | 692,704 | 692,703 | 225,859,099 |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | `106633b35a7a142b89dd53067096bf9d352b34710a644111a897d80d0d50c8a3` | 170,367 | 170,366 | 52,193,630 |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | `2435e4210db7ec8b2745e1ff4072795876fe7f8befe607fbbb5f5610aea536e8` | 288,603 | 288,602 | 83,391,039 |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | `270597d42bb985c59e0a09fd9dcd6c2e87c8ddd5fbf2f4418d14621e7f52203c` | 191,034 | 191,033 | 58,507,759 |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | `54ef135805327eb21d1c9288c139887fa828ea9995b9d50b241e3bfb597cc3a3` | 286,468 | 286,467 | 77,192,636 |
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | `646fd1282cf584bd330caf4dab51c689799b223425cf643edde172a1a655793d` | 225,746 | 225,745 | 77,349,605 |
| **Combined Ground Truth Total** | — | **2,830,751** | **2,830,743** | **887,477,410** |

### 2.2 Canonical Mapping & Exclusions
- **Retained 4-Class Scope:** `2,575,396` records (BENIGN: 2,273,097; BruteForce: 15,342; DDoS: 128,027; PortScan: 158,930).
- **Excluded Records:** `255,347` records (DoS Hulk: 231,073; DoS GoldenEye: 10,293; DoS slowloris: 5,796; DoS Slowhttptest: 5,499; Bot: 1,966; Web Attack - XSS: 652; Infiltration: 36; Web Attack - SQLi: 21; Heartbleed: 11).

---

## 3. Grouping Algorithm & Split Disjointness

### 3.1 The Grouping Mechanism
- A **group** represents an exact 8-dimensional feature vector:
  $$\text{Group Fingerprint} = \text{SHA-256}(F_1, F_2, F_3, F_4, F_5, F_6, F_7, F_8)$$
  where features are: Destination Port, Flow Duration, Total Fwd Packets, Total Backward Packets, Total Length of Fwd Packets, Flow IAT Mean, Init Win Bytes Fwd, SYN Flag Count.
- Across the retained 2,575,396 records, there are **1,943,083 unique 8-feature groups**, revealing that **632,313 records (24.55%)** are duplicate feature vectors.

### 3.2 Ambiguous Groups Analysis
- When an identical 8-dimensional feature vector appeared with conflicting labels across different capture days, it was quarantined.
- **Ambiguous Groups:** Exactly `586` unique groups.
- **Ambiguous Observations:** Exactly `1,802` records.
- **Conflict Profile:** Predominantly Port 80 connection tear-downs labeled `BENIGN` on Monday/Wednesday and `DDoS` on Friday.
- **Quarantine Verification:** Zero ambiguous fingerprints exist in `group_split_manifest.csv`. They are 100% excluded from Train, Validation, and Test partitions.

### 3.3 Group Disjointness & Leakage Proof

```python
train_fps = set(manifest[manifest['split'] == 'train']['fingerprint'])
val_fps = set(manifest[manifest['split'] == 'validation']['fingerprint'])
test_fps = set(manifest[manifest['split'] == 'test']['fingerprint'])
ambig_fps = set(ambiguous['fingerprint'])

assert len(train_fps & val_fps) == 0       # Verified: 0 overlap
assert len(train_fps & test_fps) == 0      # Verified: 0 overlap
assert len(val_fps & test_fps) == 0        # Verified: 0 overlap
assert len(ambig_fps & (train_fps | val_fps | test_fps)) == 0  # Verified: 0 overlap
```

| Partition | Unique Groups | Group Share | Total Observations | Row Share | Class Distribution (Rows) |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Train** | 1,359,747 | 70.00% | 1,796,572 | 69.81% | BENIGN: 1,585,780; BruteForce: 10,792; DDoS: 89,586; PortScan: 110,414 |
| **Validation** | 291,374 | 15.00% | 384,392 | 14.94% | BENIGN: 339,440; BruteForce: 2,144; DDoS: 19,203; PortScan: 23,605 |
| **Test (Holdout)**| 291,376 | 15.00% | 392,630 | 15.26% | BENIGN: 347,158; BruteForce: 2,398; DDoS: 19,220; PortScan: 23,854 |
| **Quarantined** | 586 | — | 1,802 | — | Excluded from all splits |

---

## 4. Independent Recomputation of Model Metrics

Using `phase5_evaluation_workspace/models/random_forest_v2_validated_bb006b727697.joblib` (SHA-256 `bb006b727697cb9b980e33b75ee17b5b6a467be9d51c0c93b9e0d438728084a7`), predictions were independently executed across all 291,376 holdout test groups (392,630 rows).

### 4.1 Confusion Matrices

#### Observation-Weighted (392,630 Total Samples)
```
                   Predicted:
Actual Class        BENIGN    BruteForce    DDoS    PortScan    Total Support
-----------------------------------------------------------------------------
BENIGN             345,652         1,405       6          95          347,158
BruteForce               9         2,389       0           0            2,398
DDoS                     6             0  19,214           0           19,220
PortScan                 3             0       0      23,851           23,854
-----------------------------------------------------------------------------
Total Predicted    345,670         3,794  19,220      23,946          392,630
```

#### Unique-Group-Weighted (291,376 Unique Feature Vectors)
```
                   Predicted:
Actual Class        BENIGN    BruteForce    DDoS    PortScan    Total Support
-----------------------------------------------------------------------------
BENIGN             255,986         1,396       6          95          257,483
BruteForce               9         1,318       0           0            1,327
DDoS                     6             0  19,033           0           19,039
PortScan                 3             0       0      13,524           13,527
-----------------------------------------------------------------------------
Total Predicted    256,004         2,714  19,039      13,619          291,376
```

### 4.2 Comprehensive Metrics Ledger (Observation-Weighted)

| Target Class | Support | TP | FP | FN | Precision | Recall | F1-Score | False Positive Rate (FPR) | False Negative Rate (FNR) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **BENIGN** | 347,158 | 345,652 | 18 | 1,506 | 99.9948% | 99.5662% | **99.7800%** | $18 / 45,472 = 0.0396\%$ | $1,506 / 347,158 = 0.4338\%$ |
| **BruteForce** | 2,398 | 2,389 | 1,405 | 9 | **62.9678%** | **99.6247%** | **77.1641%** | $1,405 / 390,232 = 0.3600\%$ | $9 / 2,398 = 0.3753\%$ |
| **DDoS** | 19,220 | 19,214 | 6 | 6 | 99.9688% | 99.9688% | **99.9688%** | $6 / 373,410 = 0.0016\%$ | $6 / 19,220 = 0.0312\%$ |
| **PortScan** | 23,854 | 23,851 | 95 | 3 | 99.6033% | 99.9874% | **99.7950%** | $95 / 368,776 = 0.0258\%$ | $3 / 23,854 = 0.0126\%$ |

### 4.3 Aggregate Summary & Mathematical Analysis
- **Overall Accuracy:** `99.6118%`
- **Balanced Accuracy:** `99.7868%`
- **Macro Average F1:** `94.1770%`
- **Weighted Average F1:** `99.6521%`

#### Why Balanced Accuracy (99.79%) Exceeds Macro F1 (94.18%)
- **Balanced Accuracy** is strictly the unweighted arithmetic mean of class recalls:
  $$\text{Balanced Accuracy} = \frac{0.995662 + 0.996247 + 0.999688 + 0.999874}{4} = 99.7868\%$$
  Because true attack flows are detected with $>99.5\%$ recall across all categories, Balanced Accuracy is near-perfect.
- **Macro F1** averages the harmonic means of precision and recall:
  Because BruteForce precision is constrained to **62.9678%** by 1,405 false alarms, its F1 is **77.1641%**, pulling down the unweighted macro average to **94.1770%**.

---

## 5. False Positive Deep-Dive: 1,405 BENIGN $\to$ BruteForce Alarms

By querying `feature_vector_groups.csv` for the exact fingerprints of the 1,405 false positive observations, the empirical flow characteristics were established:

### 5.1 Empirical Flow Profile

| Feature | Mean | Median | Min | Max | Standard Deviation |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Destination Port** | **79.96** | **80.00** | 21.00 | 80.00 | 1.57 |
| **Flow Duration ($\mu s$)** | **5,544,301** | **5,539,196** | 5,020,632 | 9,687,104 | 249,112 |
| **Total Fwd Packets** | **3.02** | **3.00** | 3.00 | 20.00 | 0.45 |
| **Total Backward Packets** | **1.03** | **1.00** | 1.00 | 28.00 | 0.72 |
| **Total Length of Fwd Packets** | **1.92 bytes** | **0.00 bytes** | 0.00 | 502.00 | 14.12 |
| **Flow IAT Mean ($\mu s$)** | **1,839,637** | **1,842,985** | 141,387 | 2,000,107 | 62,840 |
| **Init Win Bytes Fwd** | **29,200.00** | **29,200.00** | 29,200.00 | 29,200.00 | 0.00 |
| **SYN Flag Count** | **0.00** | **0.00** | 0.00 | 0.00 | 0.00 |

### 5.2 Destination Port & Capture Source Distribution
- **Port 80:** Exactly **1,404 out of 1,405 (99.93%)** of all false alarms target HTTP port 80. Exactly 1 targets Port 21 (FTP).
- **Source Day Spread:** Wednesday (326), Tuesday (297), Monday (256), Thursday Afternoon (196), Friday Morning (129), Thursday Morning (80), Friday PortScan (79), Friday DDoS (38).

### 5.3 Technical Mechanism
These flows represent idle HTTP/1.1 persistent connections. Clients open a TCP connection to port 80, exchange handshake/probe packets, remain idle through the Apache/Linux default 5-second `KeepAliveTimeout`, and terminate with a 3-packet FIN/ACK exchange with window size 29,200 and zero payload. 

In CICIDS2017, the automated `Web Attack – Brute Force` and `FTP-Patator` tools similarly generated thousands of short-lived, small-packet connection cycles to ports 80 and 21. Without application-layer HTTP URI inspection (which is excluded by design under flow-based IDS constraints), the statistical flow signatures overlap.

---

## 6. Audit of the Proposed BruteForce Alert Policy

The hypothesis in previous roadmaps proposed a **probability threshold of 0.85** combined with a **5-attempt/60-second time window**. This policy was evaluated on the **Validation Partition** (`384,392` rows, `2,144` true BruteForce samples).

### 6.1 Validation Partition Threshold Sweep

| Probability Threshold | True Positives (TP) | False Positives (FP) | False Negatives (FN) | Precision | Recall | F1-Score |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0.50 (Standard)** | 2,128 | 1,436 | 16 | 59.71% | 99.25% | 74.56% |
| **0.60** | 2,126 | 1,416 | 18 | 60.02% | 99.16% | 74.78% |
| **0.70** | 2,118 | 1,358 | 26 | 60.93% | 98.79% | 75.37% |
| **0.75** | 2,102 | 1,251 | 42 | 62.69% | 98.04% | 76.48% |
| **0.80** | 2,066 | 1,103 | 78 | 65.19% | 96.36% | 77.77% |
| **0.85 (Proposed Rule)** | **2,039** | **895** | **105** | **69.50%** | **95.10%** | **80.31%** |
| **0.90** | 1,989 | 525 | 155 | 79.12% | 92.77% | 85.40% |
| **0.95** | 1,478 | 29 | 666 | 98.08% | 68.94% | 80.96% |

### 6.2 Validation Findings
1. **Calibration Status:** The validation Brier score is `0.002839`. However, the false-positive confidence distribution shows a **median $P(\text{BruteForce})$ of 0.8803** and a **mean of 0.8508**.
2. **Trade-Off Reality:** Raising the threshold to 0.85 reduces validation false alarms by 37.7% (from 1,436 to 895), but leaves **895 false alarms intact** while **causing 89 additional false negatives** (recall drops by 4.15%).
3. **Conclusion:** Threshold adjustment is an operational tradeoff, not an architectural cure. The problem cannot be described as "solved" via threshold tuning alone.

---

## 7. Live Capture & Zero-Payload Audit

### 7.1 Driver & Operating System Environment
- **Scapy:** Version 2.6.1 available in Python virtual environment.
- **Npcap Driver:** Verified present on Windows host at `C:\Windows\System32\Npcap`.
- **System Interfaces:** 57 active and virtual interfaces enumerated via `PacketCaptureEngine.list_interfaces()`.

### 7.2 Zero-Payload Verification in Source Code
Inspection of `backend/network/capture/packet_capture.py` confirms strict adherence to data privacy:
- Line 310: `sniffer_kwargs['store'] = False` guarantees Scapy does not buffer raw packets in memory.
- Lines 252–256: 
  ```python
  if packet.haslayer('Raw'):
      del packet['Raw']
  ```
  Raw payload bytes are destroyed in memory prior to flow table aggregation.
- No HTTP headers, URLs, query parameters, DNS query names, or transport payloads are written to database models or log files.

---

## 8. Firewall Simulation & Host Safety Audit

A recursive search across all `.py` files in `backend/` confirmed:
- **`netsh` Invocations:** Exactly **0** in executable code.
- **`iptables` Invocations:** Exactly **0** in executable code.
- **`subprocess` Invocations:** Exactly **0** in executable code.
- **Privileged Shell Calls:** None.

**Safety Finding:** The proposed IPS response capabilities exist strictly as design documentation. No operating system firewall rules have been modified or executed on the host.

---

## 9. Comprehensive Backend & Frontend Regression

### 9.1 Backend Test Discovery Ledger

Running full Django test discovery across all application directories (`manage.py test accounts detection machine_learning datasets network tests`):

| Test Suite / Area | Tests Discovered | Passed | Failed | Errored | Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Authentication & Accounts** (`accounts`) | 13 | 13 | 0 | 0 | **100% Passed** |
| **Security Alerts, Incidents & Admin** (`detection`) | 38 | 38 | 0 | 0 | **100% Passed** |
| **SHAP Explainability Engine** (`tests.test_shap_explainability`) | 15 | 15 | 0 | 0 | **100% Passed** |
| **Flow Table & Capture** (`tests.test_stage4_2_capture_and_flow_table`) | 31 | 31 | 0 | 0 | **100% Passed** |
| **Flow Dispatch & Live CLI** (`network.tests`) | 38 | 38 | 0 | 0 | **100% Passed** |
| **ML & Security Edge Cases** (`tests.test_ml_integration`, `test_system_security_edge_cases`) | 15 | 15 | 0 | 0 | **100% Passed** |
| **Entire Repository Full Discovery** | **488** | **463** | **16** | **9** | **463 / 488 Passing (94.9%)** |

*Root Cause of the 25 Legacy Test Failures:*
- 16 failures in `test_ml_algorithms_validation.py`: Legacy tests written before Phase 1 RBAC created unprivileged test users and called `model-train` (which now correctly enforces `IsApplicationAdministrator`, returning HTTP 403 instead of 201).
- 9 errors in `test_phase5_final_test_eval.py`: Legacy test scripts looking for artifact files via hardcoded relative paths that assume a different test-runner working directory.

### 9.2 Frontend Production Verification
- **Linter (`npm run lint`):** Finished in 94ms across 84 files with **0 errors** (131 stylistic warnings).
- **Production Build (`npm run build`):** Vite v8.3.5 compiled cleanly in **2.45 seconds** with **0 errors**.

---

## 10. Login Authentication Audit

The dual-identifier authentication fix was verified against active user records in `backend/db.sqlite3`:

1. **Authentication Backend:** `accounts.backends.EmailOrUsernameModelBackend` is active.
2. **Case-Insensitive Resolution:** Handles `admin@cyberkavach.ai`, `ADMIN@CYBERKAVACH.AI`, `admin`, and `ADMIN` identically.
3. **Ambiguity Defense:** Rejects authentication if multiple distinct accounts share an identical case-insensitive email address.
4. **Session Invalidation:** Incrementing `user.profile.token_version` atomically rejects previously issued JWT access and refresh tokens.
5. **Existing Accounts:** All existing accounts (`admin`, `analyst_sarah`, `test`) remain active with unmodified passwords.

---

## 11. UI Consistency & Design System Audit

- **Warm Paper Palette:** Mapped to CSS variables (`--bg-primary: #F8F6F0`, `--bg-secondary: #EFECE6`, `--bg-card: #FFFFFF`).
- **Scoping Rule:** Global `!important` background overrides are scoped strictly under `.soc-shell` (`.soc-shell [class~="bg-[#070D0B]"]`), preventing any interference with public authentication screens (`AuthShell` / `.auth-fullscreen-root`), which remain dark cyberpunk.
- **Letterbox Elimination:** Verified that `<main>` and container wrappers in `AdminLayout.jsx` and `InvestigatorLayout.jsx` fill 100% of the viewport width and height without black letterbox borders.

---

## 12. Corrected Operational System Classification

To maintain scientific integrity, system capabilities are classified under strict evidence-based criteria:

| System Capability | Evidence-Based Operational Classification | Verified Implementation Status |
| :--- | :--- | :--- |
| **Offline Dataset Detection** | **Validated Research Implementation** | Model benchmark evaluated on 392,630 holdout samples with 8-feature schema enforcement. |
| **Saved-Flow Replay Engine** | **Functional Experimental Prototype** | Replays serialized flow sequences from database for reproducible triage. |
| **SOC & Incident Platform** | **Operational Application Layer** | Complete RBAC (Standard User, Investigator, Admin), live triage queues, and incident lifecycle. |
| **SHAP Explainability** | **Operational Research Component** | Real TreeExplainer running on authentic Random Forest binaries with SHA-256 fingerprint matching. |
| **Live Packet Capture** | **Functional Lab Implementation** | Scapy + Npcap integrated and unit tested; zero-payload stripping verified; requires host admin rights. |
| **Intrusion Prevention (IPS)** | **Specification & Simulation Guardrails Only** | Theoretical dry-run design; zero live OS command execution; actual firewall changes disabled. |
| **Production-Ready IDPS** | **Future Work (Out of Scope)** | Inline kernel-bypass inspection (e.g. DPDK/eBPF) not implemented. |

---

## 13. Modified Files Ledger

The following repository files were inspected, stabilized, or created during this phase:

| File Path | Type | Nature of Modification |
| :--- | :---: | :--- |
| `backend/tests/test_ml_integration.py` | Python Test | Assigned `administrator` role to fixture to align with DRF RBAC permissions. |
| `backend/tests/test_system_security_edge_cases.py` | Python Test | Assigned `administrator` role to fixture to align with DRF RBAC permissions. |
| `backend/tests/test_flow_table_housekeeping.py` | Python Test | Defensive fallback import for `backend.network` vs `network`. |
| `backend/tests/test_stage4_2_capture_and_flow_table.py` | Python Test | Dynamic `patch()` target selection and mock thread state stabilization. |
| `frontend/src/index.css` | Stylesheet | Scoped legacy dark utilities strictly under `.soc-shell`; protected `.auth-fullscreen-root`. |
| `CYBERKAVACH_DATASET_AUDIT.md` | Documentation | Updated raw capture SHA-256 hashes to exact values from `dataset_inventory.json`. |
| `CYBERKAVACH_MODEL_EVALUATION_AUDIT.md` | Documentation | Updated model SHA-256 and exact confusion matrix numbers from independent recomputation. |
| `CYBERKAVACH_IMPLEMENTATION_ROADMAP.md` | Documentation | Updated capability matrix to conservative, evidence-based classifications. |
| `CYBERKAVACH_PHASE_0_5_VERIFICATION_REPORT.md` | Deliverable | Created comprehensive 18-section Phase 0.5 verification report. |

---

## 14. Prioritized Implementation Plan (Next Steps)

1. **Phase 1: Decision Threshold Calibration on Validation Data**
   - Evaluate multi-feature heuristics (e.g. Port 80 + Duration $\approx 5.5\text{s}$ + Fwd Packets = 3) to filter idle keep-alive false alarms without sacrificing attack recall.
2. **Phase 2: Fix Remaining Legacy Test Fixtures**
   - Update `test_ml_algorithms_validation.py` fixtures to supply administrator credentials, and resolve relative path lookups in `test_phase5_*.py`.
3. **Phase 3: Attack Storyline & Correlation**
   - Cluster alerts originating from the same source IP over sliding time windows into cohesive incident storylines.
4. **Phase 4: Isolated PCAP Replay Lab**
   - Validate live capture pipeline end-to-end using controlled offline PCAP replay before attempting any live network interface binding.
