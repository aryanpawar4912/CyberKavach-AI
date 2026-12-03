# CyberKavach AI – Phase 4: Architecture Audit & Real-Time Monitoring Specification

**Document Version:** 1.1.0 (Phase 4.1 Readiness Update)  
**Target Git Branch:** `feature/phase-4-live-monitoring`  
**Status:** Readiness & Architecture Approved – Awaiting Implementation Execution  
**Last Updated:** November 8, 2026  

---

## 1. Verified Environment & Architectural Decisions

### 1.1 Verified Host & Capture Environment
The live packet-capture environment has been verified on the target host:
- **Operating System:** Windows 11 (x64)
- **Python Runtime:** Python 3.14.3
- **Packet Capture Driver:** Npcap (WinPcap API-compatible mode enabled)
- **Driver Location:** `C:\Windows\System32\Npcap`
- **Driver Service Status:** Running (`npcap` driver active)
- **Packet Manipulation Engine:** Scapy 2.8.0 (capture module successfully verified)
- **Network Interfaces:** 10 primary network interfaces detected (from 58 total virtual/filter bindings)
- **Loopback Interface:** Available (`Npcap Loopback Adapter` / `\Device\NPF_Loopback`)

### 1.2 User Decisions & Technical Directives
1. **Model Preservation:** Preserve all existing trained ML model artifacts. Do not retrain or overwrite existing `.joblib` files.
2. **Feature Compatibility First:** Rigorously analyze live feature compatibility and provide adapter shims before implementing live inference.
3. **Database Migration Control:** Document SQLite migration drift and provide a safe backup and migration plan. Do not apply migrations without explicit user approval.
4. **Communication Protocol:** Utilize **REST short-polling at 1.5-second intervals** for live telemetry. Do not introduce WebSockets, Django Channels, Redis, or Celery.
5. **Capture Technology:** Use **Scapy** for Windows packet capture. NFStream is ruled out due to Windows/Python 3.14 C-extension incompatibilities.
6. **Privacy & Security:** Strictly drop all packet payloads (`Raw` layer) in memory. Do not store or log packet payloads or sensitive credentials.
7. **Telemetry Differentiation:** Live detections must remain clearly distinguishable from historical dataset detections (e.g. `dataset=None`, `is_live=True`).

---

## 2. Existing Architecture Audit & Latent Discrepancies

### 2.1 Stack Overview
- **Frontend:** React 18.3.1, Vite 8.3.5, Tailwind CSS 3.4.19, Axios, Lucide Icons, Recharts, `@xyflow/react` 12.12.0.
- **Backend:** Django 5.0+, Django REST Framework 3.14+, SimpleJWT.
- **ML Runtime:** Python 3.14.3, scikit-learn 1.4+, Pandas 2.2+, NumPy 1.26+, Joblib 1.3+.
- **Database:** SQLite (`db.sqlite3`) development database; PostgreSQL-ready via `dj-database-url`.

---

### 2.2 Detailed Inspection of SQLite Migration Drift
During the audit, inspecting `db.sqlite3` revealed an operational schema mismatch:
- **Symptom:** Executing `TrainedModel.objects.all()` or any query referencing `trained_at` raises:
  `sqlite3.OperationalError: no such column: machine_learning_trainedmodel.trained_at`.
- **Root Cause Analysis:**
  1. Historical migration records in `django_migrations` table show:
     - `machine_learning | 0001_initial | 2026-10-28 16:25:35`
     - `machine_learning | 0002_trainedmodel_evaluation_timestamp_and_more | 2026-10-29 04:48:58`
     - `machine_learning | 0003_remove_trainedmodel_trained_at_and_more | 2026-11-05 11:53:51`
     - `machine_learning | 0004_trainingtask_celery_task_id_and_more | 2026-11-05 13:59:59`
  2. On November 5, migration `0003_remove_trainedmodel_trained_at_and_more` dropped the column `trained_at` from `machine_learning_trainedmodel`.
  3. Subsequently (in commit `ff18940`), migration files `0003` and `0004` were removed from disk, resetting the filesystem to `0001` and `0002`.
  4. In `backend/machine_learning/models.py`, `TrainedModel` still specifies `trained_at = models.DateTimeField(auto_now_add=True)`.
  5. Because `0001_initial.py` on disk already defines `trained_at`, Django's migration engine believes `trained_at` exists in the table and refuses to generate a simple "add column" migration.
  6. In addition, the table retains unmigrated legacy columns (`attack_class_recall`, `macro_f1`, `prediction_duration`, `training_config`, `training_duration`, `weighted_f1`).
- **Remediation Plan:** Documented in [Section 5](#5-database-migration--backup-plan).

---

## 3. Model Compatibility Matrix for All Six Algorithms

A deep binary inspection of all seven `.joblib` files in `backend/trained_models/` was performed:

| Algorithm Identifier | Artifact Filename | Model Class | Bundled Keys | Target Classes | Expected Features | Input Dim | Preprocessor Key | Live Network Traffic Compatibility | Preservation & Adapter Strategy |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`random_forest` (Benchmark)** | `random_forest_1.joblib` | `RandomForestClassifier` | `['model', 'scaler', 'features', 'classes', 'model_name']` | `['BENIGN', 'BruteForce', 'DDoS', 'PortScan']` | **8 CICIDS2017 features** | **8** | **Missing (`None`)** | **Directly Compatible** (with Preprocessor Fallback Adapter) | **Primary Live Model.** Bypass `preprocessor.transform()`; apply `StandardScaler` directly. |
| **`decision_tree`** | `decision_tree-f3f4376f31db_1.joblib` | `DecisionTreeClassifier` | `['model', 'scaler', 'preprocessor', 'features', 'classes', 'model_name', 'hyperparameters']` | `['class1', 'class2']` | `None` (Fitted on `['num_feat', 'cat_feat']`) | 10 | Present (`ColumnTransformer`) | **Incompatible with raw network flows** | Preserve artifact as-is. Map live network flows via Synthetic Feature Projection Shim or display model incompatibility warning in UI. |
| **`knn`** | `knn-030ce31c7d1a_1.joblib` | `KNeighborsClassifier` | `['model', 'scaler', 'preprocessor', 'features', 'classes', 'model_name', 'hyperparameters']` | `['class1', 'class2']` | `None` (Fitted on `['num_feat', 'cat_feat']`) | 10 | Present (`ColumnTransformer`) | **Incompatible with raw network flows** | Preserve artifact as-is. Map live network flows via Synthetic Feature Projection Shim or display model incompatibility warning in UI. |
| **`logistic_regression`** | `logistic_regression-637ee7662dc3_1.joblib` | `LogisticRegression` | `['model', 'scaler', 'preprocessor', 'features', 'classes', 'model_name', 'hyperparameters']` | `['class1', 'class2']` | `None` (Fitted on `['num_feat', 'cat_feat']`) | 10 | Present (`ColumnTransformer`) | **Incompatible with raw network flows** | Preserve artifact as-is. Map live network flows via Synthetic Feature Projection Shim or display model incompatibility warning in UI. |
| **`naive_bayes`** | `naive_bayes-8253fa1ebe0e_1.joblib` | `GaussianNB` | `['model', 'scaler', 'preprocessor', 'features', 'classes', 'model_name', 'hyperparameters']` | `['class1', 'class2']` | `None` (Fitted on `['num_feat', 'cat_feat']`) | 10 | Present (`ColumnTransformer`) | **Incompatible with raw network flows** | Preserve artifact as-is. Map live network flows via Synthetic Feature Projection Shim or display model incompatibility warning in UI. |
| **`random_forest` (Synthetic)** | `random_forest-cfa234e69c05_1.joblib` | `RandomForestClassifier` | `['model', 'scaler', 'preprocessor', 'features', 'classes', 'model_name', 'hyperparameters']` | `['class1', 'class2']` | `None` (Fitted on `['num_feat', 'cat_feat']`) | 10 | Present (`ColumnTransformer`) | **Incompatible with raw network flows** | Preserve artifact as-is. Map live network flows via Synthetic Feature Projection Shim or display model incompatibility warning in UI. |
| **`svm`** | `svm-3cd0416959e2_1.joblib` | `LinearSVC` | `['model', 'scaler', 'preprocessor', 'features', 'classes', 'model_name', 'hyperparameters']` | `['class1', 'class2']` | `None` (Fitted on `['num_feat', 'cat_feat']`) | 10 | Present (`ColumnTransformer`) | **Incompatible with raw network flows** | Preserve artifact as-is. Map live network flows via Synthetic Feature Projection Shim or display model incompatibility warning in UI. |

### Critical Model Compatibility Findings
1. **The Core Real-World Model is `random_forest_1.joblib`:**
   - It was trained on authentic CICIDS2017 flow data (`['Destination Port', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets', 'Total Length of Fwd Packets', 'Flow IAT Mean', 'Init Win Bytes Fwd', 'SYN Flag Count']`).
   - It recognizes genuine network attack labels: `BENIGN`, `BruteForce`, `DDoS`, `PortScan`.
   - **The Bug:** `backend/machine_learning/pipeline.py` line 104 throws `KeyError: 'Artifact missing required preprocessor'` when loading `random_forest_1.joblib`.
   - **The Adapter Solution:** We implement a non-destructive fallback in `predict_with_artifact`: if `preprocessor is None`, bypass `ColumnTransformer` and directly pass the 8 validated numeric features to `scaler.transform(X)`.
2. **The 6 Versioned Artifacts are Synthetic Unit-Test Models:**
   - Artifacts with UUID suffixes (e.g. `decision_tree-f3f4376f31db_1.joblib`) were generated by test suites running on a 2-column dummy dataset (`num_feat`, `cat_feat`).
   - They classify `class1` vs `class2` on a 10-dimensional one-hot encoded matrix.
   - If an analyst selects one of these 6 models in the Live Monitor dropdown, passing network flow features would cause an immediate `KeyError: "['num_feat'] not in index"`.
   - **Handling Strategy:** The Live Monitoring engine will route live network flow inference by default to `random_forest_1.joblib` (or an adapter projection layer if a non-network model is explicitly selected), with clear status indication in the API and UI.

---

## 4. Exact Live Feature Mapping & Compatibility Specifications

### 4.1 Feature Mathematical Formulations (8 Benchmark Features)
All 8 features must be extracted in real time from bidirectional packet flows:

```mermaid
flowchart LR
    PKT["Arriving Packet\n(TCP/UDP/IP)"] --> FT["FlowTable 5-Tuple Tracker"]
    FT --> F1["1. Destination Port (dport)"]
    FT --> F2["2. Flow Duration ((t_last - t_first) * 1e6 μs)"]
    FT --> F3["3. Total Fwd Packets (N_fwd)"]
    FT --> F4["4. Total Backward Packets (N_bwd)"]
    FT --> F5["5. Total Length of Fwd Packets (Σ bytes_fwd)"]
    FT --> F6["6. Flow IAT Mean (Mean Δt * 1e6 μs)"]
    FT --> F7["7. Init Win Bytes Fwd (First TCP window)"]
    FT --> F8["8. SYN Flag Count (Σ flags.S)"]
```

1. **`Destination Port` (`int64`, Range: 1–65535):**
   - *Extraction:* Derived from TCP/UDP header: `packet[TCP].dport` or `packet[UDP].dport`.
   - *Directionality:* Defined by the responder's port (the port of the packet target in forward direction).
2. **`Flow Duration` (`float64`, Range: $\ge 0.0$ $\mu s$):**
   - *Extraction:* Measured from arrival of first packet $t_1$ to arrival of last packet $t_k$:
     $$\text{Flow Duration} = (t_k - t_1) \times 10^6 \, \mu s$$
   - *Edge Case (Single Packet Flow):* If $k = 1$, $\text{Flow Duration} = 0.0$.
3. **`Total Fwd Packets` (`int64`, Range: $\ge 1$):**
   - *Extraction:* Total count of packets transmitted from flow initiator to responder.
4. **`Total Backward Packets` (`int64`, Range: $\ge 0$):**
   - *Extraction:* Total count of packets transmitted from responder to initiator.
5. **`Total Length of Fwd Packets` (`float64`, Range: $\ge 0.0$ bytes):**
   - *Extraction:* Sum of IP total lengths (`packet[IP].len`) or payload lengths in forward direction:
     $$\text{Total Length} = \sum_{p \in \text{FwdPackets}} \text{len}(p)$$
6. **`Flow IAT Mean` (`float64`, Range: $\ge 0.0$ $\mu s$):**
   - *Extraction:* Mean time interval between consecutive packets regardless of direction:
     $$\text{Flow IAT Mean} = \frac{1}{N - 1} \sum_{i=2}^N (t_i - t_{i-1}) \times 10^6 \, \mu s \quad (N \ge 2)$$
   - *Edge Case (Single Packet Flow):* If $N = 1$, $\text{Flow IAT Mean} = 0.0$.
7. **`Init Win Bytes Fwd` (`int64`, Range: 0–65535):**
   - *Extraction:* Advertised TCP window size recorded from the first packet in the forward direction (`packet[TCP].window`).
   - *Non-TCP Traffic (UDP/ICMP):* Explicitly set to `0`.
8. **`SYN Flag Count` (`int64`, Range: $\ge 0$):**
   - *Extraction:* Count of all packets within the flow carrying the SYN control flag (`packet[TCP].flags & 0x02 != 0`).
   - *Non-TCP Traffic:* Explicitly set to `0`.

---

### 4.2 Handling Incomplete Flows, Malformed Input & Corner Cases
- **Directional Orientation:** A flow's forward direction is fixed by the host that sends the first observed packet. If a TCP packet contains `SYN` without `ACK`, that packet unconditionally sets the forward direction.
- **Incomplete / Timed-out Flows:** Flows are expired upon reaching an **idle timeout of 5.0 seconds** or an **active timeout of 120.0 seconds**. Features are computed using all packets observed up to the timeout.
- **Malformed / Non-IP Packets:** ARP, LLDP, STP, and malformed frames with invalid IP headers are dropped immediately at the BPF filter layer (`ip or ip6`).
- **Division-by-Zero Protection:** All rate calculations (e.g. packets/sec) convert $0.0$-duration division results from `inf` to `nan`, which the `SimpleImputer` replaces with training medians.

---

## 5. Database Migration & Backup Plan

### 5.1 Pre-Migration Safety Backup Procedure
Before any schema changes or migrations are initiated, a full snapshot of `db.sqlite3` must be created:
```powershell
# 1. Verify backend server is not running
# 2. Execute binary snapshot of SQLite database
Copy-Item backend\db.sqlite3 backend\db.sqlite3.backup_phase4_pre_migration
# 3. Verify backup file size matches original
Get-Item backend\db.sqlite3* | Select-Object Name, Length, LastWriteTime
```

### 5.2 Schema Repair Strategy (Pending User Approval)
To reconcile the SQLite schema without violating the project history or modifying existing files:
- **Root Problem:** Table `machine_learning_trainedmodel` is missing column `trained_at`, but `0001_initial.py` already includes `trained_at`, preventing Django's `makemigrations` from detecting a difference.
- **Safe Remediation Options:**
  - **Option 1 (Direct SQL Alignment - Zero Risk to Migration Tree):**
    Execute a direct SQL alter statement against `db.sqlite3`:
    ```sql
    ALTER TABLE machine_learning_trainedmodel ADD COLUMN trained_at datetime DEFAULT CURRENT_TIMESTAMP;
    ```
    This adds the missing column directly without generating synthetic migration conflicts or altering Django's migration graph.
  - **Option 2 (Formal Django Data/Schema Migration):**
    Create a standalone migration file `0003_repair_trained_at_column.py` in `backend/machine_learning/migrations/` using `migrations.RunSQL` with a backward-compatible check.
- **Rollback Plan:**
  If an error occurs during repair, restoring the database takes seconds:
  ```powershell
  Copy-Item backend\db.sqlite3.backup_phase4_pre_migration backend\db.sqlite3 -Force
  ```
- *Strict Rule: Neither option will be executed until explicit implementation approval is granted.*

---

## 6. Proposed System Architecture (Scapy + REST 1.5s Polling)

```mermaid
flowchart TD
    subgraph HostCapture["Host Packet Capture Layer"]
        NIC["Npcap Loopback / Physical Adapter"] -->|Headers Only| SNIF["Scapy AsyncSniffer (Thread 1)"]
        SNIF -->|Drop Payload immediately| QUEUE["Thread-Safe Bounded Packet Queue"]
    end

    subgraph FlowEngine["Bidirectional Flow Engine"]
        QUEUE -->|Pop Packet| FT["FlowTable State Engine"]
        FT -->|Active Timeout: 120s\nIdle Timeout: 5s\nFIN / RST Flags| REAP["Flow Auditor (Thread 2)"]
    end

    subgraph FeatureML["Extraction & ML Inference"]
        REAP --> EXTRACT["8-Feature Calculator (Durations in μs)"]
        EXTRACT --> ADAPTER["Model Compatibility Adapter"]
        ADAPTER --> MODEL["Random Forest Benchmark Artifact\n(random_forest_1.joblib)"]
        MODEL --> DEDUP["30s Sliding Window De-duplicator"]
    end

    subgraph StorageTelemetry["Storage & Telemetry Buffer"]
        DEDUP -->|dataset=None, is_live=True| DB[("DetectionRecord & SecurityAlert")]
        DEDUP -->|Append Flow| RING["In-Memory Ring Buffer (Last 200 Flows)"]
    end

    subgraph FrontendDashboard["React SOC Dashboard"]
        RING -->|GET /api/v1/network/live/status/\nGET /api/v1/network/live/flows/| REST["Axios Short-Polling (Every 1.5s)"]
        REST --> UI1["Live KPIs (pps, fps, Threats)"]
        REST --> UI2["Real-Time Flow Table"]
        REST --> UI3["Dynamic Topology Graph Update"]
    end
```

### Architectural Highlights
- **Zero Overhead Polling:** By keeping the latest 200 flows and rolling statistics in an in-memory ring buffer, polling at 1.5-second intervals executes in $< 2$ ms without generating database read-locks.
- **Distinguishing Telemetry:** All live records are saved with `dataset=None`. Serializers include `is_live: true` so the frontend and API consumers can unambiguously separate live network traffic from historical CSV datasets.
- **Resource Limits:** Ingestion queue capped at 5,000 packets; active flow table capped at 10,000 concurrent flows.

---

## 7. Safe Packet Capture Testing Procedures

To guarantee safety and prevent accidental network disruption or unauthorized packet transmission:

### Test Mode 1: Synthetic PCAP Replay (Offline Validation)
- Reads packets from a local `.pcap` file using `scapy.utils.rdpcap` and feeds them directly into `FlowTable`.
- Zero network emissions; tests flow calculation, timeouts, and inference deterministically.

### Test Mode 2: Local Loopback Socket Injection (Host Validation)
- Binds Scapy strictly to `\Device\NPF_Loopback` (127.0.0.1).
- Uses Python `socket` scripts to generate controlled network transactions:
  1. *Benign Traffic:* HTTP GET requests to `http://127.0.0.1:8000/api/v1/health/`.
  2. *Simulated Port Scan:* Sequential SYN connection attempts across a small range of closed local ports (e.g., ports 9990–9995).
- Completely isolated to the local host machine.

### Strict Testing Constraints
- **Banned:** No promiscuous sniffing on external Wi-Fi or corporate subnets.
- **Banned:** No automated external packet generation or outbound DDoS/flooding.

---

## 8. Finalized API Specifications

All endpoints require JWT Bearer authentication under `/api/v1/network/live/`.

### 8.1 `GET /api/v1/network/live/interfaces/`
Returns detected capture interfaces.
- **Response (200 OK):**
  ```json
  {
    "interfaces": [
      {
        "id": "\\Device\\NPF_Loopback",
        "name": "Npcap Loopback Adapter",
        "ip": "127.0.0.1",
        "is_loopback": true
      },
      {
        "id": "\\Device\\NPF_{18D0C919-...}",
        "name": "Wi-Fi",
        "ip": "10.111.232.250",
        "is_loopback": false
      }
    ]
  }
  ```

### 8.2 `POST /api/v1/network/live/start/`
Starts the capture daemon.
- **Request Body:**
  ```json
  {
    "interface": "\\Device\\NPF_Loopback",
    "model_name": "random_forest",
    "bpf_filter": "ip"
  }
  ```
- **Response (200 OK):**
  ```json
  {
    "status": "running",
    "interface": "Npcap Loopback Adapter",
    "model_name": "random_forest",
    "started_at": "2026-11-08T18:15:00Z"
  }
  ```

### 8.3 `POST /api/v1/network/live/stop/`
Stops the capture daemon and flushes pending flows.
- **Response (200 OK):**
  ```json
  {
    "status": "stopped",
    "uptime_seconds": 65.2,
    "total_packets": 1840,
    "total_flows": 48,
    "total_threats": 4
  }
  ```

### 8.4 `GET /api/v1/network/live/status/`
Pollable health and throughput metrics (called every 1.5s by React).
- **Response (200 OK):**
  ```json
  {
    "is_running": true,
    "interface": "Npcap Loopback Adapter",
    "model_name": "random_forest",
    "uptime_seconds": 32,
    "packets_per_second": 45.2,
    "flows_per_second": 2.1,
    "active_tracked_flows": 6,
    "total_packets": 1450,
    "total_flows": 38,
    "threats_count": {
      "BENIGN": 35,
      "PortScan": 3
    },
    "average_latency_ms": 1.2
  }
  ```

### 8.5 `GET /api/v1/network/live/flows/`
Fetches recent flows from the in-memory ring buffer.
- **Query Params:** `limit=50`
- **Response (200 OK):**
  ```json
  {
    "count": 2,
    "flows": [
      {
        "id": "flow-102",
        "source_ip": "127.0.0.1",
        "destination_ip": "127.0.0.1",
        "destination_port": 9991,
        "protocol": "TCP",
        "duration_ms": 12.4,
        "packet_count": 3,
        "prediction": "PortScan",
        "confidence": 0.96,
        "severity": "medium",
        "is_live": true,
        "timestamp": "2026-11-08T18:15:22Z"
      }
    ]
  }
  ```

---

## 9. Finalized React Dashboard Design

### 9.1 Component Hierarchy in `frontend/src/`
- **`src/services/liveMonitoringService.js`:**
  Axios client with `1500ms` interval polling loop, automatic cleanup on unmount, and `AbortController` cancellation.
- **`src/pages/NetworkMonitor.jsx` Tabbed Layout:**
  - **Tab 1: "Historical Dataset Topology"** (Preserves existing Phase 3 functionality).
  - **Tab 2: "Live Network Monitor"** (Phase 4 live telemetry view).
- **Subcomponents:**
  - `LiveControlBar.jsx`: Interface dropdown, Start/Stop button, Live Pulse indicator.
  - `LiveMetricsCards.jsx`: Packets/sec, Flows/sec, Threat breakdown counter, Latency gauge.
  - `LiveFlowFeed.jsx`: Interactive table with color-coded severity badges and confidence meters.
  - `LiveTopologyView.jsx`: Directly links live 5-tuples into `@xyflow/react` node graph.

---

## 10. Stage-Wise Implementation Roadmap & Acceptance Criteria

```mermaid
flowchart LR
    S1["Stage 4.1:\nDatabase & Compatibility Shims"] --> S2["Stage 4.2:\nScapy Sniffer & FlowTable"]
    S2 --> S3["Stage 4.3:\nFeature Extraction & Inference"]
    S3 --> S4["Stage 4.4:\nREST APIs (1.5s Polling)"]
    S4 --> S5["Stage 4.5:\nReact Live SOC Dashboard"]
    S5 --> S6["Stage 4.6:\nControlled Verification"]
```

### Stage 4.1: Database Stabilization & Model Compatibility Layer
- **Tasks:**
  - Apply the approved SQLite schema repair to restore `trained_at`.
  - Add the `preprocessor is None` fallback adapter in `predict_with_artifact`.
  - Add compatibility guards for non-network model artifacts.
- **Acceptance Criteria:** `TrainedModel.objects.all()` executes without SQL errors; `predict_with_artifact` predicts on `random_forest_1.joblib` without `KeyError`.

### Stage 4.2: Scapy Sniffer & Bidirectional Flow Table Engine
- **Tasks:**
  - Implement `backend/network/live/sniffer.py` with Scapy `AsyncSniffer`.
  - Implement `backend/network/live/flow_table.py` with 5-tuple tracking and expiration timers.
- **Acceptance Criteria:** Injecting 50 test packets produces correctly grouped bidirectional flows with valid forward/backward packet counts.

### Stage 4.3: Feature Extraction, Unit Normalization & Live Inference
- **Tasks:**
  - Implement `backend/network/live/extractor.py` generating the 8 features with microsecond timings.
  - Connect flow auditor to `predict_with_artifact`.
- **Acceptance Criteria:** Extracted flow features evaluate through `random_forest_1.joblib` yielding valid attack/benign labels.

### Stage 4.4: Alert De-duplication & REST Endpoints
- **Tasks:**
  - Implement 30s sliding-window de-duplication in `backend/network/live/deduplicator.py`.
  - Expose `/interfaces/`, `/start/`, `/stop/`, `/status/`, `/flows/`.
  - Implement in-memory ring buffer (last 200 flows).
- **Acceptance Criteria:** All REST endpoints respond within $< 10$ ms; de-duplication suppresses duplicate alerts from repeated scans.

### Stage 4.5: React Live Monitoring Dashboard
- **Tasks:**
  - Implement `liveMonitoringService.js` with 1.5-second polling.
  - Build `LiveControlBar`, `LiveMetricsCards`, and `LiveFlowFeed` in `NetworkMonitor.jsx`.
- **Acceptance Criteria:** Analyst can toggle live capture in browser; metrics update every 1.5 seconds; live threats display with severity badges.

### Stage 4.6: Controlled Traffic Testing & Latency Benchmarking
- **Tasks:**
  - Run synthetic PCAP replay and local loopback socket tests.
  - Benchmark detection latency (target: $< 50$ ms).
- **Acceptance Criteria:** Full automated test suite passes with zero regressions; zero packet drops under 2,500 pps burst; documentation published.
