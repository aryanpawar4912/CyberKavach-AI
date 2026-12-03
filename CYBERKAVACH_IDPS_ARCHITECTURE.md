# CYBERKAVACH AI — MASTER TECHNICAL ARCHITECTURE: IDPS & SOC PLATFORM
**A Machine Learning-Based Framework for Detecting Cyber Threats in Digital Systems**

---

## 1. System Taxonomy & Separation of Concerns

A core requirement of CyberKavach AI is maintaining an honest, technically rigorous distinction between three coupled but functionally distinct systems:

```mermaid
flowchart TD
    subgraph S1["1. Network Intrusion Detection System (IDS)"]
        CAP["Ingestion Engines<br/>(CSV / Flow Replay / Scapy Sniffer)"] --> AGG["FlowTable Aggregator<br/>(Bidirectional 5-Tuple Keys)"]
        AGG --> EXT["8-Feature Extraction Pipeline"]
        EXT --> ML["ML Inference Engine<br/>(Random Forest Benchmark)"]
        ML --> THRESH["Confidence Threshold & Decision Policy"]
    end

    subgraph S2["2. SOC & Incident Platform"]
        THRESH --> ALERTS["Alerts & Triage Queue"]
        ALERTS --> SHAP["Real SHAP TreeExplainer"]
        ALERTS --> INCIDENTS["Incident Correlation & Escalation"]
        INCIDENTS --> WORKSPACES["Role-Based Workspaces<br/>(Standard User / Investigator / Admin)"]
    end

    subgraph S3["3. Intrusion Prevention System (IPS)"]
        INCIDENTS --> POL["Prevention Policy Engine"]
        POL --> SIM["Simulation & Dry-Run Synthesizer<br/>(iptables / netsh)"]
        SIM --> GUARD["Guardrail Validation<br/>(DNS / Gateway / Localhost Protection)"]
    end
```

1. **Intrusion Detection System (IDS):** The telemetry ingestion, bidirectional flow aggregation, feature extraction, and ML inference pipeline that classifies network traffic into `BENIGN`, `BruteForce`, `DDoS`, or `PortScan`.
2. **Security Operations & Incident Platform:** The role-based governance layer, investigation workflows, real-time alerting queue, incident lifecycle management, and real SHAP explainability engine.
3. **Intrusion Prevention System (IPS):** The automated response engine that synthesizes containment actions (firewall rules, connection resets) subject to strict safety guardrails and policy simulation.

---

## 2. Ingestion Modes & Capture Architecture

CyberKavach AI provides three operational ingestion pathways:

### 2.1 Mode 1: Offline Benchmark Ingestion (Batch Processing)
- **Use Case:** Academic benchmarking, historical traffic auditing, model retraining.
- **Mechanism:** Ingestion of pre-extracted flow CSV files (e.g., CICIDS2017). The system validates header schema, drops unmapped columns, sanitizes infinities and missing values, and batches records for inference.

### 2.2 Mode 2: Saved-Flow Replay Engine (Deterministic Simulation)
- **Use Case:** Reproducible SOC incident investigation and demonstration without live packet capture.
- **Mechanism:** Ingests serialized network flow sequences stored in the database, simulating time-stepped traffic delivery to the detection queue. Allows analysts to evaluate alert cadence and SHAP attribution on identical attack profiles.

### 2.3 Mode 3: Live Packet Sniffing (Scapy + Npcap)
- **Use Case:** Live network monitoring in controlled lab environments.
- **Implementation:** Located in `backend/network/capture/packet_capture.py` and `backend/network/capture/flow_table.py`.
- **Packet Sniffing:** Powered by Scapy's `AsyncSniffer` binding to Windows Npcap or Linux raw sockets.
  - Non-storing architecture: `store=False` to prevent memory exhaustion.
  - Zero payload retention: Raw packet payloads are discarded immediately; only TCP/IP header metadata is retained.
- **Bidirectional Flow Aggregator (`FlowTable`):**
  - Canonical 5-tuple hash key:
    $$\text{Key} = (\min(\text{IP}_A, \text{IP}_B), \max(\text{IP}_A, \text{IP}_B), \min(\text{Port}_A, \text{Port}_B), \max(\text{Port}_A, \text{Port}_B), \text{Protocol})$$
  - Active and idle timeout management: Flows are retired upon detecting TCP `FIN`/`RST`, an idle interval of $120\text{ seconds}$, or a maximum active lifespan of $600\text{ seconds}$.
  - Real-time extraction of the mandatory 8-feature vector.

---

## 3. Real-Time Detection & Decision Policy

### 3.1 Strict Feature Schema Enforcement
The detection engine accepts only the validated 8-dimensional feature vector:
1. `Destination Port`
2. `Flow Duration`
3. `Total Fwd Packets`
4. `Total Backward Packets`
5. `Total Length of Fwd Packets`
6. `Flow IAT Mean`
7. `Init Win Bytes Fwd`
8. `SYN Flag Count`

### 3.2 Dual-Tier Confidence Thresholds
To mitigate false positives in live operations (specifically on low-packet web sessions misclassified as BruteForce), the decision engine decouples raw ML predictions from alert escalation:

| Prediction Class | Standard Argmax Threshold | SOC Alert Threshold | Action on High Confidence ($P \ge \text{Threshold}$) | Action on Low Confidence ($P < \text{Threshold}$) |
| :--- | :---: | :---: | :--- | :--- |
| **BENIGN** | $> 0.50$ | — | Recorded in flow telemetry; no alert raised. | — |
| **BruteForce** | $> 0.50$ | $\mathbf{0.85}$ | Creates Tier-1 Security Alert; triggers 60s correlation. | Logged as Low-Confidence Event; no alert. |
| **DDoS** | $> 0.50$ | $\mathbf{0.75}$ | Creates High-Severity Alert; triggers incident escalation. | Logged in telemetry stream. |
| **PortScan** | $> 0.50$ | $\mathbf{0.80}$ | Creates Medium-Severity Alert; tracks host scanning. | Logged in telemetry stream. |

---

## 4. Real SHAP Explainability Engine

Located in `backend/machine_learning/shap_engine.py`, the explainability engine computes exact, mathematically valid Shapley values per prediction using tree-path traversal.

### 4.1 Strict Model Provenance & Fingerprint Verification
1. Detections store a direct foreign key to the exact `TrainedModel` instance that evaluated them.
2. The engine computes the SHA-256 fingerprint of the disk artifact and validates it against the database record before initializing the explainer.
3. No silent fallback to unrelated models is permitted.

### 4.2 Exact TreeExplainer Computation
- The explainer is initialized with the true trained `RandomForestClassifier`:
  ```python
  explainer = shap.TreeExplainer(model, feature_perturbation="tree_path_dependent")
  shap_values = explainer.shap_values(feature_vector)
  ```
- **Additive Consistency Verification:** The sum of all 8 feature SHAP contributions plus the expected base value equals the predicted class log-odds / probability:
  $$\sum_{i=1}^{8} \phi_i(x) + E[f(x)] = f(x)$$
- Outputs are serialized as JSON payloads containing exact base values, feature contributions, and localized waterfall data rendered directly in the React frontend.

---

## 5. Controlled Intrusion Prevention Engine (IPS)

### 5.1 Architecture: Detection vs. Response
In an enterprise or research environment, automatic network blocking poses catastrophic availability risks if a model triggers false positives. CyberKavach AI implements a **Simulation-First Controlled IPS Architecture**:

```
[Threat Detected] 
       │
       ▼
[Incident Promotion] 
       │
       ▼
[IPS Policy Engine] ───► [Rule Synthesis: iptables / netsh]
                                 │
                                 ▼
                     [Safety Guardrail Evaluation]
                                 │
                     ┌───────────┴───────────┐
                     ▼                       ▼
            [Pass Guardrail]        [Fail Guardrail]
                     │                       │
                     ▼                       ▼
           [Dry-Run Simulation]     [CRITICAL ABORT: Protected Host]
                     │
                     ▼
           [Operator Approval] 
           (Optional Manual Step)
```

### 5.2 Synthesized Firewall Rules (Dry-Run Mode)
The IPS engine synthesizes platform-native firewall commands based on detection metadata:
- **Linux (`iptables`):**
  ```bash
  iptables -A INPUT -s <ATTACKER_IP> -p tcp --dport <TARGET_PORT> -j DROP -m comment --comment "CyberKavach-AI: DDoS [Incident #42]"
  ```
- **Windows (`netsh`):**
  ```powershell
  netsh advfirewall firewall add rule name="CyberKavach_Block_<ATTACKER_IP>" dir=in action=block remoteip=<ATTACKER_IP> protocol=TCP localport=<TARGET_PORT>
  ```

### 5.3 Mandatory Safety Guardrails
Before any simulated or active rule is authorized, the `GuardrailValidator` checks the target against an immutable Protected Entities List:
- **Localhost Loopback:** `127.0.0.1`, `::1`
- **RFC 1918 Gateway IPs:** Default gateway addresses (e.g., `192.168.1.1`, `10.0.0.1`)
- **Core Infrastructure Services:** DNS servers (`8.8.8.8`, `1.1.1.1`, local resolver ports), DHCP, NTP
- **Active Admin Session IP:** The remote IP currently connected to the CyberKavach AI console.

Any rule attempting to block a protected host is instantly aborted with an audit violation event.
