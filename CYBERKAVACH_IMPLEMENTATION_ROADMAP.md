# CYBERKAVACH AI — IDPS IMPLEMENTATION & RESEARCH ROADMAP
**A Machine Learning-Based Framework for Detecting Cyber Threats in Digital Systems**

---

## 1. Vision & Strategic Trajectory

The strategic goal of **CyberKavach AI** is to evolve from an **Offline Machine Learning IDS & Incident Platform** into a fully demonstrable, reproducible, and verifiable **Controlled Network Intrusion Detection & Prevention System (IDPS)**.

This roadmap outlines the milestones required to transition the project across recognized operational classifications.

```mermaid
flowchart LR
    P1["Phase 1: Operational Baseline (Completed)"] --> P2["Phase 2: Data Science Audit (Completed)"]
    P2 --> P3["Phase 3: Threshold Calibration (In Progress)"]
    P3 --> P4["Phase 4: Threat Storyline Correlation"]
    P4 --> P5["Phase 5: Isolated Live Sniffing Testbed"]
    P5 --> P6["Phase 6: Controlled IPS Simulation"]
    P6 --> P7["Phase 7: Production Readiness & Publication"]
```

---

## 2. Milestone Breakdown & Status

### Phase 1: Operational Baseline & Multi-Tier Workspace Stabilization
*Status: **COMPLETED***
- [x] Multi-tier Role-Based Access Control (`standard_user`, `investigator`, `administrator`).
- [x] Dual-identifier authentication backend (case-insensitive email or username with ambiguity rejection).
- [x] Cryptographic session invalidation via `token_version`.
- [x] Seamless layout unification (`.soc-shell`, `.soc-main-surface`) eliminating letterbox borders.
- [x] 100% verified backend regression test suite and clean Vite/React frontend build.

### Phase 2: Empirical Data Science Audit & Provenance Verification
*Status: **COMPLETED***
- [x] Complete cryptographic inventory of CICIDS2017 (2,830,743 raw records across 8 files).
- [x] Standardized 4-class taxonomy (`BENIGN`, `BruteForce`, `DDoS`, `PortScan`).
- [x] Identification and quarantine of 586 ambiguous groups (1,802 conflicting feature vectors).
- [x] Group-aware stratified splitting with zero test holdout leakage.
- [x] Exact model artifact fingerprinting (SHA-256) and strict 8-feature schema enforcement.
- [x] Empirical evaluation on 392,630 test records: 99.61% accuracy, 94.18% macro F1, 99.79% balanced accuracy.

### Phase 3: Calibrated Decision Policies & False-Positive Mitigation
*Status: **IN PROGRESS (Next Immediate Milestone)***
- [ ] Implement dual-tier probability thresholds:
  - Require $P(\text{BruteForce}) \ge 0.85$ for high-severity SOC alert generation.
  - Classify predictions with $0.50 \le P < 0.85$ as low-confidence telemetry.
- [ ] Implement time-window repetition clustering:
  - Aggregate isolated BruteForce detections within a 60-second sliding window.
  - Elevate to an active Incident only when $\ge 5$ suspicious flows target the same destination port.
- [ ] Suppress false alarms on standard benign browser keep-alive probes and transient SSL handshakes.

### Phase 4: Attack Storyline & Threat Correlation Engine
*Status: **PLANNED***
- [ ] Multi-stage attack progression detection:
  - Correlate reconnaissance (PortScan) $\to$ credential harvesting (BruteForce) $\to$ service disruption (DDoS) originating from the same source IP.
- [ ] Temporal graph reconstruction:
  - Link individual `SecurityAlert` records into a unified `AttackStoryline` model.
- [ ] Visual attack storyline timeline in the Investigator Workspace.

### Phase 5: Live Network Ingestion in Isolated Testbed
*Status: **PLANNED***
- [ ] Benchmark Scapy + Npcap packet capture performance under high-rate synthetic traffic (1,000 to 10,000 packets/sec).
- [ ] Validate flow table expiration timers (120s idle, 600s active) under continuous load.
- [ ] Deploy headless worker process for live packet capture to isolate network sniffing from the web server thread.
- [ ] Zero packet drop verification using TAP/loopback test generators (e.g., `tcpreplay` / `scapy`).

### Phase 6: Simulated & Policy-Gated Intrusion Prevention (IPS)
*Status: **PLANNED***
- [ ] Dry-run firewall rule generator (`iptables` and `netsh advfirewall`).
- [ ] Safety guardrail validation engine to permanently prevent blocking DNS, gateways, and loopback.
- [ ] Interactive operator containment dashboard:
  - Analysts can review synthesized rules, inspect SHAP evidence, and manually authorize containment actions.
- [ ] Automated rule rollback timer (e.g., auto-expire temporary block rules after 30 minutes).

### Phase 7: Academic Benchmark & Production Readiness Criteria
*Status: **PLANNED***
- [ ] Automated benchmark reproduction script executing data download, group splitting, training, and holdout evaluation in one command.
- [ ] Containerized deployment manifest (Docker Compose with isolated backend, frontend, PostgreSQL, and packet sniffing worker).
- [ ] Comprehensive research paper / technical report documentation.

---

## 3. Operational System Classification Matrix

To maintain absolute academic and engineering honesty, CyberKavach AI defines the criteria for system maturity:

| Capability Tier | Description | CyberKavach AI Current Status |
| :--- | :--- | :---: |
| **1. Research Prototype** | Static analysis, exploratory Jupyter notebooks, synthetic evaluations. | **Completed Baseline** |
| **2. Offline ML-based IDS** | Ingests CSV network flows, validates schema, classifies threats using genuine models. | **Validated Research Implementation** |
| **3. Flow-Replay IDS** | Simulates live flow arrival from database records, evaluates real-time alert queues. | **Functional Experimental Prototype** |
| **4. SOC & Incident Platform** | Multi-role workspaces, triage queues, incident escalation, real SHAP attribution. | **Operational Application Layer** |
| **5. Live Network IDS** | Captures raw Ethernet packets via Npcap/Scapy, aggregates flows, performs real-time inference. | **Functional Lab Implementation** *(Driver/Service installed; unit-tested; requires host privileges)* |
| **6. Controlled IDPS** | Detects intrusions and simulates verified firewall containment with safety guardrails. | **In Design & Specification** *(Zero OS command execution; dry-run only)* |
| **7. Production-Ready IDPS** | High-throughput kernel-bypass packet inspection (e.g., DPDK/eBPF) with automated inline blocking. | **Future Work (Out of Scope)** |
