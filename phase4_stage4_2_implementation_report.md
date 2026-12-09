# CyberKavach AI – Phase 4: Stage 4.2 Implementation Report

**Module:** Real-Time Network Monitoring Engine & Bidirectional Flow Table  
**Branch:** `feature/phase-4-live-monitoring`  
**Base Commit:** `2970097` (Phase 3 accepted state)  
**Status:** Completed & Fully Verified  
**Date:** 2026-11-16  

---

## 1. Executive Summary

In Stage 4.2, we implemented the foundational real-time network capture and bidirectional flow aggregation engine for CyberKavach AI. The engine captures network packets using Scapy's `AsyncSniffer`, aggregates them into bidirectional flows within a thread-safe, bounded-memory `FlowTable`, and extracts the exact eight benchmark features required by the authentic CICIDS2017 Random Forest model (`backend/trained_models/random_forest_1.joblib`).

### Scope Compliance
- **Stage 4.2 Only:** Implemented network capture, bidirectional flow aggregation, and feature extraction.
- **Strict Isolation:** No live ML inference was invoked.
- **Zero Database Mutations:** No detection records or live monitoring events were written to SQLite (`DetectionRecord`).
- **Zero Frontend / API Endpoints Added:** No REST live endpoints or React UI components were created in this stage.
- **Zero Dependencies Added:** No external packages were downloaded; Scapy 2.8.0 was integrated from the verified local environment.
- **Zero Payload Retention:** Packet `Raw` payload layers are stripped immediately in memory upon arrival; no payload data is ever logged, cached, or persisted.

---

## 2. Architecture Overview

```
                                [ Live Network / Loopback Traffic ]
                                                 │
                                                 ▼
                                     ┌───────────────────────┐
                                     │  PacketCaptureEngine  │
                                     │ (Scapy AsyncSniffer)  │
                                     └───────────┬───────────┘
                                                 │
                                                 ▼ [Packet Callback: _on_packet]
                                    ┌────────────────────────┐
                                    │ Zero-Payload Stripping │
                                    │ (del packet['Raw'])    │
                                    └────────────┬───────────┘
                                                 │
                                                 ▼
                                      ┌────────────────────┐
                                      │     FlowTable      │
                                      │ Canonical 5-Tuple  │
                                      │ Bidirectional Map  │
                                      │  (LRU Max 10,000)  │
                                      └──────────┬─────────┘
                                                 │
                             ┌───────────────────┴───────────────────┐
                             │                                       │
                      [Active Flows]                         [Expired Flows]
                             │                            (Idle / Active Timeout)
                             ▼                                       │
                  ┌──────────────────────┐                           ▼
                  │  FlowTable Tracking  │                ┌────────────────────┐
                  │ (Bytes, Pkts, Flags) │                │  FeatureExtractor  │
                  └──────────────────────┘                │ (8 CICIDS Features)│
                                                          └──────────┬─────────┘
                                                                     │
                                                                     ▼
                                                          ┌────────────────────┐
                                                          │  pandas.DataFrame  │
                                                          │  (Stage 4.3 Input) │
                                                          └────────────────────┘
```

---

## 3. Packet Capture Engine (`backend/network/capture/packet_capture.py`)

### 3.1 Components & Capabilities
1. **Asynchronous Non-Blocking Capture:**
   - Powered by Scapy's `AsyncSniffer` with `store=False` to ensure that Scapy does not accumulate raw packet objects in heap memory.
   - Run in an isolated worker thread managed through thread-safe `start()`, `stop()`, and `get_status()` methods.
2. **Windows & Npcap Integration:**
   - Detects Npcap driver installation in `C:\Windows\System32\Npcap`.
   - Enumerates physical and virtual network adapters via `scapy.arch.windows.get_windows_if_list()`, falling back cleanly to `scapy.all.conf.ifaces`.
   - Resolves human-friendly adapter names, descriptions, and GUIDs (`\Device\NPF_{...}`) to valid Scapy device identifiers.
3. **Graceful Permission & Error Handling:**
   - Detects Windows Npcap "Admin-only Mode" restrictions.
   - Raises structured domain exceptions:
     - `CapturePermissionError`: Catches OS permission denials and informs the operator of administrative credential requirements.
     - `InterfaceNotFoundError`: Handled when an unmapped or unavailable interface is requested.
     - `PacketCaptureError`: General capture initialization errors.
4. **Configurable BPF Filtering:**
   - Defaults to `'ip or ip6'` to exclude non-routable link-layer noise (e.g., raw ARP, STP) while capturing all IPv4 and IPv6 traffic.

---

## 4. Flow Table Design & Bidirectional Aggregation (`backend/network/capture/flow_table.py`)

### 4.1 Canonical 5-Tuple Identifier
To aggregate bidirectional traffic (initiator $\rightarrow$ responder and responder $\rightarrow$ initiator) into a single flow record, the table computes a symmetric canonical key:
$$\text{canonical\_key} = (\min(\text{endpoint}_1, \text{endpoint}_2), \max(\text{endpoint}_1, \text{endpoint}_2), \text{protocol})$$
where $\text{endpoint}_i = (\text{ip}_i, \text{port}_i)$.

Regardless of whether packet $A \rightarrow B$ or $B \rightarrow A$ arrives first, both resolve to the identical dictionary key in the flow table.

### 4.2 Initiator & Direction Resolution
- **First-Packet Rule:** The endpoint that originates the first observed packet of the flow is assigned as the `initiator` (`initiator_ip`, `initiator_port`), and the destination endpoint is assigned as the `responder` (`responder_ip`, `responder_port`).
- **Forward Traffic:** Any subsequent packet where $(\text{src\_ip}, \text{sport}) == \text{initiator}$ increments `fwd_packets` and adds to `fwd_bytes`.
- **Backward Traffic:** Any subsequent packet where $(\text{src\_ip}, \text{sport}) == \text{responder}$ increments `bwd_packets` and adds to `bwd_bytes`.
- **Destination Port:** The model's required `Destination Port` is permanently bound to `responder_port` (the transport port of the forward destination), consistent with network flow standards.

### 4.3 Flow State Tracked
| Attribute | Type | Description |
|---|---|---|
| `canonical_key` | `Tuple` | Symmetric 5-tuple identifier |
| `initiator_ip` / `initiator_port` | `str` / `int` | Forward source endpoint |
| `responder_ip` / `responder_port` | `str` / `int` | Forward destination endpoint |
| `protocol` / `protocol_name` | `int` / `str` | Transport protocol (6=TCP, 17=UDP, 1=ICMP) |
| `first_seen` / `last_seen` | `float` | POSIX timestamps (seconds) |
| `packet_timestamps` | `List[float]` | Microsecond-accurate list of packet arrival times |
| `fwd_packets` / `bwd_packets` | `int` | Packet count in forward and backward directions |
| `fwd_bytes` / `bwd_bytes` | `int` | Byte totals (IP header + payload) |
| `init_win_bytes_fwd` | `int` | Initial TCP window advertisement of first forward packet |
| `syn_flags` | `int` | Count of packets carrying the TCP SYN flag |
| `fin_flags` / `rst_flags` | `int` | Count of TCP FIN / RST teardown flags |
| `is_terminated` | `bool` | Set to `True` upon observing FIN or RST |

### 4.4 Flow Expiration & Reaper Mechanism
The `reap_expired_flows(current_time=None)` method scans and purges flows based on three configurable timeouts:
1. **Idle Timeout (`idle_timeout = 5.0s`):** Flow is inactive if no packets have been observed for $> 5.0$ seconds.
2. **Active Timeout (`active_timeout = 120.0s`):** Long-running flows are reaped after $120.0$ seconds to emit intermediate metrics.
3. **TCP Termination Timeout (`fin_timeout = 1.0s`):** Terminated flows (FIN/RST) are reaped after a 1-second grace window to capture final ACK handshakes.

### 4.5 Bounded Memory Management (DoS Defense)
- Flow table capacity is capped at `max_flows = 10,000`.
- If memory limit is reached during high traffic or a SYN flood, `_evict_oldest_flow_unlocked()` triggers an emergency LRU eviction, popping the flow with the oldest `last_seen` timestamp.
- Counter `total_flows_evicted` records memory pressure events for diagnostic telemetry.

---

## 5. Feature Extractor Specification (`backend/network/capture/feature_extractor.py`)

The extractor converts aggregated `FlowRecord` objects into the exact feature representation expected by `backend/trained_models/random_forest_1.joblib`.

### 5.1 Benchmark Feature Formulas and Semantics

| # | Feature Name | Target Dtype | Formula / Source | Units | Edge-Case Handling |
|---|---|---|---|---|---|
| 1 | `Destination Port` | `int64` | `flow.responder_port` | Port number (0–65535) | 0 for ICMP |
| 2 | `Flow Duration` | `float64` | $(t_{\text{last}} - t_{\text{first}}) \times 10^6$ | Microseconds ($\mu s$) | $0.0$ when $N \le 1$ |
| 3 | `Total Fwd Packets` | `int64` | `flow.fwd_packets` | Count | $\ge 1$ |
| 4 | `Total Backward Packets` | `int64` | `flow.bwd_packets` | Count | $\ge 0$ |
| 5 | `Total Length of Fwd Packets` | `float64` | `flow.fwd_bytes` | Bytes | Wire / IP length |
| 6 | `Flow IAT Mean` | `float64` | $\frac{t_{\text{last}} - t_{\text{first}}}{N - 1} \times 10^6$ | Microseconds ($\mu s$) | $0.0$ when $N \le 1$ |
| 7 | `Init Win Bytes Fwd` | `int64` | `flow.init_win_bytes_fwd` | Bytes | 0 for UDP/ICMP |
| 8 | `SYN Flag Count` | `int64` | `flow.syn_flags` | Count | 0 for UDP/ICMP |

### 5.2 Floating Point & Schema Guarantees
- `FeatureExtractor.to_dataframe(flows)` produces a strictly ordered `pandas.DataFrame` matching `BENCHMARK_8_FEATURES`.
- All values are guaranteed finite (no `NaN`, `None`, or `inf`).
- Compatible with `backend/machine_learning/pipeline.py:predict_with_artifact`.

---

## 6. Security and Privacy Safeguards

1. **Zero Payload Storage:**
   - In `_packet_callback()`, `if packet.haslayer('Raw'): del packet['Raw']` is executed immediately.
   - `FlowRecord` does not contain payload fields or buffers.
2. **Restricted Interface Binding:**
   - Capture requires explicit interface selection or defaults to host loopback.
   - External network probing, active scanning, or outbound packet injection is strictly prohibited.
3. **No Database Writes:**
   - Raw flow data is kept in transient heap memory only. No database models or migrations were touched.

---

## 7. Verification and Test Results

A comprehensive unit and integration test suite was created in `backend/tests/test_stage4_2_capture_and_flow_table.py` (20 test cases).

### 7.1 Stage 4.2 Test Suite Breakdown
- `FeatureExtractorTests`:
  - `test_extract_flow_features_8_fields`: Verified all 8 features, exact names, order, and microsecond unit conversions.
  - `test_single_packet_flow_edge_case`: Verified that single-packet flows ($N=1$) safely output $0.0$ for Flow Duration and Flow IAT Mean.
  - `test_to_dataframe_schema_and_types`: Verified pandas DataFrame dtypes (`int64`, `float64`), ordering, and absence of NaNs.
- `FlowTableTests`:
  - `test_bidirectional_aggregation_same_flow`: Verified forward SYN and backward SYN-ACK aggregate to 1 flow.
  - `test_multi_flow_separation`: Verified 3 distinct endpoints produce 3 distinct flows.
  - `test_udp_flow_tracking`: Verified UDP flow extraction without TCP flags.
  - `test_icmp_flow_tracking`: Verified ICMP flow mapping with responder port 0.
  - `test_ipv6_flow_tracking`: Verified IPv6 flow aggregation and TCP window tracking.
  - `test_idle_timeout_expiration`: Verified reaper purges flow after idle timeout.
  - `test_active_timeout_expiration`: Verified reaper purges flow exceeding active timeout.
  - `test_tcp_termination_fin_rst`: Verified termination flag and post-FIN reaping.
  - `test_bounded_memory_eviction`: Verified LRU eviction when table exceeds `max_flows`.
- `PacketCaptureEngineTests`:
  - `test_zero_payload_enforcement`: Verified that `Raw` payload layers are stripped immediately.
  - `test_check_npcap_status`: Verified diagnostic reporting of Npcap and Scapy.
  - `test_list_interfaces`: Verified enumeration of Windows network interfaces.
  - `test_resolve_interface`: Verified resolver for names and descriptions.
  - `test_concurrency_lock_prevents_multiple_runs`: Verified prevention of concurrent sniffers.
  - `test_get_status_structure`: Verified status and uptime reporting.
  - `test_mock_capture_lifecycle`: Verified start and stop lifecycle with AsyncSniffer.
  - `test_permission_error_handling`: Verified `CapturePermissionError` handling for Admin-only mode.

### 7.2 Full Regression Test Run
```
Creating test database for alias 'default'...
Ran 71 tests in 40.725s

OK
Destroying test database for alias 'default'...
Found 71 test(s).
System check identified no issues (0 silenced).
```
- **Historical & Stage 4.1 Tests:** 51/51 PASSED.
- **Stage 4.2 New Tests:** 20/20 PASSED.
- **Total:** 71/71 PASSED (100% success rate).

---

## 8. Modified and New Files

| File Path | Action | Description |
|---|---|---|
| `backend/network/capture/__init__.py` | Created | Package exports for `FlowTable`, `FeatureExtractor`, `PacketCaptureEngine` |
| `backend/network/capture/flow_table.py` | Created | Bidirectional flow table, canonical 5-tuple, reaper, bounded LRU |
| `backend/network/capture/feature_extractor.py` | Created | 8-feature extractor, DataFrame serializer, unit conversions |
| `backend/network/capture/packet_capture.py` | Created | Scapy AsyncSniffer wrapper, zero-payload enforcement, interface resolver |
| `backend/tests/test_stage4_2_capture_and_flow_table.py` | Created | 20 comprehensive unit tests |
| `phase4_stage4_2_implementation_report.md` | Created | Stage 4.2 implementation deliverable |

---

## 9. Git Repository Integrity

```
On branch feature/phase-4-live-monitoring
Your branch is up to date with 'origin/feature/phase-4-live-monitoring'.

Changes not staged for commit:
	modified:   backend/machine_learning/pipeline.py

Untracked files:
	backend/db.sqlite3.backup_phase4_pre_migration
	backend/machine_learning/migrations/0003_repair_trained_at_and_model_names.py
	backend/network/capture/
	backend/tests/test_stage4_1_artifact_and_migration.py
	backend/tests/test_stage4_2_capture_and_flow_table.py
	phase4_architecture_plan.md
	phase4_stage4_1_final_verification.md
	phase4_stage4_1_implementation_report.md
	phase4_stage4_2_implementation_report.md

no changes added to commit (use "git add" and/or "git commit -a")
```
- No commits or pushes have been performed.
- Phase 1–3 tags, branches, and historical migrations remain untouched.

---

## 10. Remaining Limitations & Readiness for Stage 4.3

1. **Npcap Admin-only Mode:**
   - In environments where Npcap was installed with "Admin-only Mode", opening live network adapters without Administrator elevation raises an OS permission error. The engine correctly catches this as `CapturePermissionError`.
2. **Next Stage (Stage 4.3):**
   - Stage 4.3 will implement the read-only live monitoring REST API (`/api/network/live/status/`, `/api/network/live/flows/`, `/api/network/live/start/`, `/api/network/live/stop/`), background capture thread coordinator, and feed reaped flows into the Stage 4.1 Random Forest adapter (`random_forest_1.joblib`).
