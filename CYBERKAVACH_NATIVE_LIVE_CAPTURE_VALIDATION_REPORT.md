# CyberKavach AI — Native Live Capture Hardware Validation Report

## 1. Validation Overview

This report documents the bounded 120-second Windows Wi-Fi native Npcap hardware capture and live supervised ML inference validation run executed on CyberKavach AI.

---

## 2. Capture & Environment Configuration

### Network Interface
- **Adapter:** Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter
- **Windows Interface Name:** `Wi-Fi`
- **IPv4 Address:** `<LOCAL_HOST_IP>`
- **Capture Source:** `native_npcap`
- **Resolved Npcap Device:** `\Device\NPF_{18D0C919-88F0-48C2-81CB-8D7093BE63D3}`

### Runtime & Inference Settings
- **`ML_INFERENCE_ENABLED`:** `True`
- **`ML_LIVE_MODE_ENABLED`:** `True`
- **Startup Inference Mode:** `shadow=False`, `live=True`
- **Capture Duration:** `120` seconds (bounded run)
- **Capture Session ID:** `6b07a30e-03c5-417a-9be9-3df52e71f8da`

---

## 3. Persisted Session & Pipeline Metrics

| Metric | Value | Notes |
| --- | --- | --- |
| `inference_mode` | `live` | Live supervised inference worker active |
| `queue_configured` | `true` | Bounded `InferenceQueue` initialized |
| `queue_capacity` | `5000` | Maximum buffered `FlowSnapshot` capacity |
| `packets_received` | `36331` | Captured from resolved Npcap Wi-Fi device |
| `packets_accepted` | `36331` | `100%` acceptance; `0` rejected |
| `packets_rejected` | `0` | No packet callback drops |
| `flows_generated` | `379` | Bidirectional flows created in `FlowTable` |
| `flows_expired` | `350` | Flows expired during capture; remaining finalized on stop |
| `items_dequeued` | `379` | All `379` generated flows dequeued by `LiveInferenceWorker` |
| `inference_success` | `379` | All `379` dequeued flows classified successfully |
| `inference_failures` | `0` | Zero feature-validation or prediction errors |
| `benign_skipped` | `379` | All `379` flows classified as `BENIGN` |
| `detections_persisted` | `0` | Expected for `100%` `BENIGN` traffic |
| `persistence_failures` | `0` | Zero database write errors |
| `dropped_count` | `0` | Zero queue-capacity overflow drops |
| `retried_count` | `0` | Zero transient DB persistence retries needed |
| **Final Status** | `STOPPED` | Graceful shutdown completed after 120-second run |

---

## 4. Interpretation of `BENIGN` Skipping & `detections_persisted = 0`

`LiveInferenceWorker` is intentionally designed to persist only non-benign threat classes (`BruteForce`, `DDoS`, `PortScan`) into `LiveDetection` and to exclude `BENIGN` predictions from the threat detection feed (enforced both in `LiveInferenceWorker` and by the `live_detection_predicted_class_allowed` database `CheckConstraint` on `LiveDetection`).

Consequently, **`detections_persisted: 0` does not indicate an inference failure**:
- All `379` generated flows (`flows_generated: 379`) were dequeued (`items_dequeued: 379`), evaluated by the pinned supervised model (`inference_success: 379`, `inference_failures: 0`), and explicitly accounted for as `BENIGN` (`benign_skipped: 379`).
- Zero queue drops (`dropped_count: 0`) and zero failures (`inference_failures: 0`, `persistence_failures: 0`) confirm end-to-end pipeline execution from Npcap packet ingestion through flow aggregation, feature extraction, queue buffering, and live ML classification.

---

## 5. Verification Matrix

| Capability | Status | Evidence Basis |
| --- | --- | --- |
| **Native packet reception** | **Verified** | `36331` packets received and accepted (`0` rejected) on `\Device\NPF_{18D0C919-88F0-48C2-81CB-8D7093BE63D3}` (`Wi-Fi`, `<LOCAL_HOST_IP>`). |
| **Live supervised inference** | **Verified** | `inference_mode: live`, `queue_configured: true` (`5000`), `379` flows dequeued, `379` successful inferences, `379` `BENIGN` skipped, `0` inference failures, `0` drops. |
| **Malicious traffic detection during this run** | **Not demonstrated** | All `379` observed flows were classified as `BENIGN`; no `BruteForce`, `DDoS`, or `PortScan` traffic was generated or observed during this session. |
| **Zero-day detection** | **Not evaluated** | Experimental anomaly detection is outside the live supervised pipeline, and no novel/zero-day traffic was tested. |

---

## 6. Acceptance Conclusion & Scope Limitations

### Acceptance Conclusion
The native Windows Npcap capture-to-live-inference pipeline (`Npcap → PacketCaptureEngine → FlowTable → FeatureExtractor → InferenceQueue → LiveInferenceWorker → telemetry`) is **accepted for live native packet reception and live supervised inference** on the target Windows Wi-Fi hardware, with clean `STOPPED` lifecycle completion and full metric accounting across all `36331` packets and `379` flows.

### Hardware & Test-Scope Limitations
1. **Benign-Only Traffic Scope:** The 120-second hardware run observed only normal/benign network traffic (`benign_skipped: 379`, `detections_persisted: 0`). End-to-end persistence of live `BruteForce`, `DDoS`, or `PortScan` alerts over native Npcap hardware was not exercised in this session.
2. **Single Adapter & Host Scope:** Validation was performed on one Windows host using a single Wi-Fi adapter (`Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter`); Ethernet, VPN, or multi-NIC capture environments were not tested in this run.
3. **Bounded Duration:** The session ran for a fixed `120`-second window; long-duration soak stability (hours/days) and sustained high-throughput saturation behavior were not evaluated here.
4. **No Zero-Day / Anomaly Evaluation:** Zero-day or out-of-distribution attack detection was not evaluated in this validation run.
