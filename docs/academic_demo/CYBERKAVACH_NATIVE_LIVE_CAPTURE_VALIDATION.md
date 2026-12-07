# CyberKavach AI — Native Live Capture Hardware Validation (Sanitized Public Summary)

## 1. Test Conditions

This document summarizes the bounded hardware validation run of CyberKavach AI's native Windows Npcap capture and live supervised ML inference pipeline:

- **Host Platform:** Windows (elevated Administrator session)
- **Network Adapter:** `Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter` (explicitly selected Wi-Fi interface; local IP, MAC, and device GUID redacted for public documentation)
- **Capture Source:** `native_npcap`
- **Inference Mode:** `live` (`ML_INFERENCE_ENABLED=True`, `ML_LIVE_MODE_ENABLED=True`, `shadow=False`)
- **Duration:** `120` seconds (bounded run)
- **Final Lifecycle State:** `STOPPED` following graceful bounded shutdown

*(Note: Earlier P4/P8 preflight baselines only enumerated Windows interfaces without elevated packet reception; this hardware validation run supersedes that preflight-only baseline.)*

---

## 2. Observed Metrics

| Metric | Observed Value |
| --- | --- |
| Packets Received | `36,331` |
| Packets Accepted | `36,331` |
| Packets Rejected | `0` |
| Flows Generated | `379` |
| Flows Dequeued | `379` |
| Successful Inferences | `379` |
| `BENIGN` Predictions Skipped | `379` |
| Inference Failures | `0` |
| Queue Drops | `0` |
| Persistence Failures | `0` |
| Persisted Threat Detections | `0` |
| Inference Mode | `live` |
| Final Lifecycle State | `STOPPED` |

---

## 3. Interpretation

- **Intentional `BENIGN` Exclusion:** `LiveInferenceWorker` intentionally skips persisting `BENIGN` predictions into `LiveDetection` (enforced by both worker logic and database constraints restricting persisted rows to `BruteForce`, `DDoS`, and `PortScan`). Therefore, `0` persisted threat detections during normal Wi-Fi traffic reflects `379` `BENIGN` classifications (`benign_skipped: 379`), not an inference failure.
- **Verification Summary:**
  - **Native packet reception:** Verified (`36,331` packets received and accepted, `0` rejected).
  - **Live supervised inference:** Verified (`379` flows dequeued, `379` successful inferences, `0` inference failures, `0` queue drops).
  - **Malicious traffic detection during this run:** Not demonstrated (all observed traffic was `BENIGN`).
  - **Zero-day detection:** Not evaluated.

---

## 4. Remaining Limitations

1. Only one Windows host and one Wi-Fi adapter (`Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter`) were tested.
2. Only benign traffic was observed (`0` persisted threat detections).
3. Malicious native threat detection was not demonstrated in this run.
4. Long-duration stability and high-throughput stress testing were not evaluated.
5. Zero-day detection was not evaluated.
