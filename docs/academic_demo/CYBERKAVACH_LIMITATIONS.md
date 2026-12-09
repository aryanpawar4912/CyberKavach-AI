# CyberKavach AI — Known Limitations & Scope Boundaries

1. **CICIDS2017-Specific Pinned Supervised Model:**
   The live inference baseline (`random_forest_v2_validated_bb006b727697.joblib`) is trained strictly on 8 canonical CICIDS2017 features (`Destination Port`, `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Flow IAT Mean`, `Init Win Bytes Fwd`, `SYN Flag Count`) and 4 classes (`BENIGN`, `BruteForce`, `DDoS`, `PortScan`). NSL-KDD and UNSW-NB15 models are blocked from live `live_cicids2017_8feat` activation.

2. **No Proven Zero-Day Detection Performance:**
   While P3 implements unsupervised Isolation Forest and One-Class SVM in `AnomalyLab`, these are explicitly marked **experimental**, excluded from supervised live deployment, and do not constitute a validated zero-day detector.

3. **Native Npcap Hardware Validation Scope Limitations:**
   Native packet reception (`36,331` packets received and accepted, `0` rejected) and live supervised inference (`379` flows generated, `379` flows dequeued, `379` successful inferences, `379` `BENIGN` predictions skipped, `0` inference failures, `0` queue drops) have been verified on one Windows Wi-Fi adapter (`Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter`, `native_npcap`, `live` mode) during a bounded 120-second test. Remaining hardware validation boundaries:
   - Only one host and one Wi-Fi adapter were tested.
   - Only benign traffic was observed (`0` persisted threat detections).
   - Malicious native threat detection was not demonstrated in this run.
   - Long-duration stability and high-throughput stress testing were not evaluated.
   - Zero-day detection was not evaluated.

4. **P6 Threat Response Is Simulation Only (`REAL NETWORK ENFORCEMENT NOT IMPLEMENTED`):**
   All P6 actions (`SIMULATE_BLOCK_SOURCE`, `SIMULATE_QUARANTINE_FLOW`, `SIMULATE_RATE_LIMIT_SOURCE`, `SIMULATE_MONITOR_ONLY`) are evaluated inside `LabPolicySimulator` against `capture_source='synthetic_lab'` sessions only. No Windows Firewall, `netsh`, Npcap, router, or OS network-blocking commands are executed.

5. **PostgreSQL Recovery Tested via Mocked Subprocesses Only:**
   `backup_cyberkavach` and `verify_backup_restore` include PostgreSQL `pg_dump`/`pg_restore` support with pre-flight empty-target checks, but local Windows verification used SQLite; PostgreSQL recovery has only mocked `subprocess.run` test coverage because PostgreSQL binaries are not installed locally.

6. **SQLite Development Concurrency Limitation:**
   Local development uses SQLite, where `select_for_update()` is a no-op and transactions use `DEFERRED` database-level write locks. Production row-level locking requires PostgreSQL.

7. **In-Memory Queue & Correlation Scope:**
   `InferenceQueue` and `LiveCaptureCoordinator` operate in-memory per process, and temporal correlation defaults to `'simulation'` mode (`TEMPORAL_CORRELATION_MODE='simulation'`).

8. **Behavioral TCP SYN PortScan Heuristic Scope:**
   The `BehavioralPortScanDetector` (`behavioral_portscan_heuristic`, default threshold `>= 8` distinct destination TCP ports per `(source_ip, destination_ip)` within a `10.0s` sliding monotonic window) is a deterministic rule-based heuristic operating independently of the pinned Random Forest v2 single-flow classifier. Because it is a heuristic rather than a benchmarked ML model, no detection accuracy or production effectiveness metrics are claimed without an evaluation dataset, and legitimate multi-port diagnostic/discovery tools could trigger false positives if they probe 8+ TCP ports on a single target within 10 seconds.
