# CyberKavach AI — Known Limitations & Scope Boundaries

1. **CICIDS2017-Specific Pinned Supervised Model:**
   The live inference baseline (`random_forest_v2_validated_bb006b727697.joblib`) is trained strictly on 8 canonical CICIDS2017 features (`Destination Port`, `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Flow IAT Mean`, `Init Win Bytes Fwd`, `SYN Flag Count`) and 4 classes (`BENIGN`, `BruteForce`, `DDoS`, `PortScan`). NSL-KDD and UNSW-NB15 models are blocked from live `live_cicids2017_8feat` activation.

2. **No Proven Zero-Day Detection Performance:**
   While P3 implements unsupervised Isolation Forest and One-Class SVM in `AnomalyLab`, these are explicitly marked **experimental**, excluded from supervised live deployment, and do not constitute a validated zero-day detector.

3. **Native Npcap Packet Reception Not Validated:**
   `LiveCaptureCoordinator.preflight_native_capture()` confirms Npcap is installed and enumerates 57 interfaces on Windows, but live packet reception requires elevated Windows administrator privileges and has not been validated in this non-elevated environment.

4. **P6 Threat Response Is Simulation Only (`REAL NETWORK ENFORCEMENT NOT IMPLEMENTED`):**
   All P6 actions (`SIMULATE_BLOCK_SOURCE`, `SIMULATE_QUARANTINE_FLOW`, `SIMULATE_RATE_LIMIT_SOURCE`, `SIMULATE_MONITOR_ONLY`) are evaluated inside `LabPolicySimulator` against `capture_source='synthetic_lab'` sessions only. No Windows Firewall, `netsh`, Npcap, router, or OS network-blocking commands are executed.

5. **PostgreSQL Recovery Tested via Mocked Subprocesses Only:**
   `backup_cyberkavach` and `verify_backup_restore` include PostgreSQL `pg_dump`/`pg_restore` support with pre-flight empty-target checks, but local Windows verification used SQLite; PostgreSQL recovery has only mocked `subprocess.run` test coverage because PostgreSQL binaries are not installed locally.

6. **SQLite Development Concurrency Limitation:**
   Local development uses SQLite, where `select_for_update()` is a no-op and transactions use `DEFERRED` database-level write locks. Production row-level locking requires PostgreSQL.

7. **In-Memory Queue & Correlation Scope:**
   `InferenceQueue` and `LiveCaptureCoordinator` operate in-memory per process, and temporal correlation defaults to `'simulation'` mode (`TEMPORAL_CORRELATION_MODE='simulation'`).
