# CYBERKAVACH AI — APPLICATION SECURITY & DATA PRIVACY AUDIT
**A Machine Learning-Based Framework for Detecting Cyber Threats in Digital Systems**

---

## 1. Executive Summary

This security and privacy audit evaluates the defensive posture, authentication robustness, and data handling policies of the **CyberKavach AI** platform. The audit verifies compliance with industry security standards across role-based access control (RBAC), session management, network packet privacy, and audit logging.

---

## 2. Authentication & Credential Security

### 2.1 Dual-Identifier Authentication Backend
Authentication is governed by `backend/accounts/backends.py` (`EmailOrUsernameModelBackend`), which provides:
1. **Case-Insensitive Resolution:** Normalizes email addresses and usernames using standard case-folding (`__iexact`) to prevent credential lockouts caused by mobile keyboard capitalization.
2. **Ambiguity Defense:** Rejects authentication if multiple distinct accounts share an identical case-insensitive email address. This eliminates identity-confusion attacks.
3. **Fallback Isolation:** If an ambiguity condition is detected, the backend returns `None` and aborts downstream fallback execution to prevent standard Django `ModelBackend` from inadvertently resolving an unverified record.

### 2.2 Public Endpoint Hardening
All endpoints permitting unauthenticated access (`LoginView`, `RegisterView`, `PasswordResetRequestView`, `PasswordResetConfirmView`, `AcceptInvitationView`) explicitly define:
```python
authentication_classes = []
permission_classes = [AllowAny]
```
This isolates login requests from ambient session cookies, preventing CSRF token mismatches and unwanted session fixation.

### 2.3 Cryptographic Token Versioning & Instant Invalidation
To prevent session replay attacks when an operator rotates credentials or undergoes clearance demotion, `UserProfile` maintains an integer `token_version` field:
- The `token_version` is embedded in the JWT payload during login.
- Custom JWT validation compares the token's embedded version against `user.profile.token_version`.
- Any password reset or administrative role change atomically increments `token_version`:
  ```python
  profile.token_version = F("token_version") + 1
  profile.save(update_fields=["token_version"])
  ```
- All previously issued JWT access and refresh tokens are immediately invalidated across all devices.

---

## 3. Network Packet Capture & Privacy Governance

### 3.1 Zero Payload Retention Policy
Network intrusion monitoring introduces severe privacy risks if raw user communications are stored. CyberKavach AI enforces a strict **Zero Payload Policy**:

1. **Non-Storing Packet Ingestion:** The Scapy `AsyncSniffer` executes with `store=False`, guaranteeing packets are never buffered in memory beyond header parsing.
2. **Immediate Payload Stripping:** The packet processing hook (`_process_packet`) discards the packet payload immediately upon extracting transport layer headers.
3. **Header-Only Feature Extraction:** Only high-level statistical features are computed:
   - Packet lengths and inter-arrival times
   - Destination port
   - TCP control flags (SYN, ACK, FIN, RST)
   - Window advertisement sizes
4. **No Deep Packet Inspection (DPI):** No application layer text (HTTP GET/POST bodies, headers, DNS query names, TLS SNI certificates) is stored in the database or written to disk.

### 3.2 Ephemeral Flow State Management
The in-memory flow table (`FlowTable`) tracks active network flows using an ephemeral cache:
- Bidirectional flow records are held only for the duration of flow activity.
- Flows with no packet activity for $120\text{ seconds}$ are flushed from memory.
- Expired flows are either summarized into anonymized detection telemetry or deleted.

---

## 4. Host Privilege Separation & IPS Safety Guardrails

### 4.1 Operating System Boundary
- **Npcap Driver Access:** Raw socket capturing on Windows requires Npcap kernel-driver permissions. The capture process runs strictly within the local host process environment.
- **No Direct Shell Access:** The web application and API layer have zero capabilities to execute arbitrary shell commands or subshell invocations on behalf of end users.

### 4.2 Intrusion Prevention Guardrails
To prevent accidental denial-of-service against critical network infrastructure, the IPS simulation engine enforces immutable guardrails:

```
[Target IP to Block]
        │
        ├── Is Loopback (127.0.0.1, ::1)? ──────────► REJECT (Critical Infrastructure)
        ├── Is Default Gateway (192.168.1.1)? ──────► REJECT (Gateway Protection)
        ├── Is Core DNS (8.8.8.8, 1.1.1.1)? ───────► REJECT (Name Resolution Protection)
        ├── Is Active Admin Management IP? ────────► REJECT (Self-Lockout Prevention)
        │
        └── Target Validated ──────────────────────► AUTHORIZE DRY-RUN SIMULATION
```

Firewall commands (`iptables` / `netsh`) are synthesized exclusively in **Dry-Run Mode**. No live system firewall modifications are executed without human operator authorization and host-level elevation.

---

## 5. Audit Trail & Incident Governance

The platform maintains an immutable audit ledger (`AuditLog`) capturing all operational security events:
- **Authentication Events:** Successful logins, failed attempts, token refresh operations, and password resets.
- **Governance Actions:** Administrative account promotions, investigator invitations, and permission updates.
- **SOC Actions:** Alert status transitions (`NEW` $\to$ `INVESTIGATING` $\to$ `RESOLVED`), false-positive marking, and incident notes.
- **Model Lifecycle:** Training job initiations, artifact SHA-256 fingerprint verifications, and active deployment designations.

Audit records are append-only; standard users and investigators cannot modify or delete audit entries.
