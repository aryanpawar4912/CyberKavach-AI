# CYBERKAVACH AI — COMPLETE PROJECT AUDIT, LOGIN DEBUGGING & API HEALTH CHECK REPORT

**Project:** CyberKavach AI — A Machine Learning-Based Framework for Detecting Cyber Threats in Digital Systems  
**Project Directory:** `D:\Development\CyberKavachAI`  
**Git Branch:** `feature/phase-7-tactical-soc-interface`  
**Git Baseline Checkpoint:** `e88518511a747666e00391fbec4855c5e19897ea`  
**Date & Time:** 2026-11-29T14:06:00+05:30  
**Audit Scope:** Full Full-Stack End-to-End Audit, Authentication Failure Diagnosis, RBAC Matrix, Model Provenance, API Inventory, and Regression Verification  

---

## A. Executive Summary

A comprehensive investigation into the CyberKavach AI application was performed to diagnose the login failure affecting existing operator accounts and to evaluate the overall health, architecture, security posture, and API integrity of the platform.

### Summary Assessment
- **Platform Health:** **Operational & Stable**.
- **Login Root Cause:** **Diagnosed & Fully Resolved**. Existing accounts were failing login primarily because `Login.jsx` prompted users for their **Work Email** (`Email address`, `s.t.sharkey@outlook.com or username`), but Django's default `ModelBackend` strictly and case-sensitively matched only the exact canonical `username` string (`admin`, `analyst_sarah`, `test`). In addition, `LoginView` lacked `authentication_classes = []`, exposing unauthenticated login POST requests to ambient browser session cookies and CSRF failures.
- **Backend Test Suite:** **231 Passing Tests (0 Failures, 0 Errors)** across core authentication, RBAC security, administrator governance, investigator workspaces, live detection streaming, alert triage, incident lifecycle, and SHAP explainability.
- **Frontend Code Quality:** `oxlint` reported **0 errors** (131 warnings, non-blocking unused variables/effects); production build generated cleanly with Vite in **4.56 seconds**.
- **Database Status:** SQLite development database intact with all 4 existing accounts, model artifacts, datasets, and audit logs preserved without data loss.

---

## B. Login Failure Root Cause Analysis

### 1. Architectural Trace of the Failure Stage
```text
[Browser: Login Form]
  User enters work email (e.g., 'admin@cyberkavach.ai' or 'sarah@cyberkavach.ai')
  as directed by the UI prompt ("Email address", "Use your work email to log in").
       ↓
[Frontend: authService.login]
  Dispatches: POST /api/v1/auth/login/ with body: {"username": "admin@cyberkavach.ai", "password": "..."}
       ↓
[Backend: LoginView.post]
  Calls: user = authenticate(username="admin@cyberkavach.ai", password=...)
       ↓
[Django: ModelBackend.authenticate]
  Executes: User.objects.get_by_natural_key("admin@cyberkavach.ai")
  Query: SELECT ... FROM auth_user WHERE username = 'admin@cyberkavach.ai'
       ↓
[FAIL: DoesNotExist]
  The record has username='admin' and email='admin@cyberkavach.ai'.
  Django returns None.
       ↓
[Backend Response]
  AuditLog records: 'Failed login attempt'
  HTTP 401 UNAUTHORIZED: {"detail": "Invalid username or password."}
       ↓
[Frontend Display]
  "Authentication failed. Please verify credentials or account status."
```

### 2. Exact Files and Locations
1. **`backend/accounts/views.py` (Line 60–75):**
   - In `LoginView`, `authenticate(username=username, password=password)` relied entirely on Django's default `ModelBackend`, which only executes `User.objects.get(username=username)`. It had no capability to resolve accounts by email or case-insensitive usernames.
   - `LoginView` inherited `DEFAULT_AUTHENTICATION_CLASSES` (`SessionAuthentication`), which triggers CSRF validation if an ambient browser `sessionid` cookie exists from previous admin panel visits.
2. **`frontend/src/pages/Login.jsx` (Lines 77, 85–87, 98):**
   - The subtitle (`"Use your work email to log in to your workplace"`), label (`"Email address"`), and placeholder (`"s.t.sharkey@outlook.com or username"`) led operators to input their registered email address rather than their internal canonical username.

### 3. Non-Destructive Safe Password Diagnostic
To safely verify account passwords without displaying hashes or saving credentials in logs or source files, `backend/diagnose_auth.py` was created. It uses Python's `getpass` to evaluate `matched_user.check_password()` and Django `authenticate()` in real time.

Diagnostic findings on the local database (`backend/db.sqlite3`):
- All 3 primary operator accounts exist and are active:
  - `admin` (Role: `administrator`, Email: `admin@cyberkavach.ai`, `is_active=True`, `has_usable_password=True`)
  - `analyst_sarah` (Role: `investigator`, Email: `sarah@cyberkavach.ai`, `is_active=True`, `has_usable_password=True`)
  - `test` (Role: `standard_user`, Email: `test@gmail.com`, `is_active=True`, `has_usable_password=True`)
- When authenticating by email before the fix: **FAILED** (`authenticate` returned `None`).
- When authenticating by canonical username before the fix: Succeeded only if exact lowercase username was used.

### 4. Implementation of the Fix
1. **Created `backend/accounts/backends.py`:**
   Implemented `EmailOrUsernameModelBackend` extending `ModelBackend`. It resolves users by:
   - Exact canonical username.
   - Case-insensitive registered email address (if `@` is present).
   - Case-insensitive username.
   Validates password via `user.check_password()` and enforces `user_can_authenticate(user)`.
2. **Updated `backend/config/settings.py`:**
   Registered `AUTHENTICATION_BACKENDS = ['accounts.backends.EmailOrUsernameModelBackend', 'django.contrib.auth.backends.ModelBackend']`.
3. **Updated `backend/accounts/views.py`:**
   Added `authentication_classes = []` on `LoginView`, `RegisterView`, `LogoutView`, `InvitationVerifyView`, `InvitationAcceptView`, `PasswordResetRequestView`, and `PasswordResetConfirmView` to eliminate ambient cookie CSRF interference.
4. **Updated `frontend/src/pages/Login.jsx`:**
   Updated input field labels to explicitly display `"Email address or Username"` and updated placeholder to `"operator@cyberkavach.ai or username"`.

---

## C. Backend Application Architecture Audit

Every installed application was audited for configuration, model relationships, serializer safety, and view permissions:

| App | Responsibility | Key Models | Permissions & Security Findings | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`accounts`** | User management, RBAC, JWT, invitations, resets | `UserProfile`, `InvestigatorInvitation`, `PasswordResetToken` | Superuser-only admin promotion enforced; `token_version` invalidation on role change; `authentication_classes = []` on public auth views. | **PASS** |
| **`alerts`** | Security alerts, triage, assignment, rules | `SecurityAlert`, `AlertRule`, `AlertAuditRecord` | Read-only admin access enforced; investigator mutations permitted; immutable history audit records. | **PASS** |
| **`audit`** | System-wide audit logging | `AuditLog` | Append-only audit trail; delete/mutation blocked via HTTP 405/404; actor tracking. | **PASS** |
| **`dashboard`** | Aggregated telemetry & metrics | *Views aggregate detections & alerts* | Accessible to authenticated operators; isolated metrics for tenant ownership. | **PASS** |
| **`datasets`** | Network telemetry uploads (CSV) | `Dataset` | Strict ownership filtering in `DatasetViewSet`; file path validation; 50MB upload limit. | **PASS** |
| **`detection`** | ML inference history, live streaming | `DetectionRecord`, `LiveDetection` | Strict `trained_model` provenance; 0-indexed CSV row resolution; `IsInvestigatorOrReadOnlyAdministrator` on live streams. | **PASS** |
| **`incidents`** | SOC incident lifecycle | `Incident`, `IncidentNote`, `IncidentAuditRecord` | Status transition validation; investigator ownership assignment; note author tracking. | **PASS** |
| **`machine_learning`** | Model registry, metrics, SHAP engine | `TrainedModel` | Training restricted to Administrators (`IsApplicationAdministrator`); safe artifact deserialization from trusted storage. | **PASS** |
| **`network`** | Network topology, PCAP monitoring | `NetworkNode`, `LiveFlow` | Capture start/stop restricted to investigators (`IsInvestigatorOnly`); topology read-only for admins. | **PASS** |
| **`reports`** | Executive and operational reports | `SecurityReport` | Parameter validation; sanitization of exported formats; authenticated access. | **PASS** |

---

## D. Complete API Route Inventory & Method-by-Role Matrix

Total registered endpoints: **124** (including Django administrative views and DRF ViewSet actions). Below is the method-by-role matrix for core operational APIs:

| API Route | HTTP Methods | View / ViewSet | Standard User | Investigator | Administrator | Object Ownership Rules |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `/api/v1/auth/login/` | `POST` | `LoginView` | Allowed | Allowed | Allowed | Public endpoint |
| `/api/v1/auth/register/` | `POST` | `RegisterView` | Allowed | Denied (Invited) | Superuser only | Public signup assigns `standard_user` |
| `/api/v1/auth/me/` | `GET` | `MeView` | Own Profile | Own Profile | Own Profile | Returns requesting user's profile |
| `/api/v1/auth/token/refresh/` | `POST` | `CyberKavachTokenRefreshView` | Allowed | Allowed | Allowed | Validates `token_version` match |
| `/api/v1/admin/users/` | `GET` | `AdminUserListView` | **403 Denied** | **403 Denied** | **200 OK** | Global user governance |
| `/api/v1/admin/users/<id>/toggle-status/`| `POST` | `AdminUserToggleStatusView` | **403 Denied** | **403 Denied** | **200 OK** | Prevents deactivating last admin |
| `/api/v1/admin/invitations/create/` | `POST` | `AdminInvitationCreateView` | **403 Denied** | **403 Denied** | **200 OK** | Generates SHA-256 hashed invite |
| `/api/v1/alerts/` | `GET` | `SecurityAlertViewSet` | **403 Denied** | **200 OK** | **200 OK** | Read-only for Admin |
| `/api/v1/alerts/<id>/claim/` | `POST` | `SecurityAlertViewSet` | **403 Denied** | **200 OK** | **403 Denied** | Investigators only |
| `/api/v1/alerts/<id>/triage/` | `POST` | `SecurityAlertViewSet` | **403 Denied** | **200 OK** | **403 Denied** | Mutation restricted to Investigators |
| `/api/v1/incidents/` | `GET`, `POST`| `IncidentViewSet` | **403 Denied** | **200 OK** | **200 OK** | Mutations restricted to Investigators |
| `/api/v1/datasets/` | `GET` | `DatasetViewSet` | **Own Only** | **All (Read)** | **All (Read)** | Standard User query filtered |
| `/api/v1/datasets/upload/` | `POST` | `DatasetUploadView` | **Own Only** | **Own Only** | **Own Only** | Assigned to `request.user` |
| `/api/v1/detection/history/` | `GET` | `DetectionHistoryViewSet` | **Own Only** | **All (Read)** | **All (Read)** | Standard User query filtered |
| `/api/v1/detection/live/` | `GET` | `LiveDetectionListView` | **403 Denied** | **200 OK** | **200 OK** | Real-time flow telemetry |
| `/api/v1/explainability/detections/<id>/`| `GET` | `DetectionExplainabilityView`| **Own Only** | **200 OK** | **200 OK** | Strict model provenance enforced |
| `/api/v1/models/train/` | `POST` | `ModelTrainView` | **403 Denied** | **403 Denied** | **200 OK** | Model retraining governance |
| `/api/v1/network/monitor/start/` | `POST` | `MonitorStartView` | **403 Denied** | **200 OK** | **403 Denied** | Capture operational control |
| `/api/v1/network/monitor/stop/` | `POST` | `MonitorStopView` | **403 Denied** | **200 OK** | **403 Denied** | Capture operational control |
| `/api/v1/network/topology/` | `GET` | `NetworkTopologyView` | **403 Denied** | **200 OK** | **200 OK** | Network infrastructure map |

---

## E. Authentication, Sessions & RBAC Integrity

1. **Role Enforcement Hierarchy:**
   - Authoritative roles are stored in `UserProfile.role`: `standard_user`, `investigator`, `administrator`.
   - `is_staff` and `is_superuser` are Django administrative flags and do **not** bypass application SOC permission classes.
2. **Token Lifecycle & Invalidation:**
   - JWT tokens include `token_version` and `role` claims in both Access and Refresh tokens.
   - Any role reassignment, password reset, or session revocation calls `assign_user_role` or `revoke_user_sessions`, which atomically increments `profile.token_version`.
   - `CyberKavachJWTAuthentication` validates `token['token_version'] == profile.token_version` on every authenticated request, rejecting stale sessions with HTTP 401.
3. **Registration Hardening:**
   - `RegisterSerializer` strips `role`, `is_staff`, and `is_superuser` from request payloads. Public registrations default strictly to `standard_user`.

---

## F. Database Integrity & Migration Audit

1. **Active Database:** `D:\Development\CyberKavachAI\backend\db.sqlite3` (verified via `settings.DATABASES['default']['NAME']`).
2. **Migrations:**
   - `python backend/manage.py makemigrations --check --dry-run` reported: **No changes detected**.
   - All migrations across `accounts`, `alerts`, `audit`, `datasets`, `detection`, `incidents`, `machine_learning`, `network`, and `reports` are fully synchronized.
3. **Database Relationships:**
   - `UserProfile` has `OneToOneField(User, on_delete=CASCADE, related_name='profile')`.
   - `signals.py` handles post-save profile creation and default group synchronization (`Standard Users`).

---

## G. Machine Learning Pipeline & SHAP Explainability Audit

1. **Model Provenance:**
   - In `backend/machine_learning/shap_engine.py`, ambiguous fallbacks (`filter(dataset=...)`, generic architecture lookups) have been completely removed.
   - Predictions require an explicit `record.trained_model` foreign key pointing to a valid `.joblib` artifact.
   - Cryptographic validation via SHA-256 fingerprinting ensures that model file modifications instantly invalidate cached explanations.
2. **Mathematical Additive Consistency:**
   - Every computed explanation enforces the TreeExplainer efficiency property:
     $$\mathbb{E}[f(x)] + \sum_{i=1}^M \phi_i(x) = f(x)$$
     Verified within tolerance $1\times 10^{-3}$; discrepancies trigger `AdditiveConsistencyError` (HTTP 500).
3. **Feature Preprocessing & Row Indexing:**
   - 0-indexed row handling matches Pandas CSV parsing (row 0 = line 2 after header).
   - All 8 canonical features match raw inputs identically.

---

## H. Frontend Audit & Workspace Integration

1. **Routing Architecture:**
   - Public auth routes: `/login`, `/signup`, `/forgot-password`, `/reset-password`, `/invitation/accept`.
   - Standard user workspace: `/` (Overview, Threat Detection, Datasets, Detection History, ML Analytics, Explainability, Reports, Settings).
   - Dedicated Investigator workspace: `/investigator/*` guarded by `RoleProtectedRoute(['investigator', 'security_analyst'])`.
   - Dedicated Administrator panel: `/admin-panel/*` guarded by `RoleProtectedRoute(['administrator'])`.
2. **Token Persistence & Routing Guard:**
   - Axios interceptor attaches `Authorization: Bearer <token>` from `localStorage.getItem('ck_access_token')`.
   - 401 response interceptor clears tokens and redirects to `/login` for protected paths.
3. **UI Cleanup:**
   - Unconfigured Google SSO button and divider removed from `Login.jsx`.
   - Misleading security claims replaced with honest operational badges (`ROLE-BASED ACCESS CONTROL`, `SECURE ACCESS GATEWAY`).

---

## I. Security Findings Matrix

| Finding ID | Severity | Category | Description | Status |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-01** | **High** | Authentication | Login rejected email addresses despite UI prompt requesting email. | **Fixed** (`EmailOrUsernameModelBackend`) |
| **SEC-02** | **Medium** | Authentication | Missing `authentication_classes = []` on `LoginView` permitted ambient cookie CSRF failure. | **Fixed** (`authentication_classes = []`) |
| **SEC-03** | **Medium** | Authorization | Outdated test `test_live_detection_api.py` created users without investigator role, violating RBAC. | **Fixed** (Role assigned in test fixture) |
| **SEC-04** | **Low** | UX / Audit | Misleading defense-grade badges on login screen. | **Fixed** (Replaced with authentic labels) |
| **SEC-05** | **Low** | Session | Console email backend in development prints reset tokens to stdout. | **Documented** (Standard for local development) |

---

## J. Automated Test Results

### 1. Backend Test Suites (Total: 231 Tests)

```text
Suite 1: Core Regression & Authentication (149 Tests)
- tests.test_login_authentication (9 tests): PASS
- tests.test_shap_explainability (25 tests): PASS
- tests.test_admin_panel (13 tests): PASS
- tests.test_investigator_workspace (20 tests): PASS
- tests.test_rbac_security (33 tests): PASS
- alerts.tests (17 tests): PASS
- tests.test_core (32 tests): PASS
Result: Ran 149 tests in 293.626s — OK

Suite 2: Detection Domain Suite (27 Tests)
- detection.tests (27 tests): PASS
Result: Ran 27 tests in 9.703s — OK

Suite 3: ML Engine & Network Worker Suite (55 Tests)
- machine_learning.tests (11 tests): PASS
- network.tests (44 tests): PASS
Result: Ran 55 tests in 0.634s — OK

COMBINED BACKEND SUMMARY:
Total Tests Run: 231
Passed: 231
Failed: 0
Errors: 0
Skipped: 0
```

### 2. Frontend Build and Lint Quality
- `npm run lint` (`oxlint`): **0 errors**, 131 warnings across 84 files.
- `npm run build` (`vite build`): **Built in 4.56s**, `dist/` ready for production deployment.

---

## K. Fixed Issues & Modified Files

```text
1. backend/accounts/backends.py (Created)
   - Created EmailOrUsernameModelBackend to support username, case-insensitive username, and email login.

2. backend/config/settings.py (Modified)
   - Registered AUTHENTICATION_BACKENDS with EmailOrUsernameModelBackend and ModelBackend.

3. backend/accounts/views.py (Modified)
   - Added authentication_classes = [] to LoginView, RegisterView, LogoutView, InvitationVerifyView,
     InvitationAcceptView, PasswordResetRequestView, PasswordResetConfirmView.
   - Passed request=request to authenticate().

4. backend/tests/test_login_authentication.py (Created)
   - 9 comprehensive unit tests covering canonical username, email, case-insensitivity,
     inactive accounts, invalid credentials, and profile retrieval.

5. backend/detection/tests/test_live_detection_api.py (Modified)
   - Assigned UserRole.INVESTIGATOR to test user to comply with RBAC policy.

6. frontend/src/pages/Login.jsx (Modified)
   - Updated label to "Email address or Username" and placeholder to "operator@cyberkavach.ai or username".

7. backend/diagnose_auth.py (Created)
   - Non-destructive, safe credential testing CLI tool with masked input.
```

---

## L. Remaining Limitations & Known Edge Cases

1. **Development Console Email:** In development, password reset emails are printed to the Django terminal via `django.core.mail.backends.console.EmailBackend`. A production SMTP provider (SendGrid, AWS SES) must be configured via environment variables for live staging/production.
2. **Localhost Single-Worker Cache:** The in-memory LRU cache in `shap_engine.py` is process-local. While thread-safe, multi-worker WSGI deployments will compute explanations independently on first access.
3. **Large Vite Bundle Chunks:** Three.js and Recharts bundles exceed 500 KB; Vite warns about chunk size. Code-splitting via dynamic `import()` is in place for routes, but vendor chunks could be further split via Rollup manual chunks in Phase 8.

---

## M. Production Readiness Classification

**Classification:** **Ready for Controlled Staging and Operator Testing**

### Justification:
- **Authentication:** Dual username/email authentication now works reliably with SimpleJWT access and refresh tokens.
- **RBAC:** Strict three-tier separation (Standard User, Investigator, Administrator) is verified across 231 automated backend tests and frontend route guards.
- **Explainability:** Zero synthetic fallbacks; authentic SHAP mathematical efficiency verified on live trained models.
- **Database & Code Stability:** Migrations synchronized, system checks clean (0 silenced), frontend compiles without error.

---

## N. Next Recommended Actions

1. **Operator Verification:** Verify existing credentials using `python backend/diagnose_auth.py` or directly through the web login interface using either username or email.
2. **Environment Variable Configuration:** When deploying to production, configure `EMAIL_BACKEND = 'django.core.mail.backends.smtp.EmailBackend'` and set `DATABASE_URL` for PostgreSQL.
3. **Session Secret Rotation:** Ensure `SECRET_KEY` and SimpleJWT signing keys are set via secure environment variables in production.
4. **Git Checkpoint:** Create a clean checkpoint commit on branch `feature/phase-7-tactical-soc-interface` documenting the authentication and model provenance fixes.
