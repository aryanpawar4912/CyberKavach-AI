# CYBERKAVACH AI — API ENDPOINTS & FRONTEND COMPONENT MATRIX
**A Machine Learning-Based Framework for Detecting Cyber Threats in Digital Systems**

---

## 1. Backend REST API Matrix

All backend endpoints are built using Django REST Framework (DRF) and authenticated via stateless SimpleJWT tokens.

| URI Pattern | HTTP Methods | View / ViewSet | Permission Class | Authentication | Primary Purpose |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **Authentication & Accounts** | | | | | |
| `/api/v1/auth/register/` | `POST` | `RegisterView` | `AllowAny` | `[]` | Self-service Standard User registration |
| `/api/v1/auth/login/` | `POST` | `LoginView` | `AllowAny` | `[]` | Dual-identifier (email/username) JWT login |
| `/api/v1/auth/token/refresh/` | `POST` | `TokenRefreshView` | `AllowAny` | `[]` | Rotates short-lived access tokens |
| `/api/v1/auth/logout/` | `POST` | `LogoutView` | `IsAuthenticated` | `JWTAuthentication` | Blacklists refresh token |
| `/api/v1/auth/me/` | `GET` | `UserProfileView` | `IsAuthenticated` | `JWTAuthentication` | Resolves role, clearance tier & profile |
| `/api/v1/auth/password-reset/` | `POST` | `PasswordResetRequestView` | `AllowAny` | `[]` | Initiates single-use password reset token |
| `/api/v1/auth/password-reset-confirm/` | `POST` | `PasswordResetConfirmView`| `AllowAny` | `[]` | Consumes token, rotates `token_version` |
| `/api/v1/auth/invitations/` | `GET, POST` | `InvitationViewSet` | `IsApplicationAdministrator` | `JWTAuthentication` | Admin-generated investigator invites |
| `/api/v1/auth/invitations/accept/` | `POST` | `AcceptInvitationView` | `AllowAny` | `[]` | Consumes investigator invitation token |
| **Machine Learning & Explanations** | | | | | |
| `/api/v1/machine_learning/train/` | `POST` | `TrainModelView` | `IsApplicationAdministrator` | `JWTAuthentication` | Initiates model training on dataset |
| `/api/v1/machine_learning/models/` | `GET` | `ModelListView` | `IsAuthenticated` | `JWTAuthentication` | Lists available trained models |
| `/api/v1/machine_learning/explain/<int:id>/` | `GET` | `DetectionExplainabilityView`| `IsAuthenticated` | `JWTAuthentication` | Real SHAP tree-attribution calculation |
| `/api/v1/machine_learning/explain/live/` | `POST` | `LiveExplainabilityView` | `IsAuthenticated` | `JWTAuthentication` | On-demand SHAP for arbitrary feature vector |
| **Detection, Alerts & SOC** | | | | | |
| `/api/v1/detection/predict/` | `POST` | `DetectionPredictView` | `IsAuthenticated` | `JWTAuthentication` | Batch or single-flow threat prediction |
| `/api/v1/detection/history/` | `GET` | `DetectionHistoryViewSet` | `IsAuthenticated` | `JWTAuthentication` | User-scoped or role-elevated detection logs |
| `/api/v1/detection/alerts/` | `GET, PATCH` | `SecurityAlertViewSet` | `IsInvestigatorOrAdmin` | `JWTAuthentication` | SOC alert triage and status escalation |
| `/api/v1/detection/incidents/` | `GET, POST, PATCH`| `IncidentViewSet` | `IsInvestigatorOrAdmin` | `JWTAuthentication` | Multi-alert incident investigation lifecycle |
| `/api/v1/detection/live/status/` | `GET` | `LiveCaptureStatusView` | `IsInvestigatorOrAdmin` | `JWTAuthentication` | Scapy packet sniffer status & telemetry |
| `/api/v1/detection/live/start/` | `POST` | `StartLiveCaptureView` | `IsInvestigatorOrAdmin` | `JWTAuthentication` | Starts asynchronous Scapy sniffing thread |
| `/api/v1/detection/live/stop/` | `POST` | `StopLiveCaptureView` | `IsInvestigatorOrAdmin` | `JWTAuthentication` | Stops live sniffer, flushes flow table |
| **Administration & Governance** | | | | | |
| `/api/v1/admin/users/` | `GET, PATCH, DELETE`| `AdminUserManagementView`| `IsApplicationAdministrator` | `JWTAuthentication` | Full identity and role governance |
| `/api/v1/admin/audit-logs/` | `GET` | `AdminAuditLogView` | `IsApplicationAdministrator` | `JWTAuthentication` | Immutable platform audit log stream |
| `/api/v1/admin/diagnostics/` | `GET` | `SystemDiagnosticsView` | `IsApplicationAdministrator` | `JWTAuthentication` | System resources, DB health & status |

---

## 2. Frontend Workspaces & Component Architecture

CyberKavach AI implements three distinct workspace layers tailored to specific clearance tiers.

```
React Application Router (App.jsx)
 │
 ├── Public Unauthenticated Routes
 │    ├── /login ───► Login.jsx (AuthShell + CyberMatrixArt)
 │    ├── /signup ──► Signup.jsx (AuthShell + CyberMatrixArt)
 │    ├── /forgot-password ──► ForgotPassword.jsx
 │    ├── /reset-password ──► ResetPassword.jsx
 │    └── /accept-invitation ──► AcceptInvitation.jsx
 │
 ├── Protected Standard User Workspace (StandardLayout.jsx / MainLayout.jsx)
 │    ├── / ───► ThreatDetection.jsx
 │    ├── /overview ───► Overview.jsx (Personal Telemetry)
 │    ├── /history ───► DetectionHistory.jsx
 │    └── /reports ───► Reports.jsx
 │
 ├── Protected Security Analyst / Investigator Workspace (InvestigatorLayout.jsx)
 │    ├── /investigator ───► InvestigatorOverview.jsx
 │    ├── /investigator/queue ───► InvestigationQueue.jsx
 │    ├── /investigator/alerts ───► SecurityAlerts.jsx
 │    ├── /investigator/incidents ───► IncidentInvestigation.jsx
 │    ├── /investigator/live ───► LiveMonitoring.jsx
 │    ├── /investigator/explainability ──► Explainability.jsx (SHAP Waterfall/Force)
 │    └── /investigator/profile ───► InvestigatorProfile.jsx
 │
 └── Protected Superuser Administrator Console (AdminLayout.jsx)
      ├── /admin-panel ───► AdminOverview.jsx
      ├── /admin-panel/users ───► UserManagement.jsx
      ├── /admin-panel/investigators ───► InvestigatorManagement.jsx
      ├── /admin-panel/access-control ──► AccessControlGovernance.jsx
      ├── /admin-panel/models ───► ModelManagement.jsx
      ├── /admin-panel/datasets ───► DatasetAdministration.jsx
      ├── /admin-panel/health ───► SystemHealthDiagnostics.jsx
      └── /admin-panel/audit ───► AdminAuditLogs.jsx
```

---

## 3. Design System & Theme Token Alignment

The user interface uses a unified paper/tactical palette defined in `frontend/src/index.css`.

| Semantic Token | CSS Variable | Hex Value | Purpose in Application |
| :--- | :--- | :--- | :--- |
| `bg-bg-primary` | `--bg-primary` | `#F8F6F0` (Paper Warm) | Primary canvas background for all layouts |
| `bg-bg-secondary` | `--bg-secondary` | `#EFECE6` (Stone Muted) | Sidebar, table headers, secondary surfaces |
| `bg-bg-card` | `--bg-card` | `#FFFFFF` (Pure Card) | Metric cards, investigation panels, modals |
| `bg-bg-elevated` | `--bg-elevated` | `#E7E3D8` | Hover states, active tabs, dropdown menus |
| `text-text-primary` | `--text-primary` | `#1A2421` (Deep Forest) | Primary headings, titles, high-contrast labels |
| `text-text-secondary`| `--text-secondary`| `#4E665C` (Slate Muted) | Subheadings, descriptions, metric descriptors |
| `text-accent-emerald`| `--accent-emerald`| `#10B981` / `#19E6A0` | Threat safe status, active navigation pills |
| `text-accent-cyan` | `--accent-cyan` | `#06B6D4` / `#35C7B8` | Investigator clearance tier, flow telemetry |
| `text-status-critical`| `--status-critical`| `#EF4444` / `#FF5D68` | DDoS / High severity alerts, admin badges |

### 3.1 Layout Shell Containment
To eliminate black letterbox borders and pitch-black canvases, all workspace layouts (`AdminLayout`, `InvestigatorLayout`, `MainLayout`) share the `.soc-shell` wrapper with:
```css
.soc-shell {
  background-color: var(--bg-primary);
  color: var(--text-primary);
  width: 100vw;
  height: 100vh;
  overflow: hidden;
}

.soc-main-surface {
  background-color: var(--bg-primary);
  color: var(--text-primary);
}
```
Legacy utility classes (`bg-[#070D0B]`, `bg-[#0A100D]`, `bg-[#0E1512]`) automatically map to `--bg-primary`, `--bg-secondary`, and `--bg-card`, ensuring complete visual consistency across displays.
