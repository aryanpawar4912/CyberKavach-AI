import React, { lazy, Suspense } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { MotionConfig } from 'framer-motion';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AppProvider } from './context/AppContext';
import AppLayout from './components/layout/AppLayout';

// Eagerly loaded core authentication views
import Login from './pages/Login';
import Signup from './pages/Signup';
import ForgotPassword from './pages/ForgotPassword';
import ResetPassword from './pages/ResetPassword';
import AcceptInvitation from './pages/AcceptInvitation';
import RoleProtectedRoute from './components/auth/RoleProtectedRoute';

// Lazy-loaded routes for code-splitting
const Overview = lazy(() => import('./pages/Overview'));
const NetworkMonitor = lazy(() => import('./pages/NetworkMonitor'));
const ThreatDetection = lazy(() => import('./pages/ThreatDetection'));
const Datasets = lazy(() => import('./pages/Datasets'));
const DetectionHistory = lazy(() => import('./pages/DetectionHistory'));
const MLAnalytics = lazy(() => import('./pages/MLAnalytics'));
const Explainability = lazy(() => import('./pages/Explainability'));
const SecurityAlerts = lazy(() => import('./pages/SecurityAlerts'));
const IncidentInvestigation = lazy(() => import('./pages/IncidentInvestigation'));
const Reports = lazy(() => import('./pages/Reports'));
const AuditLogs = lazy(() => import('./pages/AuditLogs'));
const Settings = lazy(() => import('./pages/Settings'));
const LiveMonitoring = lazy(() => import('./pages/LiveMonitoring'));
const UserManagement = lazy(() => import('./pages/admin/UserManagement'));

// Phase 2 Administrator Governance Lazy Imports
const AdminLayout = lazy(() => import('./components/layout/AdminLayout'));
const AdminOverview = lazy(() => import('./pages/admin/AdminOverview'));
const InvestigatorManagement = lazy(() => import('./pages/admin/InvestigatorManagement'));
const AccessControlGovernance = lazy(() => import('./pages/admin/AccessControlGovernance'));
const DatasetAdministration = lazy(() => import('./pages/admin/DatasetAdministration'));
const ModelManagement = lazy(() => import('./pages/admin/ModelManagement'));
const SystemHealthDiagnostics = lazy(() => import('./pages/admin/SystemHealthDiagnostics'));
const AdminAuditLogs = lazy(() => import('./pages/admin/AdminAuditLogs'));
const AdminSettings = lazy(() => import('./pages/admin/AdminSettings'));

// Phase 3 Investigator Workspace Lazy Imports
const InvestigatorLayout = lazy(() => import('./components/layout/InvestigatorLayout'));
const InvestigatorOverview = lazy(() => import('./pages/investigator/InvestigatorOverview'));
const InvestigationQueue = lazy(() => import('./pages/investigator/InvestigationQueue'));
const AnomalyLab = lazy(() => import('./pages/investigator/AnomalyLab'));
const PcapReplayLab = lazy(() => import('./pages/investigator/PcapReplayLab'));

function PageLoadingFallback({ label = 'Loading SOC Workspace…' }) {
  return (
    <div className="flex flex-1 h-full min-h-[400px] items-center justify-center p-6 bg-bg-primary text-text-primary">
      <div className="flex flex-col items-center gap-3">
        <div className="relative flex items-center justify-center">
          <div className="w-8 h-8 rounded-full border-2 border-border border-t-accent-emerald animate-spin" />
          <div className="absolute w-2 h-2 rounded-full bg-accent-emerald animate-pulse" />
        </div>
        <div className="flex flex-col items-center gap-1">
          <span className="text-xs font-medium font-mono text-text-secondary">{label}</span>
          <span className="text-2xs text-text-muted">CyberKavach AI Security Operations Center</span>
        </div>
      </div>
    </div>
  );
}


function ProtectedRoute({ children }) {
  const { isAuthenticated, loading } = useAuth();
  
  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-bg-primary">
        <div className="flex flex-col items-center gap-3">
          <div className="w-6 h-6 border-2 border-border border-t-accent-emerald rounded-full animate-spin" />
          <span className="text-xs text-text-muted">Authenticating CyberKavach AI Session…</span>
        </div>
      </div>
    );
  }

  // Enforce authentication unless explicitly bypassed
  const devBypass = import.meta.env.DEV && import.meta.env.VITE_DEV_BYPASS_AUTH === 'true';
  if (!isAuthenticated && !devBypass) {
    return <Navigate to="/login" replace />;
  }

  return children;
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/signup" element={<Signup />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      <Route path="/reset-password" element={<ResetPassword />} />
      <Route path="/invitation/accept" element={<AcceptInvitation />} />
      <Route
        path="/"
        element={
          <ProtectedRoute>
            <AppLayout />
          </ProtectedRoute>
        }
      >
        <Route index element={<Suspense fallback={<PageLoadingFallback label="Loading Overview Dashboard…" />}><Overview /></Suspense>} />
        <Route
          path="live-monitoring"
          element={
            <RoleProtectedRoute allowedRoles={['investigator', 'security_analyst', 'administrator']}>
              <Suspense fallback={<PageLoadingFallback label="Loading Live Telemetry Monitoring…" />}><LiveMonitoring /></Suspense>
            </RoleProtectedRoute>
          }
        />
        <Route
          path="network"
          element={
            <RoleProtectedRoute allowedRoles={['investigator', 'security_analyst', 'administrator']}>
              <Suspense fallback={<PageLoadingFallback label="Loading Network Monitor…" />}><NetworkMonitor /></Suspense>
            </RoleProtectedRoute>
          }
        />
        <Route path="threat-detection" element={<Suspense fallback={<PageLoadingFallback label="Loading Threat Detection Engine…" />}><ThreatDetection /></Suspense>} />
        <Route path="datasets" element={<Suspense fallback={<PageLoadingFallback label="Loading Dataset Repository…" />}><Datasets /></Suspense>} />
        <Route path="detection-history" element={<Suspense fallback={<PageLoadingFallback label="Loading Detection Audit Records…" />}><DetectionHistory /></Suspense>} />
        <Route path="ml-analytics" element={<Suspense fallback={<PageLoadingFallback label="Loading ML Model Analytics…" />}><MLAnalytics /></Suspense>} />
        <Route path="explainability" element={<Suspense fallback={<PageLoadingFallback label="Loading Detection Evidence…" />}><Explainability /></Suspense>} />
        <Route
          path="alerts"
          element={
            <RoleProtectedRoute allowedRoles={['investigator', 'security_analyst', 'administrator']}>
              <Suspense fallback={<PageLoadingFallback label="Loading Security Alerts Triage…" />}><SecurityAlerts /></Suspense>
            </RoleProtectedRoute>
          }
        />
        <Route
          path="incidents"
          element={
            <RoleProtectedRoute allowedRoles={['investigator', 'security_analyst', 'administrator']}>
              <Suspense fallback={<PageLoadingFallback label="Loading Incident Investigation…" />}><IncidentInvestigation /></Suspense>
            </RoleProtectedRoute>
          }
        />
        <Route path="reports" element={<Suspense fallback={<PageLoadingFallback label="Loading Security Reports…" />}><Reports /></Suspense>} />
        <Route
          path="audit-logs"
          element={
            <RoleProtectedRoute allowedRoles={['administrator']}>
              <Suspense fallback={<PageLoadingFallback label="Loading System Audit Logs…" />}><AuditLogs /></Suspense>
            </RoleProtectedRoute>
          }
        />
        <Route path="settings" element={<Suspense fallback={<PageLoadingFallback label="Loading System Settings…" />}><Settings /></Suspense>} />
        <Route path="profile" element={<Suspense fallback={<PageLoadingFallback label="Loading Operator Profile…" />}><Settings /></Suspense>} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>

      {/* Phase 2 Dedicated Administrator Panel Routes */}
      <Route
        path="/admin-panel"
        element={
          <RoleProtectedRoute allowedRoles={['administrator']}>
            <Suspense fallback={<PageLoadingFallback label="Loading Administrator Governance Console…" />}>
              <AdminLayout />
            </Suspense>
          </RoleProtectedRoute>
        }
      >
        <Route index element={<Navigate to="/admin-panel/overview" replace />} />
        <Route
          path="overview"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Admin Overview…" />}>
              <AdminOverview />
            </Suspense>
          }
        />
        <Route
          path="users"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading User Governance…" />}>
              <UserManagement />
            </Suspense>
          }
        />
        <Route
          path="investigators"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Investigator Management…" />}>
              <InvestigatorManagement />
            </Suspense>
          }
        />
        <Route
          path="access-control"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Access Control Matrix…" />}>
              <AccessControlGovernance />
            </Suspense>
          }
        />
        <Route
          path="datasets"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Dataset Repositories…" />}>
              <DatasetAdministration />
            </Suspense>
          }
        />
        <Route
          path="models"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Model Governance…" />}>
              <ModelManagement />
            </Suspense>
          }
        />
        <Route
          path="system-health"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Diagnostics Telemetry…" />}>
              <SystemHealthDiagnostics />
            </Suspense>
          }
        />
        <Route
          path="audit-logs"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading System Audit Logs…" />}>
              <AdminAuditLogs />
            </Suspense>
          }
        />
        <Route
          path="settings"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Platform Settings…" />}>
              <AdminSettings />
            </Suspense>
          }
        />
      </Route>

      {/* Phase 3 Dedicated Security Analyst / Investigator Workspace Routes */}
      <Route
        path="/investigator"
        element={
          <RoleProtectedRoute allowedRoles={['investigator', 'security_analyst', 'administrator']}>
            <Suspense fallback={<PageLoadingFallback label="Loading Investigator SOC Workspace…" />}>
              <InvestigatorLayout />
            </Suspense>
          </RoleProtectedRoute>
        }
      >
        <Route index element={<Navigate to="/investigator/overview" replace />} />
        <Route
          path="overview"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Investigator Overview…" />}>
              <InvestigatorOverview />
            </Suspense>
          }
        />
        <Route
          path="queue"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Investigation Queue…" />}>
              <InvestigationQueue />
            </Suspense>
          }
        />
        <Route
          path="alerts"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Security Alerts Triage…" />}>
              <SecurityAlerts />
            </Suspense>
          }
        />
        <Route
          path="incidents"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Incident Investigation…" />}>
              <IncidentInvestigation />
            </Suspense>
          }
        />
        <Route
          path="live-monitoring"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Live Telemetry Monitoring…" />}>
              <LiveMonitoring />
            </Suspense>
          }
        />
        <Route
          path="network"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Network Monitor…" />}>
              <NetworkMonitor />
            </Suspense>
          }
        />
        <Route
          path="feature-importance"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Feature Importance Evidence…" />}>
              <Explainability />
            </Suspense>
          }
        />
        <Route
          path="anomaly-lab"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Experimental Anomaly Lab…" />}>
              <AnomalyLab />
            </Suspense>
          }
        />
        <Route
          path="pcap-replay"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Offline PCAP Replay Lab…" />}>
              <PcapReplayLab />
            </Suspense>
          }
        />
        <Route
          path="reports"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Investigation Reports…" />}>
              <Reports />
            </Suspense>
          }
        />
        <Route
          path="profile"
          element={
            <Suspense fallback={<PageLoadingFallback label="Loading Investigator Profile…" />}>
              <Settings />
            </Suspense>
          }
        />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <MotionConfig reducedMotion="user">
      <BrowserRouter>
        <AuthProvider>
          <AppProvider>
            <AppRoutes />
          </AppProvider>
        </AuthProvider>
      </BrowserRouter>
    </MotionConfig>
  );
}
