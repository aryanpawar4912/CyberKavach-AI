import React, { lazy, Suspense } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { MotionConfig } from 'framer-motion';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AppProvider } from './context/AppContext';
import AppLayout from './components/layout/AppLayout';

// Eagerly loaded core authentication views
import Login from './pages/Login';
import Signup from './pages/Signup';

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
      <Route
        path="/"
        element={
          <ProtectedRoute>
            <AppLayout />
          </ProtectedRoute>
        }
      >
        <Route index element={<Suspense fallback={<PageLoadingFallback label="Loading Overview Dashboard…" />}><Overview /></Suspense>} />
        <Route path="network" element={<Suspense fallback={<PageLoadingFallback label="Loading Network Monitor…" />}><NetworkMonitor /></Suspense>} />
        <Route path="threat-detection" element={<Suspense fallback={<PageLoadingFallback label="Loading Threat Detection Engine…" />}><ThreatDetection /></Suspense>} />
        <Route path="datasets" element={<Suspense fallback={<PageLoadingFallback label="Loading Dataset Repository…" />}><Datasets /></Suspense>} />
        <Route path="detection-history" element={<Suspense fallback={<PageLoadingFallback label="Loading Detection Audit Records…" />}><DetectionHistory /></Suspense>} />
        <Route path="ml-analytics" element={<Suspense fallback={<PageLoadingFallback label="Loading ML Model Analytics…" />}><MLAnalytics /></Suspense>} />
        <Route path="explainability" element={<Suspense fallback={<PageLoadingFallback label="Loading Detection Evidence…" />}><Explainability /></Suspense>} />
        <Route path="alerts" element={<Suspense fallback={<PageLoadingFallback label="Loading Security Alerts Triage…" />}><SecurityAlerts /></Suspense>} />
        <Route path="incidents" element={<Suspense fallback={<PageLoadingFallback label="Loading Incident Investigation…" />}><IncidentInvestigation /></Suspense>} />
        <Route path="reports" element={<Suspense fallback={<PageLoadingFallback label="Loading Security Reports…" />}><Reports /></Suspense>} />
        <Route path="audit-logs" element={<Suspense fallback={<PageLoadingFallback label="Loading System Audit Logs…" />}><AuditLogs /></Suspense>} />
        <Route path="settings" element={<Suspense fallback={<PageLoadingFallback label="Loading System Settings…" />}><Settings /></Suspense>} />
        <Route path="live-monitoring" element={<Suspense fallback={<PageLoadingFallback label="Loading Live Telemetry Monitoring…" />}><LiveMonitoring /></Suspense>} />
        <Route path="*" element={<Navigate to="/" replace />} />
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
