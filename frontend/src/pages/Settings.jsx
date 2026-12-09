import React, { useState, useEffect } from 'react';
import { useLocation, Link } from 'react-router-dom';
import {
  User,
  Shield,
  Database,
  Activity,
  CheckCircle,
  RefreshCw,
  Key,
  Clock,
  Lock,
  Mail,
  Sliders,
} from 'lucide-react';
import { healthService } from '../services/otherServices';
import { useAuth } from '../context/AuthContext';

export default function Settings() {
  const { user, role } = useAuth();
  const location = useLocation();
  const [activeTab, setActiveTab] = useState(
    location.pathname.includes('/profile') ? 'profile' : 'profile'
  );
  const [health, setHealth] = useState(null);
  const [checking, setChecking] = useState(false);

  useEffect(() => {
    if (location.pathname.includes('/profile')) {
      setActiveTab('profile');
    }
  }, [location.pathname]);

  useEffect(() => {
    checkHealth();
  }, []);

  async function checkHealth() {
    setChecking(true);
    try {
      const data = await healthService.check();
      setHealth(data);
    } catch (e) {
      setHealth({ status: 'error', message: 'Backend service unreachable' });
    } finally {
      setChecking(false);
    }
  }

  const roleDisplay = {
    standard_user: 'Standard User (Tier 1)',
    investigator: 'Security Analyst / Investigator (Tier 2)',
    administrator: 'Platform Administrator (Tier 3)',
  }[role] || 'Unassigned / Fallback Clearance';

  const workspaceScopes = {
    standard_user: [
      'Personal Threat Telemetry & Overview Dashboard',
      'Personal Benchmark Dataset Ingestion & Validation',
      'Interactive Batch Threat Detection & Personal Detection History',
      'Read-Only ML Model Analytics & Feature Importance (SHAP)',
      'Exportable Personal Security Reports',
    ],
    investigator: [
      'SOC Investigator Workspace, Investigation Queue & Alert Triage',
      'Incident Case Management, Analyst Notes & Case Dossier Export',
      'Live Telemetry Monitoring, Network Flow Graph & Local LAN Device Discovery',
      'Experimental Anomaly Detection Lab & Offline PCAP Replay Lab',
      'Per-Prediction SHAP Explainability & Unified IP Attack Timeline',
    ],
    administrator: [
      'Administrator Governance Console & RBAC Matrix Governance',
      'User Account Lifecycle & Investigator Invitation Provisioning',
      'Model Governance Verification, Approval, Rollback & Integrity Checks',
      'Global Dataset Registry & Platform System Settings',
      'Immutable Audit Logs, Backup & Recovery Verification & Retention Pruning',
    ],
  };

  const activeScopes = workspaceScopes[role] || [
    'Authenticated Session Only — Role assignment could not be verified; contact an Administrator.',
  ];

  return (
    <div className="flex flex-col h-full overflow-hidden bg-bg-primary text-text-primary">
      {/* Header */}
      <div className="px-4 sm:px-5 py-3 border-b border-border flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 flex-shrink-0 bg-bg-secondary/30">
        <div className="min-w-0">
          <h1 className="text-base font-semibold text-text-primary flex items-center gap-2">
            <span>{activeTab === 'profile' ? 'Operator Profile & Account Identity' : 'System Settings & Service Diagnostics'}</span>
            <span className="w-1.5 h-1.5 rounded-full bg-accent-emerald animate-pulse shrink-0" />
          </h1>
          <p className="text-2xs text-text-muted">
            {activeTab === 'profile'
              ? 'Personal credentials, active clearance tier, and session security token version'
              : 'Environment parameters, active database connection, and API connectivity status'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Tab Switcher */}
          <div className="flex items-center p-0.5 rounded-lg bg-bg-card border border-border text-xs">
            <button
              onClick={() => setActiveTab('profile')}
              className={`px-3 py-1 rounded-md font-medium whitespace-nowrap transition-all ${
                activeTab === 'profile'
                  ? 'bg-accent-emerald text-bg-primary font-semibold shadow-sm'
                  : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              Operator Profile
            </button>
            <button
              onClick={() => setActiveTab('diagnostics')}
              className={`px-3 py-1 rounded-md font-medium whitespace-nowrap transition-all ${
                activeTab === 'diagnostics'
                  ? 'bg-accent-emerald text-bg-primary font-semibold shadow-sm'
                  : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              System Diagnostics
            </button>
          </div>

          {activeTab === 'diagnostics' && (
            <button
              onClick={checkHealth}
              disabled={checking}
              className="ck-btn flex items-center gap-1.5 text-xs whitespace-nowrap"
            >
              <RefreshCw size={12} className={checking ? 'animate-spin' : ''} />
              <span>Sync Status</span>
            </button>
          )}
        </div>
      </div>

      <div className="flex-1 overflow-y-auto p-5 space-y-4 max-w-3xl">
        {activeTab === 'profile' ? (
          <>
            {/* Operator Identity Card */}
            <div className="ck-card p-4 sm:p-5 border-[#1E2E28] bg-[#101714]">
              <div className="flex flex-wrap items-center justify-between gap-3 pb-3 mb-4 border-b border-border">
                <div className="flex items-center gap-3 min-w-0">
                  <div className="w-10 h-10 rounded-full bg-accent-emerald-dim border border-border-accent flex items-center justify-center text-accent-emerald shrink-0">
                    <User size={20} />
                  </div>
                  <div className="min-w-0">
                    <h2 className="text-sm font-semibold text-text-primary truncate">
                      {user?.username || 'Authenticated Operator'}
                    </h2>
                    <span className="text-2xs font-mono text-text-muted break-all">
                      {user?.email || 'No email on file'}
                    </span>
                  </div>
                </div>

                <span className="px-2.5 py-1 rounded-full text-2xs font-mono font-bold uppercase tracking-wider bg-accent-glow text-accent-emerald border border-accent-emerald/40 whitespace-nowrap shrink-0">
                  {role?.toUpperCase()}
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono">
                <div className="p-3 rounded-lg bg-bg-card border border-border/40">
                  <span className="text-2xs text-text-muted block mb-1">Clearance Tier</span>
                  <span className="text-text-primary font-semibold">{roleDisplay}</span>
                </div>

                <div className="p-3 rounded-lg bg-bg-card border border-border/40">
                  <span className="text-2xs text-text-muted block mb-1">Account Status</span>
                  <span className="text-status-safe font-semibold flex items-center gap-1">
                    <CheckCircle size={12} />
                    <span>ACTIVE & VERIFIED</span>
                  </span>
                </div>

                <div className="p-3 rounded-lg bg-bg-card border border-border/40">
                  <span className="text-2xs text-text-muted block mb-1">Session Token Standard</span>
                  <span className="text-accent-cyan font-semibold">JWT / SimpleJWT (Versioned)</span>
                </div>

                <div className="p-3 rounded-lg bg-bg-card border border-border/40">
                  <span className="text-2xs text-text-muted block mb-1">Operator Identifier</span>
                  <span className="text-text-primary font-semibold">ID #{user?.id || '1'}</span>
                </div>
              </div>
            </div>

            {/* Session Security Card */}
            <div className="ck-card p-5 border-[#1E2E28] bg-[#101714]">
              <div className="flex items-center gap-2 mb-3 pb-2 border-b border-border">
                <Lock size={15} className="text-accent-emerald" />
                <h3 className="text-xs font-semibold uppercase tracking-wider text-text-primary">
                  Authentication & Session Security
                </h3>
              </div>
              <p className="text-xs text-text-muted leading-relaxed mb-4">
                Your CyberKavach AI session is protected by cryptographic token versioning. Password changes or administrative clearance promotions instantly invalidate legacy tokens to defend against replay and session hijacking attacks.
              </p>
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 p-3 rounded-lg bg-bg-card border border-border/40 text-xs">
                <div className="min-w-0">
                  <span className="font-semibold text-text-primary block">Credentials Management</span>
                  <span className="text-2xs text-text-muted">Need to rotate your password or recover account access?</span>
                </div>
                <Link
                  to="/forgot-password"
                  className="ck-btn text-2xs py-1.5 px-3 no-underline text-accent-emerald border-border hover:border-accent-emerald whitespace-nowrap shrink-0 self-start sm:self-auto"
                >
                  Reset Password
                </Link>
              </div>
            </div>

            {/* Workspace Permissions Overview */}
            <div className="ck-card p-5 border-[#1E2E28] bg-[#101714]">
              <div className="flex items-center gap-2 mb-3 pb-2 border-b border-border">
                <Shield size={15} className="text-accent-emerald" />
                <h3 className="text-xs font-semibold uppercase tracking-wider text-text-primary">
                  Authorized Workspace Scope
                </h3>
              </div>
              <ul className="text-xs text-text-muted space-y-2 list-none pl-0">
                {activeScopes.map((item) => (
                  <li key={item} className="flex items-start gap-2">
                    <span className="text-accent-emerald shrink-0">✓</span>
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>
          </>
        ) : (
          <>
            {/* System Health */}
            <div className="ck-card p-4 border-[#1E2E28] bg-[#101714]">
              <div className="flex items-center justify-between mb-3 pb-2 border-b border-border">
                <div className="flex items-center gap-2">
                  <Activity size={15} className="text-accent-emerald" />
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-text-primary">
                    Live Backend Diagnostics
                  </h2>
                </div>
                {health && (
                  <span
                    className={`px-2 py-0.5 rounded text-2xs font-mono font-semibold uppercase ${
                      health.status === 'healthy'
                        ? 'bg-status-safe-dim text-status-safe border border-status-safe/30'
                        : 'bg-status-warning-dim text-status-warning border border-status-warning/30'
                    }`}
                  >
                    {health.status}
                  </span>
                )}
              </div>

              {health ? (
                <div className="space-y-2 text-xs">
                  {Object.entries(health).map(([k, v]) => (
                    <div
                      key={k}
                      className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 sm:gap-4 py-1.5 border-b border-border/40 last:border-0"
                    >
                      <span className="text-text-muted capitalize font-mono text-2xs shrink-0">
                        {k.replace(/_/g, ' ')}
                      </span>
                      <span
                        className={`font-mono break-all sm:text-right ${
                          typeof v === 'boolean'
                            ? v
                              ? 'text-status-safe font-semibold'
                              : 'text-status-critical font-semibold'
                            : 'text-text-primary font-medium'
                        }`}
                      >
                        {typeof v === 'boolean' ? (v ? 'ONLINE' : 'FAILED') : String(v)}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="py-4 text-center text-xs text-text-muted">
                  Querying backend service diagnostics…
                </div>
              )}
            </div>

            {/* API config */}
            <div className="ck-card p-4 border-[#1E2E28] bg-[#101714]">
              <div className="flex items-center gap-2 mb-3 pb-2 border-b border-border">
                <Shield size={15} className="text-accent-emerald shrink-0" />
                <h2 className="text-xs font-semibold uppercase tracking-wider text-text-primary">
                  API &amp; Environment Configuration
                </h2>
              </div>
              <div className="text-xs space-y-2.5 font-mono">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 sm:gap-4 py-1.5 border-b border-border/40">
                  <span className="text-text-muted shrink-0">API Target Base URL:</span>
                  <span className="text-accent-cyan break-all sm:text-right">
                    {import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000/api/v1'}
                  </span>
                </div>
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 sm:gap-4 py-1.5 border-b border-border/40">
                  <span className="text-text-muted shrink-0">App Environment:</span>
                  <span className="text-text-primary sm:text-right">
                    {import.meta.env.DEV ? 'Development (Local Workspace)' : 'Production'}
                  </span>
                </div>
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 sm:gap-4 py-1.5 border-b border-border/40">
                  <span className="text-text-muted shrink-0">Model Weight Storage:</span>
                  <span className="text-text-secondary break-words sm:text-right">backend/trained_models/ (trusted server-side artifacts)</span>
                </div>
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1 sm:gap-4 py-1.5">
                  <span className="text-text-muted shrink-0">Session Token Standard:</span>
                  <span className="text-accent-emerald sm:text-right">JWT (RFC 7519 / SimpleJWT)</span>
                </div>
              </div>
            </div>

            {/* Dataset guidelines */}
            <div className="ck-card p-4 border-[#1E2E28] bg-[#101714]">
              <div className="flex items-center gap-2 mb-3 pb-2 border-b border-border">
                <Database size={15} className="text-accent-emerald" />
                <h2 className="text-xs font-semibold uppercase tracking-wider text-text-primary">
                  Benchmark Dataset Schema Mappings
                </h2>
              </div>
              <div className="text-xs text-text-muted space-y-2 leading-relaxed">
                <p>
                  <strong className="text-text-primary font-mono">CICIDS2017:</strong> Network flow metrics
                  featuring 80+ packet duration, backward/forward flow rates, and multi-class attack categories
                  (DDoS, PortScan, Infiltration, Brute Force).
                </p>
                <p>
                  <strong className="text-text-primary font-mono">NSL-KDD:</strong> Refined network intrusion
                  dataset with 41 core attributes mapping DoS, Probe, R2L, and U2R vectors.
                </p>
                <p>
                  <strong className="text-text-primary font-mono">UNSW-NB15:</strong> Modern intrusion features
                  incorporating synthetic contemporary attacks across 49 features.
                </p>
              </div>
            </div>
          </>
        )}

        <div className="p-3 bg-bg-secondary rounded border border-border text-2xs text-text-muted font-mono">
          CyberKavach AI SOC Command Platform · Release v1.0.0
        </div>
      </div>
    </div>
  );
}
