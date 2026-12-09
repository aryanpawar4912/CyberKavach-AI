import React from 'react';
import { RefreshCw, Bell } from 'lucide-react';

export default function AlertsHeader({ systemStatus, lastUpdated, loading, onRefresh }) {
  const statusMeta = {
    checking: { badge: 'border-border bg-bg-secondary text-text-muted', dot: 'bg-text-muted' },
    operational: { badge: 'border-status-safe/30 bg-status-safe-dim/60 text-status-safe', dot: 'bg-status-safe status-dot-live' },
    degraded: { badge: 'border-status-warning/30 bg-status-warning-dim/60 text-status-warning', dot: 'bg-status-warning' },
    offline: { badge: 'border-status-critical/30 bg-status-critical-dim/60 text-status-critical', dot: 'bg-status-critical' },
  };

  const activeStatus = statusMeta[systemStatus] || statusMeta.checking;

  return (
    <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 p-4 border-b border-border bg-bg-secondary/40 rounded-lg border">
      <div>
        <div className="flex items-center gap-2.5 flex-wrap">
          <div className="w-8 h-8 rounded-md bg-accent-emerald-dim/50 border border-border-accent flex items-center justify-center text-accent-emerald shadow-glow-sm">
            <Bell size={16} className="text-accent-emerald" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-lg md:text-xl font-display font-semibold text-text-primary tracking-tight">
                Security Alert Investigation & Triage
              </h1>
              <span className="font-mono text-[10px] px-2 py-0.5 rounded border border-accent-emerald/30 bg-accent-emerald-dim/40 text-accent-emerald uppercase tracking-wider">
                SOC-ALERT-QUEUE
              </span>
            </div>
            <p className="text-xs text-text-muted mt-0.5 font-sans">
              Live anomaly triage queue, analyst assignment, immutable audit history & incident escalation.
            </p>
          </div>
        </div>
      </div>

      {/* Right status & refresh actions */}
      <div className="flex flex-wrap items-center gap-2.5">
        <div
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded border font-mono text-[11px] ${activeStatus.badge}`}
          title={`Backend status: ${systemStatus}`}
        >
          <span className={`w-1.5 h-1.5 rounded-full ${activeStatus.dot}`} />
          <span className="uppercase tracking-wider font-semibold">FEED: {systemStatus}</span>
        </div>

        {lastUpdated && (
          <span className="text-2xs text-text-muted font-mono flex items-center gap-1 bg-bg-card px-2.5 py-1 rounded border border-border">
            <span>UPDATED:</span>
            <span className="text-text-secondary">{lastUpdated.toLocaleTimeString()}</span>
          </span>
        )}

        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="ck-btn flex items-center gap-1.5 text-xs py-1 px-3 bg-bg-card hover:bg-bg-elevated border border-border rounded-md text-text-primary transition-colors disabled:opacity-50"
          title="Refresh alerts and statistics"
        >
          <RefreshCw size={12} className={loading ? 'animate-spin text-accent-emerald' : 'text-text-muted'} />
          <span className="font-mono text-[11px]">SYNC</span>
        </button>
      </div>
    </div>
  );
}
