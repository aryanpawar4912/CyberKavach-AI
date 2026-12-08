import React from 'react';
import { RefreshCw, Clock, Radio } from 'lucide-react';

export default function MonitoringHeader({
  systemStatus,
  captureStatus,
  queueMetrics,
  selectedWindow,
  timeWindows,
  onSelectWindow,
  lastUpdated,
  refreshing,
  onRefresh,
}) {
  const resolveCaptureLabel = () => {
    if (!captureStatus) return 'METRICS UNAVAILABLE';
    if (captureStatus.status === 'RUNNING') {
      return captureStatus.capture_source === 'synthetic_lab'
        ? 'SYNTHETIC LAB ACTIVE'
        : 'NATIVE CAPTURE ACTIVE';
    }
    if (captureStatus.status === 'PERMISSION_REQUIRED') return 'PERMISSION REQUIRED';
    if (captureStatus.status === 'DEVICE_UNAVAILABLE') return 'DEVICE UNAVAILABLE';
    if (captureStatus.status === 'ERROR') return 'CAPTURE ERROR';
    if (captureStatus.status === 'STOPPED') return 'STOPPED';
    return captureStatus.status || 'STOPPED';
  };
  const captureLabel = resolveCaptureLabel();
  const statusMeta = {
    checking: { text: 'text-text-muted', badge: 'border-border bg-bg-secondary text-text-muted', dot: 'bg-text-muted' },
    operational: { text: 'text-status-safe', badge: 'border-status-safe/30 bg-status-safe-dim/60 text-status-safe', dot: 'bg-status-safe status-dot-live' },
    degraded: { text: 'text-status-warning', badge: 'border-status-warning/30 bg-status-warning-dim/60 text-status-warning', dot: 'bg-status-warning' },
    offline: { text: 'text-status-critical', badge: 'border-status-critical/30 bg-status-critical-dim/60 text-status-critical', dot: 'bg-status-critical' },
  };

  const activeStatus = statusMeta[systemStatus] || statusMeta.checking;

  return (
    <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4 pb-4 border-b border-border bg-bg-secondary/40 p-4 rounded-lg border min-w-0">
      <div className="min-w-0">
        <div className="flex items-center gap-2.5 flex-wrap">
          <div className="w-8 h-8 rounded-md bg-accent-emerald-dim/50 border border-border-accent flex items-center justify-center text-accent-emerald shadow-glow-sm">
            <Radio size={16} className="animate-pulse text-accent-emerald" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <h1 className="text-lg md:text-xl font-display font-semibold text-text-primary tracking-tight">
                Live Network Threat Telemetry
              </h1>
              <span className="font-mono text-[10px] px-2 py-0.5 rounded border border-accent-emerald/30 bg-accent-emerald-dim/40 text-accent-emerald uppercase tracking-wider whitespace-nowrap">
                {captureLabel}
              </span>
              {captureStatus?.interface && (
                <span
                  title={captureStatus.interface}
                  className="font-mono text-[10px] px-2 py-0.5 rounded border border-border bg-bg-card text-text-muted max-w-full truncate"
                >
                  IFACE: {captureStatus.interface}
                </span>
              )}
              {queueMetrics?.queue_configured && (
                <span className="font-mono text-[10px] px-2 py-0.5 rounded border border-border bg-bg-card text-text-muted whitespace-nowrap">
                  Q: {queueMetrics.current_queue_depth ?? 0}/{queueMetrics.queue_capacity ?? 5000} · DROP: {queueMetrics.total_rejected ?? 0}
                </span>
              )}
            </div>
            <p className="text-xs text-text-muted mt-0.5 font-sans">
              Real-time inference pipeline ingestion and automated model threat detection telemetry.
            </p>
          </div>
        </div>
      </div>

      {/* Controls & Status Bar */}
      <div className="flex flex-wrap items-center gap-2.5">
        {/* Backend / System status */}
        <div
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded border font-mono text-[11px] ${activeStatus.badge}`}
          title={`Backend status: ${systemStatus}`}
        >
          <span className={`w-1.5 h-1.5 rounded-full ${activeStatus.dot}`} />
          <span className="uppercase tracking-wider font-semibold">FEED: {systemStatus}</span>
        </div>

        {/* Time Window Buttons */}
        <div className="flex items-center bg-bg-card p-0.5 rounded-md border border-border">
          {timeWindows.map((tw) => (
            <button
              key={tw.minutes}
              type="button"
              onClick={() => onSelectWindow(tw.minutes)}
              className={`px-2 py-1 text-2xs font-mono rounded transition-colors ${
                selectedWindow === tw.minutes
                  ? 'bg-accent-emerald text-bg-primary font-semibold shadow-sm'
                  : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              {tw.label}
            </button>
          ))}
        </div>

        {/* Auto refresh badge */}
        <div className="hidden lg:flex items-center gap-1.5 text-2xs font-mono text-text-muted bg-bg-card px-2.5 py-1 rounded-md border border-border">
          <span className="w-1.5 h-1.5 rounded-full bg-accent-emerald status-dot-live" />
          <span>POLL: 15S</span>
        </div>

        {/* Last updated */}
        {lastUpdated && (
          <span className="text-2xs text-text-muted font-mono flex items-center gap-1 bg-bg-card px-2 py-1 rounded border border-border">
            <Clock size={11} className="text-accent-emerald" />
            {lastUpdated.toLocaleTimeString()}
          </span>
        )}

        {/* Manual Refresh Button */}
        <button
          type="button"
          onClick={onRefresh}
          disabled={refreshing}
          className="ck-btn flex items-center gap-1.5 text-xs py-1 px-3 bg-bg-card hover:bg-bg-elevated border border-border rounded-md text-text-primary transition-colors disabled:opacity-50"
          title="Refresh live telemetry data"
        >
          <RefreshCw size={12} className={refreshing ? 'animate-spin text-accent-emerald' : 'text-text-muted'} />
          <span className="hidden sm:inline font-mono text-[11px]">SYNC</span>
        </button>
      </div>
    </div>
  );
}
