import React from 'react';
import { Activity, AlertTriangle, Cpu, Radio, Terminal } from 'lucide-react';

export default function CapturePipelineStrip({ captureStatus, queueMetrics, behavioralTotalCount = 0 }) {
  const cap = captureStatus || {};
  const q = queueMetrics || {};
  const isRunning = cap.status === 'RUNNING';
  const isStale = q.worker_health === 'stale';

  const statusTone = isStale || q.is_degraded
    ? 'border-status-warning/40 bg-status-warning-dim/30 text-amber-300'
    : isRunning
      ? 'border-status-safe/40 bg-status-safe-dim/30 text-emerald-300'
      : 'border-border bg-bg-card text-text-secondary';

  return (
    <section className="ck-card p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <Radio size={15} className={isRunning ? 'text-accent-emerald animate-pulse' : 'text-text-muted'} />
          <h2 className="text-sm font-semibold text-text-primary">Capture &amp; Inference Pipeline State</h2>
          <span className={`rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase ${statusTone}`}>
            {isStale ? 'DEGRADED (STALE HEARTBEAT)' : (cap.status || 'STOPPED')}
          </span>
          {cap.inference_mode && (
            <span className="rounded border border-accent-cyan/30 bg-accent-cyan-dim/30 px-2 py-0.5 font-mono text-[10px] uppercase text-accent-cyan">
              MODE: {cap.inference_mode}
            </span>
          )}
        </div>
        <div className="font-mono text-[10px] text-text-muted">
          {cap.session_id ? `Session ${cap.session_id.slice(0, 8)}…` : 'No capture session'}
          {cap.capture_source ? ` · ${cap.capture_source}` : ''}
          {cap.interface ? ` · ${cap.interface}` : ''}
        </div>
      </div>

      {/* Honest telemetry grid */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6 text-xs">
        <div className="rounded-lg border border-border/70 bg-bg-secondary/60 px-3 py-2">
          <div className="text-[10px] uppercase tracking-wider text-text-muted">Packets (Rx / Acc / Rej)</div>
          <div className="mt-1 font-mono text-xs font-semibold text-text-primary">
            {(cap.packets_received ?? 0).toLocaleString()} / {(cap.packets_accepted ?? 0).toLocaleString()} / {(cap.packets_rejected ?? 0).toLocaleString()}
          </div>
        </div>
        <div className="rounded-lg border border-border/70 bg-bg-secondary/60 px-3 py-2">
          <div className="text-[10px] uppercase tracking-wider text-text-muted">Flows (Gen / Exp)</div>
          <div className="mt-1 font-mono text-xs font-semibold text-text-primary">
            {(cap.flows_generated ?? 0).toLocaleString()} / {(cap.flows_expired ?? 0).toLocaleString()}
          </div>
        </div>
        <div className="rounded-lg border border-border/70 bg-bg-secondary/60 px-3 py-2">
          <div className="text-[10px] uppercase tracking-wider text-text-muted">Dequeued / Inf OK / Fail</div>
          <div className="mt-1 font-mono text-xs font-semibold text-text-primary">
            {(q.items_dequeued ?? cap.items_dequeued ?? 0).toLocaleString()} / {(q.inference_success ?? cap.inference_success ?? 0).toLocaleString()} / {(q.inference_failures ?? cap.inference_failures ?? 0).toLocaleString()}
          </div>
        </div>
        <div className="rounded-lg border border-border/70 bg-bg-secondary/60 px-3 py-2">
          <div className="text-[10px] uppercase tracking-wider text-text-muted">BENIGN Skipped / ML Det</div>
          <div className="mt-1 font-mono text-xs font-semibold text-text-primary">
            {(q.benign_skipped ?? cap.benign_skipped ?? 0).toLocaleString()} / {(q.detections_persisted ?? cap.detections_persisted ?? 0).toLocaleString()}
          </div>
        </div>
        <div className="rounded-lg border border-border/70 bg-bg-secondary/60 px-3 py-2">
          <div className="text-[10px] uppercase tracking-wider text-text-muted">Queue / Drops / Beh</div>
          <div className="mt-1 font-mono text-xs font-semibold text-text-primary">
            {q.queue_configured ? `${q.current_queue_depth ?? 0}/${q.queue_capacity ?? 5000}` : 'Off'} · {q.total_rejected ?? cap.dropped_count ?? 0} · {behavioralTotalCount}
          </div>
        </div>
        <div className="rounded-lg border border-border/70 bg-bg-secondary/60 px-3 py-2">
          <div className="flex items-center justify-between text-[10px] uppercase tracking-wider text-text-muted">
            <span>Worker</span>
            <Cpu size={11} className="text-accent-cyan" />
          </div>
          <div className="mt-1 truncate font-mono text-xs font-semibold text-text-primary">
            {q.worker_health || (cap.worker_running ? 'running' : 'not_configured')}
          </div>
        </div>
      </div>

      {/* Timestamps & CLI guidance */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-text-muted">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1">
            <Activity size={11} className="text-accent-cyan" />
            Last Packet: {cap.last_packet_at ? new Date(cap.last_packet_at).toLocaleString() : 'None'}
          </span>
          <span>
            Worker Heartbeat: {(q.worker_last_heartbeat_at || cap.worker_last_heartbeat_at)
              ? new Date(q.worker_last_heartbeat_at || cap.worker_last_heartbeat_at).toLocaleString()
              : 'Unavailable'}
          </span>
        </div>
        {!isRunning && (
          <span className="inline-flex items-center gap-1.5 text-text-secondary">
            <Terminal size={11} className="text-accent-emerald" />
            Native capture runs via elevated CLI: <code className="rounded bg-bg-elevated px-1.5 py-0.5 text-[10px] text-accent-cyan">manage.py run_live_detection --source native_npcap --interface &quot;Wi-Fi&quot;</code>
          </span>
        )}
      </div>

      {isStale && (
        <div className="flex items-center gap-2 rounded-lg border border-status-warning/40 bg-status-warning-dim/30 px-3 py-2 text-xs text-amber-300">
          <AlertTriangle size={14} className="shrink-0" />
          <span>Worker heartbeat is stale (&gt;15s since last update). Metrics may reflect an interrupted capture process.</span>
        </div>
      )}
    </section>
  );
}
