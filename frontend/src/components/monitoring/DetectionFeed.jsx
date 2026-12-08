import React from 'react';
import { ShieldAlert, Copy, Check, ChevronLeft, ChevronRight, Filter, AlertTriangle } from 'lucide-react';
import { EmptyState } from '../common/States';

const CLASS_BADGES = {
  BruteForce: {
    bg: 'bg-status-critical-dim/60',
    text: 'text-status-critical',
    border: 'border-status-critical/30',
  },
  DDoS: {
    bg: 'bg-status-warning-dim/60',
    text: 'text-status-warning',
    border: 'border-status-warning/30',
  },
  PortScan: {
    bg: 'bg-accent-cyan-dim/40',
    text: 'text-accent-cyan',
    border: 'border-accent-cyan/30',
  },
};

export default function DetectionFeed({
  detections,
  totalCount,
  selectedClass,
  predictedClasses,
  onSelectClass,
  page,
  pageSize,
  totalPages,
  onPageChange,
  copiedId,
  onCopy,
  escalatingUuid,
  onEscalate,
}) {
  return (
    <div className="ck-card border border-border bg-bg-card rounded-md overflow-hidden">
      {/* Feed Header and Class Filters */}
      <div className="p-3.5 border-b border-border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 bg-bg-secondary/40">
        <div>
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-accent-emerald status-dot-live" />
            <h3 className="font-mono text-xs font-semibold text-text-primary uppercase tracking-wider">
              Live Threat Detection Feed
            </h3>
          </div>
          <div className="text-2xs text-text-muted font-mono mt-0.5">
            Showing {detections.length} of {totalCount} persisted threat detections
          </div>
        </div>

        {/* Attack Category Filter */}
        <div className="flex flex-wrap items-center gap-1.5 bg-bg-card p-1 rounded-md border border-border text-2xs max-w-full">
          <span className="text-text-muted px-1.5 flex items-center gap-1 font-mono whitespace-nowrap">
            <Filter size={10} /> CLASS:
          </span>
          {predictedClasses.map((cls) => (
            <button
              key={cls}
              type="button"
              onClick={() => onSelectClass(cls)}
              className={`px-2 py-0.5 rounded font-mono whitespace-nowrap transition-colors ${
                selectedClass === cls
                  ? 'bg-accent-emerald text-bg-primary font-semibold'
                  : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              {cls}
            </button>
          ))}
        </div>
      </div>

      {/* Table Content */}
      <div className="overflow-x-auto">
        {detections.length === 0 ? (
          <div className="py-12">
            <EmptyState
              icon={ShieldAlert}
              title="No Live Detections Found"
              description="No live detections recorded during the selected time window and filter."
            />
          </div>
        ) : (
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-border bg-bg-secondary/60 text-text-muted font-mono text-[10px] uppercase tracking-wider font-semibold">
                <th className="py-2.5 px-3">Flow UUID</th>
                <th className="py-2.5 px-3">Attack Class</th>
                <th className="py-2.5 px-3">Probability</th>
                <th className="py-2.5 px-3">Detection Time</th>
                <th className="py-2.5 px-3">Inference Latency</th>
                <th className="py-2.5 px-3">Model Hash</th>
                <th className="py-2.5 px-3 text-right">Escalation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60 font-mono">
              {detections.map((row) => {
                const badge = CLASS_BADGES[row.predicted_class] || {
                  bg: 'bg-bg-elevated',
                  text: 'text-text-secondary',
                  border: 'border-border',
                };

                return (
                  <tr key={row.id || row.flow_uuid} className="hover:bg-bg-elevated/40 transition-colors">
                    {/* Flow UUID with copy button */}
                    <td className="py-2 px-3 text-2xs text-text-primary">
                      <div className="flex items-center gap-1.5">
                        <span title={row.flow_uuid}>
                          {row.flow_uuid ? `${row.flow_uuid.slice(0, 8)}…${row.flow_uuid.slice(-6)}` : '—'}
                        </span>
                        <button
                          type="button"
                          onClick={() => onCopy(row.flow_uuid, row.flow_uuid)}
                          className="text-text-muted hover:text-accent-emerald p-0.5 rounded transition-colors"
                          title="Copy full UUID"
                          aria-label="Copy full UUID"
                        >
                          {copiedId === row.flow_uuid ? (
                            <Check size={11} className="text-status-safe" />
                          ) : (
                            <Copy size={11} />
                          )}
                        </button>
                      </div>
                    </td>

                    {/* Attack Class Badge */}
                    <td className="py-2 px-3">
                      <span
                        className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-bold border ${badge.bg} ${badge.text} ${badge.border}`}
                      >
                        {row.predicted_class}
                      </span>
                    </td>

                    {/* Probability */}
                    <td className="py-2 px-3 text-xs text-text-primary">
                      {row.predicted_class_probability !== undefined && row.predicted_class_probability !== null
                        ? `${(row.predicted_class_probability * 100).toFixed(1)}%`
                        : '—'}
                    </td>

                    {/* Timestamp */}
                    <td className="py-2 px-3 text-2xs text-text-secondary whitespace-nowrap">
                      {row.detected_at ? new Date(row.detected_at).toLocaleString() : '—'}
                    </td>

                    {/* Latency */}
                    <td className="py-2 px-3 text-2xs text-text-secondary">
                      {row.latency_ms !== undefined && row.latency_ms !== null
                        ? `${row.latency_ms.toFixed(2)} ms`
                        : '—'}
                    </td>

                    {/* Model Hash */}
                    <td className="py-2 px-3 text-2xs text-text-muted">
                      <div className="flex items-center gap-1.5">
                        <span title={row.model_sha256}>
                          {row.model_sha256 ? `${row.model_sha256.slice(0, 8)}…` : '—'}
                        </span>
                        {row.model_sha256 && (
                          <button
                            type="button"
                            onClick={() => onCopy(row.model_sha256, `hash-${row.id}`)}
                            className="text-text-muted hover:text-accent-emerald p-0.5 rounded transition-colors"
                            title="Copy Model SHA-256"
                            aria-label="Copy Model SHA-256"
                          >
                            {copiedId === `hash-${row.id}` ? (
                              <Check size={11} className="text-status-safe" />
                            ) : (
                              <Copy size={11} />
                            )}
                          </button>
                        )}
                      </div>
                    </td>

                    {/* Escalation Action Button */}
                    <td className="py-2 px-3 text-right">
                      <button
                        type="button"
                        onClick={() => onEscalate(row)}
                        disabled={escalatingUuid === row.flow_uuid}
                        className="ck-btn py-1 px-2.5 text-2xs flex items-center gap-1 ml-auto font-mono disabled:opacity-40 hover:border-accent-emerald hover:text-accent-emerald transition-colors"
                        title="Escalate flow into Security Alert incident queue"
                      >
                        {escalatingUuid === row.flow_uuid ? (
                          <div className="w-2.5 h-2.5 border-2 border-border border-t-accent-emerald rounded-full animate-spin" />
                        ) : (
                          <AlertTriangle size={11} className="text-status-warning" />
                        )}
                        <span>{escalatingUuid === row.flow_uuid ? 'ESCALATING…' : 'ESCALATE'}</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Pagination Controls */}
      {totalCount > pageSize && (
        <div className="p-3 border-t border-border flex items-center justify-between text-xs text-text-secondary bg-bg-secondary/40 font-mono">
          <div>
            PAGE <span className="font-bold text-accent-emerald">{page}</span> OF{' '}
            <span className="font-bold text-text-primary">{totalPages}</span>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => onPageChange(Math.max(1, page - 1))}
              disabled={page === 1}
              className="ck-btn py-1 px-2.5 flex items-center gap-1 text-2xs border border-border rounded disabled:opacity-40"
            >
              <ChevronLeft size={12} /> PREV
            </button>
            <button
              type="button"
              onClick={() => onPageChange(Math.min(totalPages, page + 1))}
              disabled={page === totalPages}
              className="ck-btn py-1 px-2.5 flex items-center gap-1 text-2xs border border-border rounded disabled:opacity-40"
            >
              NEXT <ChevronRight size={12} />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
