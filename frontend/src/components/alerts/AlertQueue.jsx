import React from 'react';
import { ChevronLeft, ChevronRight, User, Bell } from 'lucide-react';
import { SeverityBadge, PredictionBadge } from '../common/Badges';
import { EmptyState } from '../common/States';

const STATUS_PILLS = {
  new: 'text-status-warning border-status-warning/30 bg-status-warning-dim/60',
  investigating: 'text-accent-cyan border-accent-cyan/30 bg-accent-cyan-dim/40',
  resolved: 'text-status-safe border-status-safe/30 bg-status-safe-dim/60',
  false_positive: 'text-text-muted border-border bg-bg-secondary',
  dismissed: 'text-text-muted border-border bg-bg-secondary',
};

export default function AlertQueue({
  alerts,
  total,
  selected,
  onSelectAlert,
  page,
  pageSize,
  onPageChange,
}) {
  const totalPages = Math.ceil(total / pageSize) || 1;

  if (alerts.length === 0) {
    return (
      <div className="ck-card border-border rounded-md bg-bg-card p-8">
        <EmptyState
          icon={Bell}
          title="No security alerts match filters"
          description="Try clearing search or filters to see incoming security queue."
        />
      </div>
    );
  }

  return (
    <div className="ck-card border-border overflow-hidden rounded-md bg-bg-card flex flex-col flex-1">
      <div className="overflow-x-auto flex-1">
        <table className="w-full text-left text-xs border-collapse">
          <thead>
            <tr className="border-b border-border bg-bg-secondary/60 text-text-muted font-mono text-[10px] uppercase tracking-wider font-semibold">
              <th className="py-2.5 px-3">Alert ID</th>
              <th className="py-2.5 px-3">Threat Vector</th>
              <th className="py-2.5 px-3">Severity</th>
              <th className="py-2.5 px-3">Status</th>
              <th className="py-2.5 px-3">Source IP</th>
              <th className="py-2.5 px-3">Assigned Analyst</th>
              <th className="py-2.5 px-3">Detected At</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/60 font-mono">
            {alerts.map((a) => {
              const isSelected = selected?.id === a.id;
              const statusPillClass = STATUS_PILLS[a.status] || STATUS_PILLS.dismissed;

              return (
                <tr
                  key={a.id}
                  onClick={() => onSelectAlert(a)}
                  className={`cursor-pointer transition-colors ${
                    isSelected
                      ? 'bg-bg-elevated/70 border-l-2 border-accent-emerald'
                      : 'hover:bg-bg-secondary/40'
                  }`}
                >
                  <td className="py-2 px-3 text-2xs text-text-muted font-bold font-mono">
                    #{a.id}
                  </td>
                  <td className="py-2 px-3 font-medium font-sans">
                    <PredictionBadge prediction={a.prediction} />
                  </td>
                  <td className="py-2 px-3">
                    <SeverityBadge level={a.severity} />
                  </td>
                  <td className="py-2 px-3">
                    <span
                      className={`text-[10px] font-semibold uppercase tracking-wider font-mono px-1.5 py-0.5 rounded border ${statusPillClass}`}
                    >
                      {a.status === 'false_positive' ? 'False Pos' : a.status}
                    </span>
                  </td>
                  <td className="py-2 px-3 text-2xs text-accent-cyan font-bold font-mono">
                    {a.source_ip || 'N/A'}
                  </td>
                  <td className="py-2 px-3 text-2xs text-text-secondary">
                    {a.assigned_to_user ? (
                      <span className="flex items-center gap-1 font-mono text-text-primary">
                        <User size={11} className="text-accent-emerald" />
                        {a.assigned_to_user.username}
                      </span>
                    ) : (
                      <span className="text-text-muted italic font-sans">Unassigned</span>
                    )}
                  </td>
                  <td className="py-2 px-3 text-text-muted font-mono text-2xs whitespace-nowrap">
                    {new Date(a.created_at).toLocaleTimeString([], {
                      hour: '2-digit',
                      minute: '2-digit',
                      second: '2-digit',
                    })}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Pagination Controls */}
      {total > pageSize && (
        <div className="flex items-center justify-between px-4 py-2 border-t border-border text-xs text-text-muted bg-bg-secondary/40 font-mono flex-shrink-0">
          <span>{total} total alerts in queue</span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onPageChange(Math.max(1, page - 1))}
              disabled={page === 1}
              className="ck-btn p-1 disabled:opacity-40"
              title="Previous Page"
              aria-label="Previous Page"
            >
              <ChevronLeft size={12} />
            </button>
            <span>
              Page {page} of {totalPages}
            </span>
            <button
              type="button"
              onClick={() => onPageChange(page + 1)}
              disabled={page >= totalPages}
              className="ck-btn p-1 disabled:opacity-40"
              title="Next Page"
              aria-label="Next Page"
            >
              <ChevronRight size={12} />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
