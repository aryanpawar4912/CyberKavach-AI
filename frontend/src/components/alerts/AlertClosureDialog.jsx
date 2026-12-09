import React from 'react';
import { AlertTriangle, X, RefreshCw } from 'lucide-react';

export default function AlertClosureDialog({
  triageAction,
  alertId,
  closureReason,
  onClosureReasonChange,
  triageComment,
  onTriageCommentChange,
  onClose,
  onConfirm,
  triaging,
}) {
  if (!triageAction) return null;

  const titleAction =
    triageAction === 'resolved'
      ? 'Resolution'
      : triageAction === 'false_positive'
      ? 'False Positive'
      : 'Dismissal';

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-xs flex items-center justify-center z-50 p-4">
      <div className="ck-card border-border bg-bg-card max-w-md w-full p-4 rounded-lg shadow-panel space-y-3.5 border animate-fade-in font-mono">
        <div className="flex items-center justify-between pb-2.5 border-b border-border">
          <h4 className="text-sm font-semibold text-text-primary flex items-center gap-2">
            <AlertTriangle size={15} className="text-status-warning" />
            <span>CONFIRM {titleAction.toUpperCase()}</span>
          </h4>
          <button
            type="button"
            onClick={onClose}
            className="text-text-muted hover:text-text-primary p-1 rounded hover:bg-bg-elevated transition-colors"
            aria-label="Close dialog"
          >
            <X size={15} />
          </button>
        </div>

        <p className="text-xs text-text-secondary font-sans leading-relaxed">
          Closing Alert #{alertId}. Please document the root-cause justification for audit compliance.
        </p>

        <div className="space-y-1">
          <label className="text-2xs font-semibold text-text-muted uppercase tracking-wider block">
            Closure Reason <span className="text-status-critical">*</span>
          </label>
          <textarea
            value={closureReason}
            onChange={(e) => onClosureReasonChange(e.target.value)}
            placeholder="e.g. Authorized security penetration test by internal DevOps team..."
            rows={2}
            className="ck-input w-full text-xs p-2 resize-none font-sans bg-bg-secondary"
          />
        </div>

        <div className="space-y-1">
          <label className="text-2xs font-semibold text-text-muted uppercase tracking-wider block">
            Additional Triage Remark
          </label>
          <input
            value={triageComment}
            onChange={(e) => onTriageCommentChange(e.target.value)}
            placeholder="Optional audit log remark…"
            className="ck-input w-full py-1 text-xs px-2 font-mono bg-bg-secondary"
          />
        </div>

        <div className="flex items-center justify-end gap-2 pt-2 border-t border-border">
          <button
            type="button"
            onClick={onClose}
            className="ck-btn py-1 px-3 text-xs"
          >
            CANCEL
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={triaging}
            className="ck-btn-primary py-1 px-3 text-xs flex items-center gap-1.5 disabled:opacity-50"
          >
            {triaging && <RefreshCw size={11} className="animate-spin" />}
            <span>CONFIRM CLOSURE</span>
          </button>
        </div>
      </div>
    </div>
  );
}
