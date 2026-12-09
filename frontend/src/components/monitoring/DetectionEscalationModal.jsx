import React from 'react';
import { X, ArrowUpRight, CheckCircle2, AlertTriangle } from 'lucide-react';

export default function DetectionEscalationModal({ escalatedAlert, onClose, onNavigateAlerts }) {
  if (!escalatedAlert) return null;

  return (
    <div className="fixed inset-0 bg-black/75 backdrop-blur-xs flex items-center justify-center z-50 p-4">
      <div className="ck-card border-border bg-bg-card max-w-md w-full p-4 rounded-lg shadow-panel space-y-3.5 border animate-fade-in">
        {/* Modal Header */}
        <div className="flex items-center justify-between pb-2.5 border-b border-border">
          <h4 className="text-sm font-semibold text-text-primary flex items-center gap-2 font-mono">
            {escalatedAlert.isDuplicate ? (
              <AlertTriangle size={16} className="text-status-warning" />
            ) : (
              <CheckCircle2 size={16} className="text-accent-emerald" />
            )}
            <span>{escalatedAlert.isDuplicate ? 'ALERT ALREADY ESCALATED' : 'ALERT CREATED SUCCESSFULLY'}</span>
          </h4>
          <button
            type="button"
            onClick={onClose}
            className="text-text-muted hover:text-text-primary p-1 rounded hover:bg-bg-elevated transition-colors"
            aria-label="Close escalation dialog"
          >
            <X size={15} />
          </button>
        </div>

        {/* Message */}
        <p className="text-xs text-text-secondary font-sans leading-relaxed">
          {escalatedAlert.message}
        </p>

        {/* Incident Details Card */}
        <div className="p-3 bg-bg-secondary rounded border border-border text-xs space-y-2 font-mono">
          <div className="flex justify-between items-center">
            <span className="text-text-muted">ALERT ID:</span>
            <span className="font-bold text-accent-emerald">#{escalatedAlert.id}</span>
          </div>
          <div className="flex justify-between items-center">
            <span className="text-text-muted">PREDICTION:</span>
            <span className="font-semibold text-text-primary">{escalatedAlert.prediction}</span>
          </div>
          <div className="flex justify-between items-center">
            <span className="text-text-muted">SEVERITY:</span>
            <span className="uppercase text-status-warning font-semibold bg-status-warning-dim/60 px-1.5 py-0.5 rounded border border-status-warning/30">
              {escalatedAlert.severity}
            </span>
          </div>
          <div className="flex justify-between items-center">
            <span className="text-text-muted">CURRENT STATUS:</span>
            <span className="uppercase text-text-secondary bg-bg-elevated px-1.5 py-0.5 rounded border border-border">
              {escalatedAlert.status}
            </span>
          </div>
        </div>

        {/* Actions */}
        <div className="flex items-center justify-end gap-2 pt-2 border-t border-border">
          <button
            type="button"
            onClick={onClose}
            className="ck-btn py-1.5 px-3 text-xs font-mono"
          >
            DISMISS
          </button>
          <button
            type="button"
            onClick={onNavigateAlerts}
            className="ck-btn-primary py-1.5 px-3 text-xs font-mono flex items-center gap-1.5"
          >
            <span>VIEW IN QUEUE</span>
            <ArrowUpRight size={13} />
          </button>
        </div>
      </div>
    </div>
  );
}
