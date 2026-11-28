import React from 'react';
import {
  X,
  Shield,
  FileText,
  History,
  CheckCircle,
  UserCheck,
  UserX,
  RefreshCw,
  ArrowUpRight,
  ShieldAlert,
} from 'lucide-react';
import { SeverityBadge, PredictionBadge } from '../common/Badges';
import { LoadingState } from '../common/States';

const STATUS_PILLS = {
  new: 'text-status-warning border-status-warning/30 bg-status-warning-dim/60',
  investigating: 'text-accent-cyan border-accent-cyan/30 bg-accent-cyan-dim/40',
  resolved: 'text-status-safe border-status-safe/30 bg-status-safe-dim/60',
  false_positive: 'text-text-muted border-border bg-bg-secondary',
  dismissed: 'text-text-muted border-border bg-bg-secondary',
};

export default function AlertDetailPanel({
  selected,
  onClose,
  detailTab,
  onTabChange,
  allowedTransitions,
  onTriageActionSelect,
  executeTriage,
  triaging,
  assignTargetId,
  onAssignTargetIdChange,
  assignComment,
  onAssignCommentChange,
  executeAssignment,
  assigning,
  analysts,
  currentUser,
  newNote,
  onNewNoteChange,
  onAddNote,
  submittingNote,
  historyList,
  historyLoading,
  onRefreshHistory,
  onEscalateToIncident,
  escalating,
}) {
  if (!selected) return null;

  const statusPillClass = STATUS_PILLS[selected.status] || STATUS_PILLS.dismissed;

  return (
    <div className="w-full lg:w-2/5 flex flex-col overflow-hidden bg-bg-secondary/30 border-l border-border rounded-r-md">
      {/* Detail Header */}
      <div className="p-4 border-b border-border bg-bg-card flex items-center justify-between">
        <div>
          <div className="flex items-center gap-2">
            <span className="text-2xs font-mono text-accent-emerald uppercase tracking-wider font-bold">
              ALERT #{selected.id}
            </span>
            <span
              className={`text-[10px] font-semibold uppercase tracking-wider font-mono px-1.5 py-0.5 rounded border ${statusPillClass}`}
            >
              {selected.status}
            </span>
          </div>
          <h3 className="text-sm font-semibold text-text-primary mt-1 flex items-center gap-2">
            <PredictionBadge prediction={selected.prediction} />
            <span className="font-mono text-xs">Vector Flag</span>
          </h3>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="text-text-muted hover:text-text-primary p-1 rounded hover:bg-bg-secondary transition-colors"
          title="Close Detail Panel"
          aria-label="Close Detail Panel"
        >
          <X size={16} />
        </button>
      </div>

      {/* Tabs */}
      <div className="flex border-b border-border bg-bg-secondary/50 text-xs px-3 font-mono">
        <button
          type="button"
          onClick={() => onTabChange('details')}
          className={`py-2 px-3 border-b-2 font-medium flex items-center gap-1.5 transition-colors ${
            detailTab === 'details'
              ? 'border-accent-emerald text-accent-emerald font-bold'
              : 'border-transparent text-text-secondary hover:text-text-primary'
          }`}
        >
          <Shield size={12} /> OVERVIEW & TRIAGE
        </button>
        <button
          type="button"
          onClick={() => onTabChange('notes')}
          className={`py-2 px-3 border-b-2 font-medium flex items-center gap-1.5 transition-colors ${
            detailTab === 'notes'
              ? 'border-accent-emerald text-accent-emerald font-bold'
              : 'border-transparent text-text-secondary hover:text-text-primary'
          }`}
        >
          <FileText size={12} /> NOTES
        </button>
        <button
          type="button"
          onClick={() => onTabChange('history')}
          className={`py-2 px-3 border-b-2 font-medium flex items-center gap-1.5 transition-colors ${
            detailTab === 'history'
              ? 'border-accent-emerald text-accent-emerald font-bold'
              : 'border-transparent text-text-secondary hover:text-text-primary'
          }`}
        >
          <History size={12} /> AUDIT TRAIL
        </button>
      </div>

      {/* Body Area */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {/* TAB 1: OVERVIEW & TRIAGE */}
        {detailTab === 'details' && (
          <>
            {/* Alert Metadata Card */}
            <div className="ck-card p-3.5 space-y-2 text-xs border-border bg-bg-card rounded-md font-mono">
              <div className="text-2xs font-semibold text-text-muted uppercase tracking-wider mb-2">
                ALERT PARAMETERS
              </div>
              <div className="flex justify-between items-center py-1 border-b border-border/40">
                <span className="text-text-muted font-sans">Severity:</span>
                <SeverityBadge level={selected.severity} />
              </div>
              <div className="flex justify-between items-center py-1 border-b border-border/40">
                <span className="text-text-muted font-sans">Originating Source IP:</span>
                <span className="font-mono text-accent-cyan font-bold">{selected.source_ip || 'N/A'}</span>
              </div>
              <div className="flex justify-between items-center py-1 border-b border-border/40">
                <span className="text-text-muted font-sans">Model Architecture:</span>
                <span className="text-text-primary font-medium">{selected.model_name || 'N/A'}</span>
              </div>

              {selected.live_detection_uuid && (
                <div className="flex justify-between items-center py-1 border-b border-border/40">
                  <span className="text-text-muted font-sans">Live Flow UUID:</span>
                  <span className="text-2xs text-text-primary" title={selected.live_detection_uuid}>
                    {selected.live_detection_uuid.slice(0, 8)}…{selected.live_detection_uuid.slice(-6)}
                  </span>
                </div>
              )}

              {selected.detection_record && (
                <div className="flex justify-between items-center py-1 border-b border-border/40">
                  <span className="text-text-muted font-sans">Detection Record Reference:</span>
                  <span className="text-2xs text-text-secondary">#{selected.detection_record}</span>
                </div>
              )}

              <div className="flex justify-between items-center py-1 border-b border-border/40">
                <span className="text-text-muted font-sans">Detected Timestamp:</span>
                <span className="text-2xs text-text-secondary">
                  {new Date(selected.created_at).toLocaleString()}
                </span>
              </div>
              <div className="flex justify-between items-center py-1">
                <span className="text-text-muted font-sans">Last Updated:</span>
                <span className="text-2xs text-text-secondary">
                  {new Date(selected.updated_at).toLocaleString()}
                </span>
              </div>
            </div>

            {/* Closure Info Card if Closed */}
            {selected.closed_at && (
              <div className="ck-card p-3 border-status-safe/40 bg-status-safe-dim/60 rounded-md text-xs space-y-1.5 font-mono">
                <div className="text-2xs font-semibold uppercase tracking-wider text-status-safe flex items-center gap-1.5">
                  <CheckCircle size={13} /> CLOSURE AUDIT METADATA
                </div>
                <div className="flex justify-between text-2xs">
                  <span className="text-text-muted font-sans">Closed By Analyst:</span>
                  <span className="font-semibold text-text-primary">
                    {selected.closed_by_user ? selected.closed_by_user.username : 'Unknown'}
                  </span>
                </div>
                <div className="flex justify-between text-2xs">
                  <span className="text-text-muted font-sans">Closure Timestamp:</span>
                  <span className="text-text-secondary">{new Date(selected.closed_at).toLocaleString()}</span>
                </div>
                {selected.closure_reason && (
                  <div className="mt-1 pt-1 border-t border-border/60 text-2xs">
                    <span className="text-text-muted font-sans font-medium">Justification:</span>
                    <p className="text-text-secondary italic mt-0.5 font-sans">{selected.closure_reason}</p>
                  </div>
                )}
              </div>
            )}

            {/* Analyst Assignment Card */}
            <div className="ck-card p-3.5 border-border bg-bg-card rounded-md space-y-2.5">
              <div className="text-2xs font-semibold text-text-muted uppercase tracking-wider font-mono flex items-center justify-between">
                <span>ANALYST ASSIGNMENT</span>
                {selected.assigned_to_user && (
                  <span className="text-accent-emerald text-2xs font-mono font-medium flex items-center gap-1">
                    <UserCheck size={11} /> {selected.assigned_to_user.username}
                  </span>
                )}
              </div>
              <div className="flex flex-col sm:flex-row gap-2">
                <select
                  value={assignTargetId}
                  onChange={(e) => onAssignTargetIdChange(e.target.value)}
                  className="ck-input py-1.5 text-xs flex-1 font-mono bg-bg-secondary"
                  aria-label="Assign Analyst"
                >
                  <option value="unassigned">-- Unassigned (Return to queue pool) --</option>
                  {currentUser && (
                    <option value={String(currentUser.id)}>Assign to Me ({currentUser.username})</option>
                  )}
                  <optgroup label="Eligible Security Analysts">
                    {analysts.map((a) => (
                      <option key={a.id} value={String(a.id)}>
                        {a.username} ({a.role || 'Analyst'})
                      </option>
                    ))}
                  </optgroup>
                </select>
                <button
                  type="button"
                  onClick={executeAssignment}
                  disabled={assigning}
                  className="ck-btn py-1.5 px-3 text-xs flex items-center justify-center gap-1.5 font-mono font-medium disabled:opacity-40"
                >
                  {assigning ? (
                    <RefreshCw size={11} className="animate-spin text-accent-emerald" />
                  ) : assignTargetId === 'unassigned' ? (
                    <UserX size={12} />
                  ) : (
                    <UserCheck size={12} className="text-accent-emerald" />
                  )}
                  <span>{assignTargetId === 'unassigned' ? 'UNASSIGN' : 'SAVE ASSIGNEE'}</span>
                </button>
              </div>
              <input
                value={assignComment}
                onChange={(e) => onAssignCommentChange(e.target.value)}
                placeholder="Optional assignment note or handover reason…"
                className="ck-input py-1 text-2xs w-full font-mono bg-bg-secondary"
              />
            </div>

            {/* Triage Actions */}
            <div className="ck-card p-3.5 border-border bg-bg-card rounded-md space-y-2.5">
              <div className="text-2xs font-semibold text-text-muted uppercase tracking-wider font-mono">
                TRIAGE STATUS TRANSITIONS
              </div>
              <p className="text-2xs text-text-muted font-sans">
                Select target state. Closures require audit justification; reopening resets closure metadata.
              </p>
              <div className="grid grid-cols-2 gap-2 font-mono">
                {(allowedTransitions[selected.status] || []).map((targetSt) => {
                  const isClosing = ['resolved', 'false_positive', 'dismissed'].includes(targetSt);
                  return (
                    <button
                      key={targetSt}
                      type="button"
                      onClick={() => {
                        if (isClosing) {
                          onTriageActionSelect(targetSt);
                        } else {
                          executeTriage(targetSt);
                        }
                      }}
                      disabled={triaging}
                      className={`py-2 px-2.5 rounded text-xs font-semibold flex items-center justify-center gap-1.5 border transition-all cursor-pointer ${
                        targetSt === 'investigating'
                          ? 'border-accent-cyan/60 bg-accent-cyan/10 text-accent-cyan hover:bg-accent-cyan/20'
                          : targetSt === 'resolved'
                          ? 'border-status-safe/60 bg-status-safe/10 text-status-safe hover:bg-status-safe/20'
                          : targetSt === 'false_positive'
                          ? 'border-border bg-bg-secondary text-text-secondary hover:text-text-primary'
                          : 'border-border bg-bg-secondary text-text-muted hover:text-text-primary'
                      }`}
                    >
                      <span>
                        {targetSt === 'investigating'
                          ? selected.status === 'new'
                            ? 'START INVESTIGATION'
                            : 'REOPEN INVESTIGATION'
                          : targetSt === 'resolved'
                          ? 'RESOLVE ALERT'
                          : targetSt === 'false_positive'
                          ? 'FALSE POSITIVE'
                          : 'DISMISS ALERT'}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Escalate to Formal Incident Docket */}
            <div className="p-3.5 bg-bg-secondary/60 rounded-md border border-border space-y-2">
              <div className="text-xs font-semibold text-text-primary flex items-center gap-1.5 font-mono">
                <ShieldAlert size={14} className="text-accent-emerald" />
                <span>PROMOTE TO CASE INCIDENT</span>
              </div>
              <p className="text-2xs text-text-muted leading-relaxed font-sans">
                Escalate this validated alert to an active Incident Docket for full containment, remediation, and team
                collaboration.
              </p>
              <button
                type="button"
                onClick={onEscalateToIncident}
                disabled={escalating}
                className="ck-btn-primary w-full py-2 text-xs flex items-center justify-center gap-1.5 cursor-pointer shadow-glow-sm font-mono"
              >
                <span>{escalating ? 'OPENING INCIDENT DOCKET…' : 'ESCALATE TO FORMAL INCIDENT'}</span>
                <ArrowUpRight size={13} />
              </button>
            </div>
          </>
        )}

        {/* TAB 2: INVESTIGATION NOTES */}
        {detailTab === 'notes' && (
          <div className="space-y-3">
            <div className="ck-card p-3.5 border-border bg-bg-card rounded-md space-y-3">
              <div className="text-2xs font-semibold text-text-muted uppercase tracking-wider font-mono flex items-center justify-between">
                <span>INVESTIGATION LOG</span>
                <span className="text-text-muted font-mono text-2xs">APPEND-ONLY</span>
              </div>

              {/* Notes Display */}
              <div className="max-h-72 overflow-y-auto p-3 bg-bg-secondary rounded border border-border text-xs font-mono space-y-2 whitespace-pre-wrap leading-relaxed">
                {selected.investigation_notes ? (
                  selected.investigation_notes
                ) : (
                  <span className="text-text-muted italic font-sans">No investigation notes entered yet.</span>
                )}
              </div>

              {/* Form */}
              <form onSubmit={onAddNote} className="space-y-2">
                <label className="text-2xs font-semibold text-text-muted uppercase tracking-wider font-mono block">
                  APPEND NOTE ENTRY:
                </label>
                <textarea
                  value={newNote}
                  onChange={(e) => onNewNoteChange(e.target.value)}
                  placeholder="Log packet observations, threat intelligence correlations, host status…"
                  rows={3}
                  className="ck-input w-full text-xs font-sans p-2 resize-none bg-bg-secondary"
                />
                <button
                  type="submit"
                  disabled={submittingNote || !newNote.trim()}
                  className="ck-btn py-1.5 px-3 text-xs flex items-center gap-1.5 ml-auto font-mono font-medium disabled:opacity-40"
                >
                  {submittingNote ? <RefreshCw size={11} className="animate-spin text-accent-emerald" /> : <FileText size={12} />}
                  <span>APPEND NOTE</span>
                </button>
              </form>
            </div>
          </div>
        )}

        {/* TAB 3: AUDIT TIMELINE */}
        {detailTab === 'history' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between text-2xs text-text-muted uppercase tracking-wider font-mono font-semibold">
              <span>IMMUTABLE AUDIT TRAIL</span>
              <button
                type="button"
                onClick={onRefreshHistory}
                className="hover:text-text-primary p-0.5"
                title="Refresh History"
              >
                <RefreshCw size={11} className={historyLoading ? 'animate-spin text-accent-emerald' : ''} />
              </button>
            </div>

            {historyLoading ? (
              <LoadingState message="Loading immutable audit trail…" size="sm" />
            ) : historyList.length === 0 ? (
              <div className="py-8 text-center text-xs text-text-muted font-mono">
                No audit history records available for this alert.
              </div>
            ) : (
              <div className="space-y-2.5 font-mono">
                {historyList.map((hist) => (
                  <div
                    key={hist.id}
                    className="ck-card p-2.5 border-border bg-bg-card rounded-md text-2xs space-y-1.5"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-accent-emerald uppercase tracking-wider">
                        {hist.action}
                      </span>
                      <span className="text-text-muted">
                        {new Date(hist.timestamp).toLocaleString()}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 text-text-secondary font-sans">
                      <span className="text-text-muted">Actor:</span>
                      <span className="font-medium text-text-primary font-mono">
                        {hist.actor_username || 'system'}
                      </span>
                    </div>

                    {(hist.previous_status || hist.new_status) && (
                      <div className="flex items-center gap-1.5 text-text-secondary">
                        <span className="text-text-muted font-sans">Status:</span>
                        <span>{hist.previous_status || 'none'}</span>
                        <span>→</span>
                        <span className="text-accent-cyan font-bold">{hist.new_status}</span>
                      </div>
                    )}

                    {(hist.previous_assignee_username || hist.new_assignee_username) && (
                      <div className="flex items-center gap-1.5 text-text-secondary">
                        <span className="text-text-muted font-sans">Assignee:</span>
                        <span>{hist.previous_assignee_username || 'Unassigned'}</span>
                        <span>→</span>
                        <span className="text-accent-emerald font-bold">
                          {hist.new_assignee_username || 'Unassigned'}
                        </span>
                      </div>
                    )}

                    {hist.comment && (
                      <p className="text-text-secondary italic border-t border-border/40 pt-1 mt-1 font-sans">
                        "{hist.comment}"
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
