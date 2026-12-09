import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  Play,
  CheckCircle2,
  XCircle,
  RotateCcw,
  RefreshCw,
  Clock,
  FlaskConical,
  AlertTriangle,
} from 'lucide-react';
import { responseService } from '../../services/responseService';

const STATE_BADGES = {
  RECOMMENDED: 'bg-[#35C7B8]/15 text-[#35C7B8] border-[#35C7B8]/35',
  DRY_RUN: 'bg-[#35C7B8]/15 text-[#35C7B8] border-[#35C7B8]/35',
  PENDING_APPROVAL: 'bg-[#F5B942]/15 text-[#F5B942] border-[#F5B942]/35',
  APPROVED: 'bg-[#19E6A0]/15 text-[#19E6A0] border-[#19E6A0]/35',
  SIMULATED: 'bg-[#19E6A0]/20 text-[#19E6A0] border-[#19E6A0]/50',
  REJECTED: 'bg-[#FF5D68]/15 text-[#FF5D68] border-[#FF5D68]/35',
  EXPIRED: 'bg-slate-500/15 text-slate-400 border-slate-500/35',
  ROLLED_BACK: 'bg-[#F5B942]/15 text-[#F5B942] border-[#F5B942]/35',
  FAILED: 'bg-[#FF5D68]/15 text-[#FF5D68] border-[#FF5D68]/35',
};

export default function ThreatResponsePanel({ roleMode = 'investigator' }) {
  const isAdmin = roleMode === 'administrator';
  const [recommendations, setRecommendations] = useState([]);
  const [actions, setActions] = useState([]);
  const [dryRunPreview, setDryRunPreview] = useState(null);
  const [simEvents, setSimEvents] = useState([]);
  const [selectedSessionId, setSelectedSessionId] = useState('');
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState(null);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // Modal state for administrator approval, rejection, or rollback
  const [modalAction, setModalAction] = useState(null); // { type: 'approve'|'reject'|'rollback'|'execute', action }
  const [modalReason, setModalReason] = useState('');
  const [modalTtl, setModalTtl] = useState(300);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [recRes, actRes] = await Promise.all([
        responseService.getRecommendations(),
        responseService.getActions(),
      ]);
      const recs = recRes.recommendations || [];
      const acts = actRes.actions || [];
      setRecommendations(recs);
      setActions(acts);
      const firstSess = acts[0]?.capture_session_uuid || recs[0]?.capture_session_uuid || '';
      if (firstSess && !selectedSessionId) {
        setSelectedSessionId(firstSess);
      }
    } catch (err) {
      setError(err?.response?.data?.error || 'Failed to load threat response simulation data.');
    } finally {
      setLoading(false);
    }
  }, [selectedSessionId]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const loadSessionSimulations = async (sessionId) => {
    if (!sessionId) return;
    try {
      const res = await responseService.getSessionSimulationResults(sessionId);
      setSimEvents(res.events || []);
    } catch {
      setSimEvents([]);
    }
  };

  const handleDryRun = async (rec, queueForApproval = false) => {
    setBusyId(`rec-${rec.id}`);
    setError('');
    setNotice('');
    try {
      const res = await responseService.runDryRun({
        recommendation_id: rec.id,
        queue_for_approval: queueForApproval,
        ttl_seconds: 300,
      });
      setDryRunPreview(res.dry_run);
      if (queueForApproval && res.action) {
        setNotice(`Queued action #${res.action.id} (${res.action.action_type}) for Administrator approval.`);
        await loadData();
      }
    } catch (err) {
      setError(err?.response?.data?.error || 'Dry-run evaluation failed.');
    } finally {
      setBusyId(null);
    }
  };

  const submitModal = async () => {
    if (!modalAction) return;
    const { type, action } = modalAction;
    if ((type === 'approve' || type === 'reject' || type === 'rollback') && !modalReason.trim()) {
      setError('A nonblank justification or reason is required.');
      return;
    }
    setBusyId(`act-${action.id}`);
    setError('');
    setNotice('');
    try {
      if (type === 'approve') {
        await responseService.approveAction(action.id, {
          reason: modalReason.trim(),
          ttl_seconds: Number(modalTtl) || 300,
        });
        setNotice(`Action #${action.id} approved (not executed yet).`);
      } else if (type === 'reject') {
        await responseService.rejectAction(action.id, { reason: modalReason.trim() });
        setNotice(`Action #${action.id} rejected.`);
      } else if (type === 'execute') {
        await responseService.executeAction(action.id);
        setNotice(`Lab simulation executed for Action #${action.id}.`);
        await loadSessionSimulations(action.capture_session_uuid);
      } else if (type === 'rollback') {
        await responseService.rollbackAction(action.id, { reason: modalReason.trim() });
        setNotice(`Action #${action.id} rolled back.`);
      }
      setModalAction(null);
      setModalReason('');
      await loadData();
    } catch (err) {
      setError(err?.response?.data?.error || 'Response action failed.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="bg-[#0B1215] border border-[#19302A] rounded-xl p-5 space-y-4 mt-6">
      {/* Mandatory Non-Blocking Simulation Disclaimer */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#F5B942]/10 border border-[#F5B942]/40 rounded-lg px-4 py-2.5">
        <div className="flex items-center gap-2.5 text-xs font-mono text-[#F5B942]">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span className="font-bold tracking-wider">
            SIMULATED RESPONSE — NO REAL NETWORK BLOCKING · REAL NETWORK ENFORCEMENT NOT IMPLEMENTED
          </span>
          <span className="text-[#B8C4BE] hidden sm:inline">
            (Scoped exclusively to synthetic_lab sessions; host OS &amp; firewall untouched)
          </span>
        </div>
        <button
          type="button"
          onClick={loadData}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded text-[11px] font-mono bg-[#121D21] border border-[#243B34] text-[#B8C4BE] hover:text-white cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      <div className="flex items-center justify-between">
        <div>
          <h3 className="text-sm font-bold text-white flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-[#19E6A0]" />
            {isAdmin
              ? 'Administrator Safe Response Approval & Lab Simulation Queue'
              : 'Investigator Threat Response Recommendations & Dry-Run'}
          </h3>
          <p className="text-xs text-[#718279]">
            Detection → Recommendation → Dry Run → Human Approval → Lab Simulation → Expiry / Rollback
          </p>
        </div>
      </div>

      {error && (
        <div className="text-xs font-mono text-[#FF5D68] bg-[#FF5D68]/10 border border-[#FF5D68]/30 rounded px-3 py-2">
          {error}
        </div>
      )}
      {notice && (
        <div className="text-xs font-mono text-[#19E6A0] bg-[#19E6A0]/10 border border-[#19E6A0]/30 rounded px-3 py-2">
          {notice}
        </div>
      )}

      {/* Dry-Run Preview Box */}
      {dryRunPreview && (
        <div className="bg-[#0F181C] border border-[#35C7B8]/40 rounded-lg p-3.5 text-xs font-mono space-y-1.5">
          <div className="flex items-center justify-between text-[#35C7B8] font-bold">
            <span className="flex items-center gap-1.5">
              <FlaskConical className="w-4 h-4" />
              DRY-RUN PREVIEW (NON-MUTATING) — {dryRunPreview.proposed_action}
            </span>
            <span>{dryRunPreview.permitted ? 'PERMITTED' : 'BLOCKED BY POLICY'}</span>
          </div>
          <div className="text-[#B8C4BE] grid grid-cols-1 sm:grid-cols-3 gap-2">
            <span>Session: {dryRunPreview.capture_session_id || '—'} ({dryRunPreview.capture_source || 'unknown'})</span>
            <span>Target: {dryRunPreview.target_type} = {dryRunPreview.target_value}</span>
            <span>TTL: {dryRunPreview.ttl_seconds}s · Overlap: {dryRunPreview.overlapping_active_policies}</span>
          </div>
          <div className="text-[#718279]">{dryRunPreview.intended_virtual_effect}</div>
          {dryRunPreview.rejection_reasons?.length > 0 && (
            <div className="text-[#FF5D68]">Reasons: {dryRunPreview.rejection_reasons.join('; ')}</div>
          )}
        </div>
      )}

      {/* Recommendations Table */}
      <div className="space-y-2">
        <h4 className="text-xs font-mono uppercase tracking-wider text-[#718279]">
          Response Recommendations ({recommendations.length})
        </h4>
        {recommendations.length === 0 ? (
          <div className="text-xs text-[#718279] py-4 border border-dashed border-[#19302A] rounded-lg text-center">
            No synthetic-lab threat response recommendations recorded yet.
          </div>
        ) : (
          <div className="space-y-2">
            {recommendations.slice(0, 8).map((rec) => (
              <div
                key={rec.id}
                className="bg-[#0F181C] border border-[#19302A] rounded-lg p-3 flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 font-mono">
                    <span className={`px-2 py-0.5 rounded border text-[10px] ${STATE_BADGES[rec.status] || ''}`}>
                      {rec.status}
                    </span>
                    <span className="text-white font-bold">{rec.recommended_action}</span>
                    <span className="text-[#35C7B8]">{rec.target_type}: {rec.target_value}</span>
                  </div>
                  <div className="text-[#718279] font-mono text-[11px]">
                    Session: {rec.capture_session_uuid || '—'} ({rec.capture_source_snapshot}) · Policy: {rec.policy_version}
                  </div>
                  <div className="text-[#B8C4BE] text-[11px]">{rec.rationale}</div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busyId === `rec-${rec.id}`}
                    onClick={() => handleDryRun(rec, false)}
                    className="px-2.5 py-1 rounded text-[11px] font-mono bg-[#121D21] border border-[#35C7B8]/40 text-[#35C7B8] hover:bg-[#35C7B8]/10 cursor-pointer"
                  >
                    Dry Run
                  </button>
                  <button
                    type="button"
                    disabled={busyId === `rec-${rec.id}`}
                    onClick={() => handleDryRun(rec, true)}
                    className="px-2.5 py-1 rounded text-[11px] font-mono bg-[#F5B942]/15 border border-[#F5B942]/40 text-[#F5B942] hover:bg-[#F5B942]/25 cursor-pointer"
                  >
                    Queue Approval
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Actions Queue & History */}
      <div className="space-y-2 pt-2">
        <h4 className="text-xs font-mono uppercase tracking-wider text-[#718279]">
          Response Actions &amp; Virtual Policy Lifecycle ({actions.length})
        </h4>
        {actions.length === 0 ? (
          <div className="text-xs text-[#718279] py-4 border border-dashed border-[#19302A] rounded-lg text-center">
            No pending, approved, simulated, or rolled-back response actions yet.
          </div>
        ) : (
          <div className="space-y-2">
            {actions.slice(0, 10).map((act) => (
              <div
                key={act.id}
                className="bg-[#0F181C] border border-[#19302A] rounded-lg p-3 flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2 font-mono">
                    <span className={`px-2 py-0.5 rounded border text-[10px] ${STATE_BADGES[act.state] || ''}`}>
                      {act.state}
                    </span>
                    <span className="text-white font-bold">#{act.id} {act.action_type}</span>
                    <span className="text-[#35C7B8]">{act.target_value}</span>
                  </div>
                  <div className="text-[#718279] font-mono text-[11px] flex flex-wrap gap-3">
                    <span>Session: {act.capture_session_uuid} ({act.capture_source_snapshot})</span>
                    <span className="inline-flex items-center gap-1">
                      <Clock className="w-3 h-3" /> TTL: {act.ttl_seconds}s
                    </span>
                    {act.approved_by_username && <span>Approved by: {act.approved_by_username}</span>}
                    {act.expires_at && <span>Expires: {new Date(act.expires_at).toLocaleString()}</span>}
                  </div>
                </div>
                {isAdmin && (
                  <div className="flex flex-wrap items-center gap-2">
                    {act.state === 'PENDING_APPROVAL' && (
                      <>
                        <button
                          type="button"
                          onClick={() => { setModalAction({ type: 'approve', action: act }); setModalReason(''); setModalTtl(act.ttl_seconds || 300); }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-mono bg-[#19E6A0]/15 border border-[#19E6A0]/40 text-[#19E6A0] cursor-pointer"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" /> Approve
                        </button>
                        <button
                          type="button"
                          onClick={() => { setModalAction({ type: 'reject', action: act }); setModalReason(''); }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-mono bg-[#FF5D68]/15 border border-[#FF5D68]/40 text-[#FF5D68] cursor-pointer"
                        >
                          <XCircle className="w-3.5 h-3.5" /> Reject
                        </button>
                      </>
                    )}
                    {act.state === 'APPROVED' && (
                      <button
                        type="button"
                        onClick={() => { setModalAction({ type: 'execute', action: act }); setModalReason('Confirmed lab simulation execution'); }}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-mono bg-[#35C7B8]/15 border border-[#35C7B8]/40 text-[#35C7B8] cursor-pointer"
                      >
                        <Play className="w-3.5 h-3.5" /> Execute Lab Simulation
                      </button>
                    )}
                    {(act.state === 'SIMULATED' || act.state === 'APPROVED') && (
                      <button
                        type="button"
                        onClick={() => { setModalAction({ type: 'rollback', action: act }); setModalReason(''); }}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-mono bg-[#F5B942]/15 border border-[#F5B942]/40 text-[#F5B942] cursor-pointer"
                      >
                        <RotateCcw className="w-3.5 h-3.5" /> Rollback
                      </button>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Lab Simulation Results Viewer */}
      {selectedSessionId && (
        <div className="pt-2 space-y-2">
          <div className="flex items-center justify-between">
            <h4 className="text-xs font-mono uppercase tracking-wider text-[#718279]">
              Lab Simulation Outcomes (Session: {selectedSessionId})
            </h4>
            <button
              type="button"
              onClick={() => loadSessionSimulations(selectedSessionId)}
              className="text-[11px] font-mono text-[#35C7B8] hover:underline cursor-pointer"
            >
              Load Simulation Events
            </button>
          </div>
          {simEvents.length > 0 && (
            <div className="bg-[#0F181C] border border-[#19302A] rounded-lg p-3 space-y-1 text-[11px] font-mono">
              {simEvents.slice(0, 10).map((ev) => (
                <div key={ev.id} className="flex items-center justify-between text-[#B8C4BE]">
                  <span>{ev.simulated_outcome} ({ev.action_type})</span>
                  <span>{ev.source_ip || ev.flow_uuid || ev.event_ref}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Confirmation Modal */}
      {modalAction && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="bg-[#0F181C] border border-[#243B34] rounded-xl p-5 max-w-md w-full space-y-4">
            <h4 className="text-sm font-bold text-white font-mono uppercase">
              Confirm {modalAction.type} — Action #{modalAction.action.id}
            </h4>
            <p className="text-xs text-[#F5B942] font-mono">
              SIMULATED RESPONSE — NO REAL NETWORK BLOCKING
            </p>
            {modalAction.type === 'approve' && (
              <div>
                <label className="block text-xs font-mono text-[#718279] mb-1">
                  TTL (60–900 seconds)
                </label>
                <input
                  type="number"
                  min={60}
                  max={900}
                  value={modalTtl}
                  onChange={(e) => setModalTtl(e.target.value)}
                  className="w-full bg-[#090F12] border border-[#243B34] rounded px-3 py-1.5 text-xs text-white font-mono"
                />
              </div>
            )}
            {modalAction.type !== 'execute' && (
              <div>
                <label className="block text-xs font-mono text-[#718279] mb-1">
                  Reason / Justification (required)
                </label>
                <textarea
                  rows={3}
                  value={modalReason}
                  onChange={(e) => setModalReason(e.target.value)}
                  placeholder="Provide audit justification..."
                  className="w-full bg-[#090F12] border border-[#243B34] rounded px-3 py-2 text-xs text-white font-mono"
                />
              </div>
            )}
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setModalAction(null)}
                className="px-3 py-1.5 rounded text-xs font-mono bg-[#121D21] text-[#B8C4BE] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={busyId === `act-${modalAction.action.id}`}
                onClick={submitModal}
                className="px-3 py-1.5 rounded text-xs font-mono bg-[#19E6A0] text-[#06110E] font-bold cursor-pointer"
              >
                Confirm {modalAction.type}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
