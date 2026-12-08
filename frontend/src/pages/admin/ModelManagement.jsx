import React, { useState, useEffect } from 'react';
import {
  Cpu,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  RotateCcw,
  FileCheck,
  ShieldCheck,
  XCircle,
  Play,
  History,
} from 'lucide-react';
import { adminService } from '../../services/adminService';
import { modelService } from '../../services/otherServices';

export default function ModelManagement() {
  const [models, setModels] = useState([]);
  const [benchmark, setBenchmark] = useState(null);
  const [activeDeployment, setActiveDeployment] = useState(null);
  const [history, setHistory] = useState([]);
  const [datasets, setDatasets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [actionMsg, setActionMsg] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  // Retrain modal
  const [selectedModel, setSelectedModel] = useState(null);
  const [selectedDatasetId, setSelectedDatasetId] = useState('');
  const [retraining, setRetraining] = useState(false);
  const [retrainSuccess, setRetrainSuccess] = useState('');

  // Governance action modal (approve | reject | activate | rollback)
  const [govAction, setGovAction] = useState(null);
  const [govReason, setGovReason] = useState('');
  const [govOverride, setGovOverride] = useState('');
  const [govSubmitting, setGovSubmitting] = useState(false);

  const fetchModelData = async () => {
    setLoading(true);
    setError('');
    try {
      const [govRes, depRes, histRes, datasetRes, benchRes] = await Promise.all([
        adminService.getGovernanceModels(),
        adminService.getActiveDeployment().catch(() => null),
        adminService.getDeploymentHistory().catch(() => ({ history: [] })),
        adminService.getDatasets({ status: 'ready' }),
        modelService.benchmarkStatus().catch(() => null),
      ]);
      setModels(govRes?.models || []);
      setActiveDeployment(depRes);
      setHistory(histRes?.history || []);
      setDatasets(Array.isArray(datasetRes) ? datasetRes : datasetRes.results || []);
      setBenchmark(benchRes);
    } catch (err) {
      setError(err.response?.data?.error || err.response?.data?.detail || 'Failed to load machine learning governance registry.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchModelData();
  }, []);

  const handleRetrainSubmit = async (e) => {
    e.preventDefault();
    if (!selectedModel) return;
    setRetraining(true);
    setRetrainSuccess('');
    try {
      await adminService.retrainModel(selectedModel.id, {
        dataset_id: selectedDatasetId ? parseInt(selectedDatasetId, 10) : undefined,
        model_name: selectedModel.model_name || 'random_forest',
      });
      setRetrainSuccess(`Candidate trained and evaluated for ${selectedModel.model_name_display || 'Model'}. Explicit approval and activation are still required.`);
      fetchModelData();
      setTimeout(() => {
        setSelectedModel(null);
        setRetrainSuccess('');
      }, 2500);
    } catch (err) {
      setError(err.response?.data?.error || 'Failed to trigger model retraining.');
    } finally {
      setRetraining(false);
    }
  };

  const handleVerify = async (model) => {
    setError('');
    setActionMsg('');
    try {
      const res = await adminService.verifyGovernanceModel(model.id);
      setActionMsg(
        `Artifact ${model.model_version} SHA-256 verified (${res.sha256?.slice(0, 12)}…). Live compatible: ${res.compatibility?.compatible ? 'Yes' : 'No'}.`
      );
      fetchModelData();
    } catch (err) {
      setError(err.response?.data?.error || 'Artifact verification failed.');
    }
  };

  const handleGovSubmit = async (e) => {
    e.preventDefault();
    if (!govAction) return;
    setGovSubmitting(true);
    setError('');
    setActionMsg('');
    try {
      const { type, model, historyId, toPinnedBaseline } = govAction;
      if (type === 'approve') {
        await adminService.approveGovernanceModel(model.id, {
          justification: govReason,
          override_justification: govOverride,
        });
        setActionMsg(`Candidate ${model.model_version} approved. Explicit activation is still required.`);
      } else if (type === 'reject') {
        await adminService.rejectGovernanceModel(model.id, { reason: govReason });
        setActionMsg(`Candidate ${model.model_version} rejected.`);
      } else if (type === 'activate') {
        await adminService.activateGovernanceModel(model.id, { reason: govReason });
        setActionMsg(`Model ${model.model_version} activated for live detection.`);
      } else if (type === 'rollback') {
        await adminService.rollbackDeployment({
          reason: govReason,
          history_id: historyId ?? undefined,
          to_pinned_baseline: Boolean(toPinnedBaseline),
        });
        setActionMsg('Deployment rolled back and verified.');
      }
      setGovAction(null);
      setGovReason('');
      setGovOverride('');
      await fetchModelData();
    } catch (err) {
      setError(err.response?.data?.error || 'Governance action failed.');
    } finally {
      setGovSubmitting(false);
    }
  };

  const getStatusBadge = (m) => {
    if (!m.artifact_available) return { text: 'ARTIFACT UNAVAILABLE', cls: 'bg-[#FF5A5A]/10 border-[#FF5A5A]/30 text-[#FF5A5A]' };
    if (!m.artifact_verified) return { text: 'INTEGRITY VERIFICATION FAILED', cls: 'bg-[#FF5A5A]/10 border-[#FF5A5A]/30 text-[#FF5A5A]' };
    if (m.is_active_deployment) return { text: 'ACTIVE DEPLOYMENT', cls: 'bg-[#19E6A0]/15 border-[#19E6A0]/40 text-[#19E6A0]' };
    if (m.lifecycle_state === 'APPROVED') return { text: 'APPROVED (NOT ACTIVE)', cls: 'bg-[#35C7B8]/15 border-[#35C7B8]/40 text-[#35C7B8]' };
    if (m.lifecycle_state === 'REJECTED') return { text: 'REJECTED', cls: 'bg-[#FF5A5A]/10 border-[#FF5A5A]/30 text-[#FF5A5A]' };
    if (m.lifecycle_state === 'RETIRED') return { text: 'RETIRED', cls: 'bg-[#718279]/15 border-[#718279]/30 text-[#A4B8AC]' };
    if (!m.evaluation_available) return { text: 'EVALUATION INCOMPLETE', cls: 'bg-[#F5B942]/10 border-[#F5B942]/30 text-[#F5B942]' };
    if (!m.compatible_with_live_target) return { text: 'SCHEMA INCOMPATIBLE', cls: 'bg-[#F5B942]/10 border-[#F5B942]/30 text-[#F5B942]' };
    return { text: m.lifecycle_state || 'EVALUATED', cls: 'bg-[#F5B942]/10 border-[#F5B942]/30 text-[#F5B942]' };
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1E2E28]">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white tracking-tight font-display">
            Machine Learning Model Governance & Registry
          </h1>
          <p className="text-xs text-[#A4B8AC] mt-1">
            Governed model versioning, SHA-256 verification, approval gates, transactional activation, and rollback.
          </p>
        </div>

        <button
          onClick={() => {
            setRefreshing(true);
            fetchModelData();
          }}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-[#A4B8AC] hover:text-white transition-all cursor-pointer"
        >
          <RefreshCw size={13} className={refreshing ? 'animate-spin text-[#19E6A0]' : ''} />
          <span>Refresh Registry</span>
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-[#FF5A5A]/10 border border-[#FF5A5A]/30 text-xs text-[#FF5A5A] font-mono flex items-center gap-2">
          <AlertTriangle size={14} />
          <span>{error}</span>
        </div>
      )}
      {actionMsg && (
        <div className="p-3 rounded-lg bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-xs text-[#19E6A0] font-mono flex items-center gap-2">
          <CheckCircle2 size={14} />
          <span>{actionMsg}</span>
        </div>
      )}

      {/* Authoritative Active Deployment Card */}
      <div className="p-5 rounded-xl bg-[#0E1512] border border-[#19E6A0]/30">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[#1E2E28]">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0]">
              <FileCheck size={18} />
            </div>
            <div>
              <h3 className="text-sm font-bold text-white font-display">
                Authoritative Live Deployment — {activeDeployment?.model_version || benchmark?.model_version || 'v2_validated'}
              </h3>
              <span className="text-[11px] font-mono text-[#718279]">
                Target: {activeDeployment?.target_key || 'live_cicids2017_8feat'} · SHA-256: {(activeDeployment?.artifact_sha256 || benchmark?.sha256 || '').slice(0, 16)}…
              </span>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0] font-bold">
              {activeDeployment?.is_pinned_baseline !== false ? 'PINNED BASELINE · ACTIVE' : 'GOVERNED DEPLOYMENT · ACTIVE'}
            </span>
            {activeDeployment && !activeDeployment.is_pinned_baseline && (
              <button
                onClick={() => {
                  setGovAction({ type: 'rollback', toPinnedBaseline: true });
                  setGovReason('');
                }}
                className="px-2.5 py-1 rounded text-[10px] font-mono bg-[#F5B942]/15 border border-[#F5B942]/40 text-[#F5B942] hover:bg-[#F5B942]/25 cursor-pointer"
              >
                Rollback to Pinned Baseline
              </button>
            )}
          </div>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 pt-3 text-xs font-mono">
          <div className="min-w-0">
            <span className="text-[#718279] text-[10px] block break-words">Held-Out Obs-Weighted Accuracy (validation_metrics.json)</span>
            <span className="text-[#19E6A0] font-bold">{benchmark?.accuracy != null ? `${(benchmark.accuracy * 100).toFixed(2)}%` : '—'}</span>
          </div>
          <div className="min-w-0">
            <span className="text-[#718279] text-[10px] block break-words">Held-Out Obs-Weighted F1 (validation_metrics.json)</span>
            <span className="text-white font-bold">{benchmark?.f1_score != null ? `${(benchmark.f1_score * 100).toFixed(2)}%` : '—'}</span>
          </div>
          <div className="min-w-0">
            <span className="text-[#718279] text-[10px] block">Feature Contract</span>
            <span className="text-white">{benchmark?.features?.length || 8} Canonical Features</span>
          </div>
          <div className="min-w-0">
            <span className="text-[#718279] text-[10px] block">Target Taxonomy</span>
            <span className="text-[#35C7B8] break-words">{(benchmark?.target_classes || []).join(', ')}</span>
          </div>
        </div>
      </div>

      {/* Candidate & Trained Models Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        {loading ? (
          <div className="col-span-2 py-12 text-center text-[#718279]">
            <div className="w-6 h-6 border-2 border-[#1E2E28] border-t-[#19E6A0] rounded-full animate-spin mx-auto mb-2" />
            <span className="text-xs font-mono">Loading Model Governance Registry…</span>
          </div>
        ) : models.length > 0 ? (
          models.map((m) => {
            const badge = getStatusBadge(m);
            const policy = m.governance_policy || {};
            return (
              <div
                key={m.id}
                className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/30 transition-all flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-center justify-between pb-3 border-b border-[#1E2E28]">
                    <div className="flex items-center gap-2.5">
                      <div className="p-2 rounded-lg bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0]">
                        <Cpu size={18} />
                      </div>
                      <div>
                        <h3 className="text-sm font-bold text-white font-display">
                          {m.model_name_display || m.model_name}
                        </h3>
                        <span className="text-[11px] font-mono text-[#718279]">
                          {m.model_version || '—'} · Schema: {m.dataset_schema_version || m.dataset_schema_type || '—'}
                        </span>
                      </div>
                    </div>

                    <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${badge.cls}`}>
                      {badge.text}
                    </span>
                  </div>

                  {/* Metrics Grid */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 my-3 text-center">
                    <div className="p-2 rounded-lg bg-[#070D0B] border border-[#1E2E28]">
                      <span className="text-[10px] font-mono text-[#718279] block">Accuracy</span>
                      <span className="text-xs font-mono font-bold text-white">
                        {m.evaluation_available && typeof m.accuracy === 'number' ? `${(m.accuracy * 100).toFixed(1)}%` : '—'}
                      </span>
                    </div>
                    <div className="p-2 rounded-lg bg-[#070D0B] border border-[#1E2E28]">
                      <span className="text-[10px] font-mono text-[#718279] block">Precision</span>
                      <span className="text-xs font-mono font-bold text-[#19E6A0]">
                        {m.evaluation_available && typeof m.precision === 'number' ? `${(m.precision * 100).toFixed(1)}%` : '—'}
                      </span>
                    </div>
                    <div className="p-2 rounded-lg bg-[#070D0B] border border-[#1E2E28]">
                      <span className="text-[10px] font-mono text-[#718279] block">Recall</span>
                      <span className="text-xs font-mono font-bold text-[#35C7B8]">
                        {m.evaluation_available && typeof m.recall === 'number' ? `${(m.recall * 100).toFixed(1)}%` : '—'}
                      </span>
                    </div>
                    <div className="p-2 rounded-lg bg-[#070D0B] border border-[#1E2E28]">
                      <span className="text-[10px] font-mono text-[#718279] block">F1 Score</span>
                      <span className="text-xs font-mono font-bold text-[#19E6A0]">
                        {m.evaluation_available && typeof m.f1_score === 'number' ? `${(m.f1_score * 100).toFixed(1)}%` : '—'}
                      </span>
                    </div>
                  </div>

                  <div className="text-[11px] font-mono text-[#718279] space-y-1 pb-3">
                    <div className="flex justify-between">
                      <span>SHA-256:</span>
                      <span className="text-[#A4B8AC]">{m.artifact_sha256 ? `${m.artifact_sha256.slice(0, 16)}…` : 'Missing'}</span>
                    </div>
                    <div className="flex justify-between">
                      <span>Live Compatibility:</span>
                      <span className={m.compatible_with_live_target ? 'text-[#19E6A0]' : 'text-[#F5B942]'}>
                        {m.compatible_with_live_target ? '8-FEAT LIVE COMPATIBLE' : 'OFFLINE / INCOMPATIBLE'}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span>Classes:</span>
                      <span className="text-white truncate max-w-xs">{(m.target_classes || []).join(', ') || '—'}</span>
                    </div>
                    {m.training_metadata?.converged === false && (
                      <div className="text-[#F5B942]">⚠ Convergence incomplete</div>
                    )}
                    {policy.performance_warnings?.length > 0 && (
                      <div className="text-[#F5B942]">⚠ {policy.performance_warnings[0]}</div>
                    )}
                  </div>
                </div>

                {/* Governance Actions */}
                <div className="pt-3 border-t border-[#1E2E28] flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      onClick={() => handleVerify(m)}
                      className="px-2.5 py-1 rounded bg-[#141E19] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-[11px] font-mono text-[#A4B8AC] hover:text-white cursor-pointer"
                    >
                      Verify SHA
                    </button>
                    {['CANDIDATE', 'EVALUATED'].includes(m.lifecycle_state) && policy.passed_critical && (
                      <button
                        onClick={() => {
                          setGovAction({ type: 'approve', model: m });
                          setGovReason('');
                          setGovOverride('');
                        }}
                        className="px-2.5 py-1 rounded bg-[#35C7B8]/15 border border-[#35C7B8]/40 text-[11px] font-mono text-[#35C7B8] hover:bg-[#35C7B8]/25 flex items-center gap-1 cursor-pointer"
                      >
                        <ShieldCheck size={12} /> Approve
                      </button>
                    )}
                    {m.lifecycle_state !== 'ACTIVE' && m.lifecycle_state !== 'REJECTED' && (
                      <button
                        onClick={() => {
                          setGovAction({ type: 'reject', model: m });
                          setGovReason('');
                        }}
                        className="px-2.5 py-1 rounded bg-[#FF5A5A]/10 border border-[#FF5A5A]/30 text-[11px] font-mono text-[#FF5A5A] hover:bg-[#FF5A5A]/20 flex items-center gap-1 cursor-pointer"
                      >
                        <XCircle size={12} /> Reject
                      </button>
                    )}
                    {m.lifecycle_state === 'APPROVED' && (
                      <button
                        onClick={() => {
                          setGovAction({ type: 'activate', model: m });
                          setGovReason('');
                        }}
                        className="px-2.5 py-1 rounded bg-[#19E6A0]/20 border border-[#19E6A0]/50 text-[11px] font-mono text-[#19E6A0] hover:bg-[#19E6A0]/30 flex items-center gap-1 cursor-pointer font-bold"
                      >
                        <Play size={12} /> Activate
                      </button>
                    )}
                  </div>

                  <button
                    onClick={() => {
                      setSelectedModel(m);
                      setSelectedDatasetId(datasets[0]?.id || '');
                    }}
                    className="px-2.5 py-1 rounded bg-[#141E19] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-[11px] font-mono text-white flex items-center gap-1 cursor-pointer"
                  >
                    <RotateCcw size={11} className="text-[#19E6A0]" />
                    <span>Retrain</span>
                  </button>
                </div>
              </div>
            );
          })
        ) : (
          <div className="col-span-2 py-8 text-center text-[#718279] text-xs font-mono">
            No dataset-trained candidate models in database registry yet.
          </div>
        )}
      </div>

      {/* Deployment History */}
      <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] space-y-3">
        <div className="flex items-center gap-2 text-sm font-bold text-white font-display">
          <History size={16} className="text-[#19E6A0]" />
          <span>Immutable Deployment & Governance History</span>
        </div>
        {history.length === 0 ? (
          <p className="text-xs font-mono text-[#718279]">No governance transitions recorded yet.</p>
        ) : (
          <div className="space-y-1.5 max-h-64 overflow-y-auto">
            {history.map((h) => (
              <div
                key={h.id}
                className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-lg bg-[#070D0B] border border-[#1E2E28] text-xs font-mono"
              >
                <div>
                  <span className="text-[#19E6A0] font-bold">[{h.event_type}]</span>{' '}
                  <span className="text-white">{h.model_version}</span>{' '}
                  <span className="text-[#718279]">by {h.actor_username}</span>
                  {h.reason && <span className="text-[#A4B8AC] block text-[11px]">Reason: {h.reason}</span>}
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-[10px] text-[#718279]">
                    {h.created_at ? new Date(h.created_at).toLocaleString() : ''}
                  </span>
                  {['ACTIVATED', 'ROLLBACK'].includes(h.event_type) && !h.is_active_deployment && (
                    <button
                      onClick={() => {
                        setGovAction({ type: 'rollback', historyId: h.id });
                        setGovReason('');
                      }}
                      className="px-2 py-0.5 rounded bg-[#F5B942]/15 border border-[#F5B942]/30 text-[10px] text-[#F5B942] hover:bg-[#F5B942]/25 cursor-pointer"
                    >
                      Rollback Here
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Governance Action Confirmation Modal */}
      {govAction && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm">
          <form onSubmit={handleGovSubmit} className="w-full max-w-md rounded-2xl bg-[#0E1512] border border-[#19E6A0]/40 p-6 space-y-4">
            <h3 className="text-base font-bold text-white font-display uppercase">
              Confirm {govAction.type}
            </h3>
            <p className="text-xs font-mono text-[#A4B8AC]">
              {govAction.model ? `Target Model: ${govAction.model.model_version}` : 'Target: Live Deployment Rollback'}
            </p>
            <div>
              <label className="block text-xs font-mono text-[#A4B8AC] mb-1">
                Justification / Reason {['reject', 'rollback'].includes(govAction.type) ? '(Required)' : ''}
              </label>
              <input
                type="text"
                required={['reject', 'rollback'].includes(govAction.type)}
                value={govReason}
                onChange={(e) => setGovReason(e.target.value)}
                placeholder="Enter administrative justification…"
                className="w-full bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white"
              />
            </div>
            {govAction.type === 'approve' && govAction.model?.governance_policy?.performance_warnings?.length > 0 && (
              <div>
                <label className="block text-xs font-mono text-[#F5B942] mb-1">
                  Policy Warning Override Justification (Required)
                </label>
                <input
                  type="text"
                  required
                  value={govOverride}
                  onChange={(e) => setGovOverride(e.target.value)}
                  placeholder="Explain why advisory warning is overridden…"
                  className="w-full bg-[#141E19] border border-[#F5B942]/40 rounded-lg px-3 py-2 text-xs font-mono text-white"
                />
              </div>
            )}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setGovAction(null)}
                className="px-3 py-1.5 bg-[#141E19] text-xs font-mono text-[#A4B8AC] rounded-lg"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={govSubmitting}
                className="px-4 py-1.5 bg-[#19E6A0] text-[#070D0B] font-bold text-xs font-mono rounded-lg disabled:opacity-50"
              >
                {govSubmitting ? 'Processing…' : 'Confirm'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Retrain Modal */}
      {selectedModel && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-2xl bg-[#0E1512] border border-[#19E6A0]/40 p-6 shadow-2xl">
            <div className="flex items-center justify-between pb-4 border-b border-[#1E2E28]">
              <div className="flex items-center gap-2">
                <RotateCcw className="w-5 h-5 text-[#19E6A0]" />
                <h3 className="text-base font-bold text-white font-display">Trigger Model Retraining</h3>
              </div>
              <button onClick={() => setSelectedModel(null)} className="text-[#718279] hover:text-white">✕</button>
            </div>

            {retrainSuccess ? (
              <div className="py-6 text-center space-y-2">
                <CheckCircle2 size={36} className="text-[#19E6A0] mx-auto" />
                <h4 className="text-sm font-bold text-white">Candidate Trained</h4>
                <p className="text-xs text-[#A4B8AC]">{retrainSuccess}</p>
              </div>
            ) : (
              <form onSubmit={handleRetrainSubmit} className="py-4 space-y-4">
                <div className="text-xs font-mono text-[#A4B8AC]">
                  Target Model: <span className="text-white font-bold">{selectedModel.model_name_display || selectedModel.model_name}</span>
                </div>
                <div>
                  <label className="block text-xs font-mono text-[#A4B8AC] mb-1.5">Training Corpus Dataset</label>
                  <select
                    value={selectedDatasetId}
                    onChange={(e) => setSelectedDatasetId(e.target.value)}
                    className="w-full bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white"
                  >
                    <option value="">Default Baseline Dataset</option>
                    {datasets.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.name} ({d.rows?.toLocaleString()} rows)
                      </option>
                    ))}
                  </select>
                </div>
                <div className="flex justify-end gap-3 pt-2">
                  <button
                    type="button"
                    onClick={() => setSelectedModel(null)}
                    className="px-3 py-1.5 bg-[#141E19] text-xs font-mono text-[#A4B8AC] rounded-lg"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={retraining}
                    className="px-4 py-1.5 bg-[#19E6A0] text-[#070D0B] font-bold text-xs rounded-lg disabled:opacity-50"
                  >
                    {retraining ? 'Training…' : 'Train Candidate'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
