import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Inbox,
  UserCheck,
  Activity,
  Layers,
  Search,
  RefreshCw,
  Clock,
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  ShieldAlert,
  ChevronLeft,
  ChevronRight,
  Network,
  X,
} from 'lucide-react';
import { alertService, correlationService } from '../../services/otherServices';
import { useAuth } from '../../context/AuthContext';
import { SeverityBadge, StatusBadge } from '../../components/common/Badges';

const TABS = [
  { id: 'unassigned', label: 'Unassigned Queue', icon: Inbox },
  { id: 'me', label: 'Assigned to Me', icon: UserCheck },
  { id: 'investigating', label: 'In Triage', icon: Activity },
  { id: 'all', label: 'All Alerts', icon: Layers },
  { id: 'resolved', label: 'Resolved / Closed', icon: CheckCircle2 },
];

export default function InvestigationQueue() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const initialTab = searchParams.get('tab') || 'unassigned';
  const [activeTab, setActiveTab] = useState(initialTab);

  const [alerts, setAlerts] = useState([]);
  const [totalCount, setTotalCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState(null); // { type: 'success' | 'conflict' | 'error', message: '' }
  const [claimingId, setClaimingId] = useState(null);
  const [evidenceModal, setEvidenceModal] = useState(null);

  const handleViewCorrelation = async (alert) => {
    if (!alert.detection_record) {
      setEvidenceModal({
        loading: false,
        data: null,
        error: 'Temporal correlation evidence is unavailable because this alert has no linked batch DetectionRecord.',
        alert,
      });
      return;
    }
    setEvidenceModal({ loading: true, data: null, error: '', alert });
    try {
      const data = await correlationService.getEvidence(alert.detection_record);
      setEvidenceModal({ loading: false, data, error: '', alert });
    } catch (err) {
      setEvidenceModal({
        loading: false,
        data: null,
        error: err.response?.data?.error || 'Temporal correlation evidence unavailable for this record.',
        alert,
      });
    }
  };

  // Filters & Pagination
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [page, setPage] = useState(1);
  const pageSize = 15;

  const fetchQueue = useCallback(async () => {
    setError('');
    const params = {
      page,
      page_size: pageSize,
    };

    if (search.trim()) params.search = search.trim();
    if (severityFilter) params.severity = severityFilter;

    // Apply Tab logic
    if (activeTab === 'unassigned') {
      params.assigned_to = 'unassigned';
    } else if (activeTab === 'me') {
      params.assigned_to = 'me';
    } else if (activeTab === 'investigating') {
      params.status = 'investigating';
    } else if (activeTab === 'resolved') {
      params.status = 'resolved';
    }

    try {
      const data = await alertService.list(params);
      const list = data.results || data || [];
      setAlerts(list);
      setTotalCount(data.count !== undefined ? data.count : list.length);
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load investigation queue.');
      setAlerts([]);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [activeTab, search, severityFilter, page]);

  useEffect(() => {
    fetchQueue();
  }, [fetchQueue]);

  const handleTabChange = (tabId) => {
    setActiveTab(tabId);
    setPage(1);
    setSearchParams({ tab: tabId });
    setFeedback(null);
  };

  const handleRefresh = () => {
    setRefreshing(true);
    fetchQueue();
  };

  const handleClaim = async (alert) => {
    setClaimingId(alert.id);
    setFeedback(null);
    try {
      const res = await alertService.claim(alert.id);
      setFeedback({
        type: 'success',
        message: `Alert #${alert.id} claimed successfully and assigned to your investigation queue.`,
      });
      fetchQueue();
    } catch (err) {
      if (err.response?.status === 409) {
        const claimedBy = err.response.data?.assigned_to || 'another analyst';
        setFeedback({
          type: 'conflict',
          message: `Conflict: Alert #${alert.id} has already been claimed by ${claimedBy}. Queue updated.`,
        });
        fetchQueue();
      } else {
        setFeedback({
          type: 'error',
          message: err.response?.data?.detail || `Failed to claim alert #${alert.id}.`,
        });
      }
    } finally {
      setClaimingId(null);
    }
  };

  const totalPages = Math.ceil(totalCount / pageSize) || 1;

  return (
    <div className="space-y-5">
      {/* Header Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2 border-b border-[#1E2E28]">
        <div>
          <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            <span>Investigation Queue</span>
            <span className="px-2 py-0.5 rounded-full bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0] text-xs font-mono font-medium">
              {totalCount} Total
            </span>
          </h1>
          <p className="text-xs text-[#718279] mt-0.5">
            Operational alert routing, claim concurrency management, and active triage dispatch.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleRefresh}
            disabled={refreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#141E19] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs text-[#A4B8AC] hover:text-white transition-all disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw size={12} className={refreshing ? 'animate-spin text-[#19E6A0]' : ''} />
            <span>Refresh Queue</span>
          </button>
        </div>
      </div>

      {/* Feedback Alert Banners */}
      {feedback && (
        <div
          className={`p-3.5 rounded-xl border text-xs flex items-center justify-between ${
            feedback.type === 'success'
              ? 'bg-[#19E6A0]/10 border-[#19E6A0]/30 text-[#19E6A0]'
              : feedback.type === 'conflict'
              ? 'bg-[#F5B942]/10 border-[#F5B942]/30 text-[#F5B942]'
              : 'bg-[#FF5D68]/10 border-[#FF5D68]/30 text-[#FF5D68]'
          }`}
        >
          <div className="flex items-center gap-2">
            {feedback.type === 'success' ? (
              <CheckCircle2 size={16} />
            ) : (
              <AlertTriangle size={16} />
            )}
            <span>{feedback.message}</span>
          </div>
          <button
            onClick={() => setFeedback(null)}
            className="text-[11px] underline opacity-80 hover:opacity-100 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {error && (
        <div className="p-3 rounded-lg bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-xs text-[#FF5D68] flex items-center gap-2">
          <AlertTriangle size={14} />
          <span>{error}</span>
        </div>
      )}

      {/* Tabs Row */}
      <div className="flex items-center gap-2 overflow-x-auto pb-1 border-b border-[#1E2E28]">
        {TABS.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => handleTabChange(tab.id)}
              className={`flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer whitespace-nowrap ${
                isActive
                  ? 'bg-[#19E6A0]/10 text-[#19E6A0] border border-[#19E6A0]/30 shadow-[0_0_10px_rgba(25,230,160,0.15)] font-semibold'
                  : 'text-[#718279] hover:text-[#A4B8AC] hover:bg-[#141E19] border border-transparent'
              }`}
            >
              <Icon size={14} className={isActive ? 'text-[#19E6A0]' : 'text-[#718279]'} />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Filter and Search Controls */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
        {/* Search */}
        <div className="relative flex-1 max-w-md">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#718279]" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search by threat classification, vector..."
            className="w-full h-9 pl-9 pr-3 rounded-lg bg-[#0A100D] border border-[#1E2E28] focus:border-[#19E6A0]/50 text-xs text-white placeholder-[#718279] focus:outline-none transition-colors"
          />
        </div>

        {/* Severity Filter */}
        <div className="flex items-center gap-2">
          <label className="text-[11px] font-mono text-[#718279] uppercase">Severity:</label>
          <select
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value);
              setPage(1);
            }}
            className="h-9 px-3 rounded-lg bg-[#0A100D] border border-[#1E2E28] text-xs text-white focus:outline-none focus:border-[#19E6A0]/50"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="warning">Warning</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>

      {/* Queue Table */}
      <div className="rounded-xl bg-[#0A100D] border border-[#1E2E28] overflow-hidden">
        {loading ? (
          <div className="py-16 text-center text-xs text-[#718279]">
            <div className="inline-block w-5 h-5 border-2 border-[#19E6A0] border-t-transparent rounded-full animate-spin mb-2" />
            <div>Synchronizing investigation queue...</div>
          </div>
        ) : error ? (
          <div className="py-16 text-center text-xs text-[#FF5D68] space-y-2">
            <div className="text-sm font-semibold">Failed to Load Investigation Queue</div>
            <div className="text-[#A4B8AC]">{error}</div>
            <button
              onClick={handleRefresh}
              className="mt-2 px-3 py-1.5 rounded-lg bg-[#141E19] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs text-white cursor-pointer"
            >
              Retry
            </button>
          </div>
        ) : alerts.length === 0 ? (
          <div className="py-16 text-center text-xs text-[#718279] space-y-1">
            <div className="text-sm font-semibold text-white">
              {activeTab === 'unassigned' && !search && !severityFilter
                ? 'No Unassigned Alerts Remaining'
                : 'No Alerts In This Queue'}
            </div>
            <div>
              {activeTab === 'unassigned' && !search && !severityFilter
                ? 'All active alerts are currently claimed or assigned. Check "Assigned to Me" or "All Alerts".'
                : 'No matching security alerts found for the selected queue criteria.'}
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="bg-[#0E1512] border-b border-[#1E2E28] text-[11px] font-mono text-[#718279] uppercase">
                  <th className="py-3 px-4 font-normal">Alert ID</th>
                  <th className="py-3 px-3 font-normal">Prediction / Threat</th>
                  <th className="py-3 px-3 font-normal">Severity</th>
                  <th className="py-3 px-3 font-normal">Source IP</th>
                  <th className="py-3 px-3 font-normal">Status</th>
                  <th className="py-3 px-3 font-normal">Assigned Analyst</th>
                  <th className="py-3 px-3 font-normal">Created (UTC)</th>
                  <th className="py-3 px-4 font-normal text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#141E19]">
                {alerts.map((alert) => {
                  const isUnassigned = !alert.assigned_to;
                  const isClaiming = claimingId === alert.id;
                  const isAssignedToMe = alert.assigned_to_user?.username === user?.username;

                  return (
                    <tr
                      key={alert.id}
                      className="hover:bg-[#141E19]/70 transition-colors group"
                    >
                      <td className="py-3 px-4 font-mono font-medium text-[#19E6A0]">
                        #{alert.id}
                      </td>
                      <td className="py-3 px-3 text-white font-medium max-w-[200px] truncate">
                        {alert.prediction || 'Unknown Classification'}
                      </td>
                      <td className="py-3 px-3">
                        <SeverityBadge severity={alert.severity} />
                      </td>
                      <td className="py-3 px-3 font-mono text-[#A4B8AC] text-[11px]">
                        {alert.source_ip || '—'}
                      </td>
                      <td className="py-3 px-3">
                        <StatusBadge status={alert.status} />
                      </td>
                      <td className="py-3 px-3 font-mono text-[11px]">
                        {alert.assigned_to_user?.username ? (
                          <span className={isAssignedToMe ? 'text-[#19E6A0] font-semibold' : 'text-[#35C7B8]'}>
                            @{alert.assigned_to_user.username} {isAssignedToMe && '(You)'}
                          </span>
                        ) : (
                          <span className="text-[#718279] italic">Unassigned</span>
                        )}
                      </td>
                      <td className="py-3 px-3 font-mono text-[11px] text-[#718279]">
                        {alert.created_at ? new Date(alert.created_at).toLocaleString() : '—'}
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="flex items-center justify-end gap-1.5">
                          {isUnassigned && (
                            <button
                              onClick={() => handleClaim(alert)}
                              disabled={isClaiming}
                              className="px-2.5 py-1 rounded bg-[#19E6A0]/10 hover:bg-[#19E6A0]/25 text-[#19E6A0] border border-[#19E6A0]/30 text-[11px] font-medium transition-all cursor-pointer flex items-center gap-1 disabled:opacity-50"
                              title="Claim this alert for investigation"
                            >
                              <UserCheck size={11} />
                              <span>{isClaiming ? 'Claiming…' : 'Claim'}</span>
                            </button>
                          )}
                          <button
                            onClick={() => handleViewCorrelation(alert)}
                            className="px-2 py-1 rounded bg-[#101714] hover:bg-[#19E6A0]/15 text-[#A4B8AC] hover:text-[#19E6A0] text-[11px] font-mono transition-all cursor-pointer border border-[#1E2E28] flex items-center gap-1"
                            title="Inspect temporal correlation evidence"
                          >
                            <Network size={11} />
                            <span>Correlation</span>
                          </button>
                          <button
                            onClick={() => navigate(`/investigator/alerts?selected=${alert.id}`)}
                            className="px-2.5 py-1 rounded bg-[#141E19] hover:bg-[#35C7B8]/20 text-[#35C7B8] hover:text-[#19E6A0] text-[11px] font-medium transition-all cursor-pointer border border-[#1E2E28] flex items-center gap-1"
                            title="Inspect full details and history in Triage console"
                          >
                            <ExternalLink size={11} />
                            <span>Triage</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Bar */}
        {totalPages > 1 && (
          <div className="px-4 py-3 bg-[#0E1512] border-t border-[#1E2E28] flex items-center justify-between text-xs text-[#718279]">
            <span>
              Page <strong className="text-white font-mono">{page}</strong> of{' '}
              <strong className="text-white font-mono">{totalPages}</strong> ({totalCount} alerts)
            </span>
            <div className="flex items-center gap-1.5">
              <button
                onClick={() => setPage((p) => Math.max(p - 1, 1))}
                disabled={page <= 1}
                className="p-1 rounded bg-[#141E19] border border-[#1E2E28] disabled:opacity-40 text-[#A4B8AC] hover:text-white cursor-pointer"
              >
                <ChevronLeft size={14} />
              </button>
              <button
                onClick={() => setPage((p) => Math.min(p + 1, totalPages))}
                disabled={page >= totalPages}
                className="p-1 rounded bg-[#141E19] border border-[#1E2E28] disabled:opacity-40 text-[#A4B8AC] hover:text-white cursor-pointer"
              >
                <ChevronRight size={14} />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Correlation Evidence Modal */}
      {evidenceModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-xs p-4">
          <div className="w-full max-w-lg rounded-2xl bg-[#0E1512] border border-[#1E2E28] p-5 shadow-2xl space-y-4 text-xs font-sans">
            <div className="flex items-center justify-between pb-3 border-b border-[#1E2E28]">
              <div className="flex items-center gap-2">
                <Network size={16} className="text-[#19E6A0]" />
                <h3 className="text-sm font-semibold text-white">Temporal Threat Correlation Evidence</h3>
              </div>
              <button
                onClick={() => setEvidenceModal(null)}
                className="p-1 rounded-lg text-[#718279] hover:text-white hover:bg-[#141E19] transition-colors cursor-pointer"
              >
                <X size={15} />
              </button>
            </div>

            {evidenceModal.loading && (
              <div className="py-8 flex flex-col items-center justify-center gap-2 text-[#718279]">
                <RefreshCw size={18} className="animate-spin text-[#19E6A0]" />
                <span className="text-xs">Evaluating temporal sliding window...</span>
              </div>
            )}

            {evidenceModal.error && (
              <div className="p-3 rounded-xl bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-xs text-[#FF5D68] flex items-center gap-2">
                <AlertTriangle size={15} />
                <span>{evidenceModal.error}</span>
              </div>
            )}

            {evidenceModal.data && (
              <div className="space-y-3 font-mono text-[11px]">
                <div className="grid grid-cols-2 gap-2">
                  <div className="p-2.5 rounded-lg bg-[#111A16] border border-[#1E2E28]">
                    <span className="text-[#718279] text-[10px] uppercase block mb-0.5">Original ML Output</span>
                    <span className="text-white font-semibold">{evidenceModal.data.original_prediction}</span>
                    {evidenceModal.data.confidence && (
                      <span className="text-[#A4B8AC] text-[10px] block mt-0.5">
                        Probability: {(evidenceModal.data.confidence * 100).toFixed(1)}%
                      </span>
                    )}
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#111A16] border border-[#1E2E28]">
                    <span className="text-[#718279] text-[10px] uppercase block mb-0.5">Correlation Decision</span>
                    <span
                      className={`font-semibold px-2 py-0.5 rounded text-[10px] inline-block ${
                        evidenceModal.data.decision === 'ESCALATED'
                          ? 'bg-[#FF5D68]/15 text-[#FF5D68] border border-[#FF5D68]/30'
                          : evidenceModal.data.decision === 'SUPPRESSED'
                          ? 'bg-[#35C7B8]/15 text-[#35C7B8] border border-[#35C7B8]/30'
                          : 'bg-[#19E6A0]/15 text-[#19E6A0] border border-[#19E6A0]/30'
                      }`}
                    >
                      {evidenceModal.data.decision}
                    </span>
                    <span className="text-[#718279] text-[10px] block mt-0.5 uppercase">
                      Mode: {evidenceModal.data.mode}
                    </span>
                  </div>
                </div>

                {/* Provenance and Persistence Scoping Strip */}
                <div className="p-2.5 rounded-lg bg-[#111A16] border border-[#1E2E28] grid grid-cols-2 gap-2 text-[10px]">
                  <div>
                    <span className="text-[#718279] block mb-0.5 uppercase">Telemetry Source:</span>
                    <span
                      className={`font-bold px-1.5 py-0.5 rounded text-[9px] inline-block uppercase ${
                        evidenceModal.data.evidence_source === 'live_packet_capture'
                          ? 'bg-[#19E6A0]/20 text-[#19E6A0] border border-[#19E6A0]/40'
                          : evidenceModal.data.evidence_source === 'synthetic_lab_injection'
                          ? 'bg-[#F2A93B]/20 text-[#F2A93B] border border-[#F2A93B]/40'
                          : evidenceModal.data.evidence_source === 'flow_replay'
                          ? 'bg-[#35C7B8]/20 text-[#35C7B8] border border-[#35C7B8]/40'
                          : 'bg-[#718279]/20 text-[#A4B8AC]'
                      }`}
                    >
                      {evidenceModal.data.evidence_source === 'synthetic_lab_injection'
                        ? 'Mode A: In-Process Injection'
                        : evidenceModal.data.evidence_source === 'flow_replay'
                        ? 'Mode B: Offline PCAP Replay'
                        : evidenceModal.data.evidence_source === 'live_packet_capture'
                        ? 'Mode C: Native Live Capture'
                        : evidenceModal.data.evidence_source || 'unverified_telemetry'}
                    </span>
                  </div>
                  <div>
                    <span className="text-[#718279] block mb-0.5 uppercase">Provenance Status:</span>
                    <span
                      className={`font-bold uppercase px-1.5 py-0.5 rounded text-[9px] inline-block ${
                        evidenceModal.data.provenance_status === 'verified'
                          ? 'bg-[#19E6A0]/20 text-[#19E6A0]'
                          : evidenceModal.data.provenance_status === 'provisional'
                          ? 'bg-[#F2A93B]/20 text-[#F2A93B]'
                          : 'bg-[#718279]/20 text-[#A4B8AC]'
                      }`}
                    >
                      {evidenceModal.data.provenance_status || 'unverified'}
                    </span>
                  </div>
                  <div>
                    <span className="text-[#718279] block mb-0.5 uppercase">Evidence Persistence:</span>
                    <span className="text-white">
                      {evidenceModal.data.persistence_status === 'persisted_in_database' ? '✓ Persisted in DB' : 'In-Memory State'}
                    </span>
                  </div>
                  <div>
                    <span className="text-[#718279] block mb-0.5 uppercase">Sensor / Tenant:</span>
                    <span className="text-[#A4B8AC] truncate block" title={`${evidenceModal.data.sensor_id || 'default'} / ${evidenceModal.data.tenant_id || 'default'}`}>
                      {evidenceModal.data.sensor_id || 'sensor-default'} ({evidenceModal.data.tenant_id || 'tenant-default'})
                    </span>
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-[#070D0B] border border-[#1E2E28] space-y-1.5">
                  <div className="flex justify-between">
                    <span className="text-[#718279]">Distinct Flows in Window:</span>
                    <span className="text-white font-bold">{evidenceModal.data.flow_count} flow(s)</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#718279]">Time Window (W):</span>
                    <span className="text-[#35C7B8]">{evidenceModal.data.window_seconds}s</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#718279]">Rule Policy:</span>
                    <span className="text-[#19E6A0]">{evidenceModal.data.rule_version}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#718279]">Correlation Key:</span>
                    <span className="text-[#A4B8AC] truncate max-w-[200px]" title={evidenceModal.data.correlation_key}>
                      {evidenceModal.data.correlation_key}
                    </span>
                  </div>
                  {evidenceModal.data.evaluated_at && (
                    <div className="flex justify-between">
                      <span className="text-[#718279]">Evaluated At:</span>
                      <span className="text-[#A4B8AC] text-[10px]">{evidenceModal.data.evaluated_at}</span>
                    </div>
                  )}
                </div>

                <div className="p-2.5 rounded-lg bg-[#141E19]/40 border border-[#1E2E28] text-[#A4B8AC] leading-relaxed">
                  <strong className="text-white block mb-1">Reason:</strong>
                  {evidenceModal.data.reason}
                </div>

                {evidenceModal.data.related_detection_ids?.length > 0 && (
                  <div className="text-[10px] text-[#718279]">
                    Related Detection IDs: {evidenceModal.data.related_detection_ids.slice(0, 10).join(', ')}
                    {evidenceModal.data.related_detection_ids.length > 10 && ' ...'}
                  </div>
                )}
              </div>
            )}

            <div className="pt-2 border-t border-[#1E2E28] flex justify-end">
              <button
                onClick={() => setEvidenceModal(null)}
                className="px-4 py-1.5 rounded-lg bg-[#141E19] hover:bg-[#1E2E28] text-white text-xs font-mono transition-colors cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
