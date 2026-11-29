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
} from 'lucide-react';
import { alertService } from '../../services/otherServices';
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
        ) : alerts.length === 0 ? (
          <div className="py-16 text-center text-xs text-[#718279] space-y-1">
            <div className="text-sm font-semibold text-white">No Alerts In This Queue</div>
            <div>No matching security alerts found for the selected queue criteria.</div>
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
    </div>
  );
}
