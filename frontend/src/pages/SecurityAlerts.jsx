import React, { useState, useEffect, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Bell, Search, ChevronLeft, ChevronRight, Shield,
  AlertTriangle, ArrowUpRight, CheckCircle, RefreshCw, X,
  User, UserCheck, UserX, FileText, History, Clock,
  AlertOctagon, Check, ShieldAlert
} from 'lucide-react';
import { LoadingState, EmptyState, ErrorState } from '../components/common/States';
import { SeverityBadge, PredictionBadge } from '../components/common/Badges';
import { alertService, incidentService } from '../services/otherServices';
import { useApp } from '../context/AppContext';
import { useAuth } from '../context/AuthContext';

const SEVERITIES = ['', 'critical', 'high', 'medium', 'warning', 'low'];
const STATUSES = [
  { value: '', label: 'All Statuses' },
  { value: 'new', label: 'New' },
  { value: 'investigating', label: 'Investigating' },
  { value: 'resolved', label: 'Resolved' },
  { value: 'false_positive', label: 'False Positive' },
  { value: 'dismissed', label: 'Dismissed' },
];

const ALLOWED_UI_TRANSITIONS = {
  new: ['investigating', 'resolved', 'false_positive', 'dismissed'],
  investigating: ['resolved', 'false_positive', 'dismissed'],
  resolved: ['investigating'],
  false_positive: ['investigating'],
  dismissed: ['investigating'],
};

export default function SecurityAlerts() {
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState(null);
  const [analysts, setAnalysts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [statsLoading, setStatsLoading] = useState(false);
  const [error, setError] = useState('');

  // Filters
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [assignedTo, setAssignedTo] = useState('');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [total, setTotal] = useState(0);

  // Selected alert and detail view
  const [selected, setSelected] = useState(null);
  const [detailTab, setDetailTab] = useState('details'); // 'details' | 'notes' | 'history'
  const [historyList, setHistoryList] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  // Modal / workflow states
  const [triageAction, setTriageAction] = useState(null); // target status for dialog
  const [closureReason, setClosureReason] = useState('');
  const [triageComment, setTriageComment] = useState('');
  const [triaging, setTriaging] = useState(false);

  // Assignment modal / states
  const [assignTargetId, setAssignTargetId] = useState('');
  const [assignComment, setAssignComment] = useState('');
  const [assigning, setAssigning] = useState(false);

  // Note addition
  const [newNote, setNewNote] = useState('');
  const [submittingNote, setSubmittingNote] = useState(false);

  // Incident escalation
  const [escalating, setEscalating] = useState(false);

  const PAGE_SIZE = 20;
  const navigate = useNavigate();
  const { addNotification } = useApp();
  const { user } = useAuth();
  const isMountedRef = useRef(true);
  const selectedIdRef = useRef(null);

  useEffect(() => {
    selectedIdRef.current = selected?.id;
  }, [selected?.id]);

  // Fetch Analysts List
  const fetchAnalysts = useCallback(async () => {
    try {
      const data = await alertService.analysts();
      if (isMountedRef.current) {
        setAnalysts(data || []);
      }
    } catch {
      // Non-blocking error for analyst dropdown
    }
  }, []);

  // Fetch Alert Statistics from backend endpoint
  const fetchStats = useCallback(async () => {
    setStatsLoading(true);
    try {
      const data = await alertService.statistics();
      if (isMountedRef.current) {
        setStats(data);
      }
    } catch {
      // Fail gracefully without interrupting table view
    } finally {
      if (isMountedRef.current) setStatsLoading(false);
    }
  }, []);

  // Fetch paginated alerts
  const fetchAlerts = useCallback(async () => {
    setLoading(true);
    try {
      const params = {
        page,
        page_size: PAGE_SIZE,
      };
      if (severity) params.severity = severity;
      if (status) params.status = status;
      if (assignedTo) params.assigned_to = assignedTo;
      if (search.trim()) params.search = search.trim();

      const data = await alertService.list(params);
      if (isMountedRef.current) {
        const list = data.results || data || [];
        setAlerts(list);
        setTotal(data.count !== undefined ? data.count : list.length);
        setError('');

        // Update selected alert if it is currently open in detail panel
        if (selectedIdRef.current) {
          const updated = list.find((a) => a.id === selectedIdRef.current);
          if (updated) setSelected(updated);
        }
      }
    } catch (e) {
      if (isMountedRef.current) {
        setError(e.response?.data?.detail || 'Could not fetch security alerts from backend.');
      }
    } finally {
      if (isMountedRef.current) setLoading(false);
    }
  }, [page, severity, status, assignedTo, search]);

  // Fetch audit history for currently selected alert
  const fetchHistory = useCallback(async (alertId) => {
    if (!alertId) return;
    setHistoryLoading(true);
    try {
      const data = await alertService.history(alertId);
      if (isMountedRef.current) {
        setHistoryList(data || []);
      }
    } catch {
      if (isMountedRef.current) setHistoryList([]);
    } finally {
      if (isMountedRef.current) setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    isMountedRef.current = true;
    fetchAnalysts();
    fetchStats();
    return () => {
      isMountedRef.current = false;
    };
  }, [fetchAnalysts, fetchStats]);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  // Load history whenever detailTab becomes history or selected changes
  useEffect(() => {
    if (selected?.id && detailTab === 'history') {
      fetchHistory(selected.id);
    }
  }, [selected?.id, detailTab, fetchHistory]);

  // Execute Triage Transition
  const executeTriage = async (targetStatus) => {
    if (!selected) return;
    setTriaging(true);
    try {
      const payload = {
        status: targetStatus,
        closure_reason: closureReason.trim(),
        comment: triageComment.trim(),
      };
      const updated = await alertService.triage(selected.id, payload);
      setAlerts((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
      setSelected(updated);
      setTriageAction(null);
      setClosureReason('');
      setTriageComment('');

      addNotification({
        message: `Alert #${updated.id} transitioned to ${targetStatus.toUpperCase()}`,
        time: 'Just now',
      });

      // Refresh statistics and history
      fetchStats();
      if (detailTab === 'history') fetchHistory(updated.id);
    } catch (err) {
      const msg = err.response?.data?.status || err.response?.data?.detail || 'Failed to update alert triage status.';
      alert(`Triage Error: ${msg}`);
    } finally {
      setTriaging(false);
    }
  };

  // Execute Assignment / Reassignment / Unassignment
  const executeAssignment = async () => {
    if (!selected) return;
    setAssigning(true);
    try {
      const targetUserId = assignTargetId === 'unassigned' || !assignTargetId ? null : parseInt(assignTargetId, 10);
      const payload = {
        assigned_to_id: targetUserId,
        comment: assignComment.trim(),
      };
      const updated = await alertService.assign(selected.id, payload);
      setAlerts((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
      setSelected(updated);
      setAssignComment('');

      const assigneeLabel = updated.assigned_to_user ? updated.assigned_to_user.username : 'Unassigned';
      addNotification({
        message: `Alert #${updated.id} assigned to ${assigneeLabel}`,
        time: 'Just now',
      });

      if (detailTab === 'history') fetchHistory(updated.id);
    } catch (err) {
      const msg = err.response?.data?.assigned_to_id || err.response?.data?.detail || 'Failed to update alert assignment.';
      alert(`Assignment Error: ${msg}`);
    } finally {
      setAssigning(false);
    }
  };

  // Append Investigation Note
  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!selected || !newNote.trim()) return;
    setSubmittingNote(true);
    try {
      const updated = await alertService.addNotes(selected.id, { note: newNote.trim() });
      setAlerts((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
      setSelected(updated);
      setNewNote('');
      addNotification({
        message: `Investigation note added to Alert #${updated.id}`,
        time: 'Just now',
      });
      if (detailTab === 'history') fetchHistory(updated.id);
    } catch (err) {
      const msg = err.response?.data?.note || err.response?.data?.detail || 'Failed to append note.';
      alert(`Note Error: ${msg}`);
    } finally {
      setSubmittingNote(false);
    }
  };

  // Escalate to Case Incident Docket
  const handleEscalate = async () => {
    if (!selected) return;
    setEscalating(true);
    try {
      const newInc = await incidentService.create({
        title: `Suspected ${selected.prediction} targeting ${selected.source_ip || 'internal host'}`,
        severity: selected.severity || 'high',
        status: 'investigating',
        assigned_to: selected.assigned_to_user?.username || '',
        description: `Escalated directly from ML Alert #${selected.id}. Model: ${selected.model_name || 'N/A'}. Flow UUID: ${selected.live_detection_uuid || 'N/A'}.`,
      });

      // If alert is still 'new', transition to 'investigating'
      if (selected.status === 'new') {
        const updated = await alertService.triage(selected.id, {
          status: 'investigating',
          comment: `Auto-transitioned to investigating upon escalation to incident INC-${newInc.id}.`,
        });
        setAlerts((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
        setSelected(updated);
        fetchStats();
      }

      addNotification({
        message: `Escalated to Case Incident INC-${newInc.id}.`,
        time: 'Just now',
      });

      navigate('/incidents');
    } catch {
      alert('Failed to escalate alert to Incident Response docket.');
    } finally {
      setEscalating(false);
    }
  };

  // Derive Statistics from backend statistics endpoint
  const statsTotal = stats?.total || 0;
  const statsNew = stats?.by_status?.find((s) => s.status === 'new')?.count || 0;
  const statsInvestigating = stats?.by_status?.find((s) => s.status === 'investigating')?.count || 0;
  const statsCriticalHigh =
    (stats?.by_severity?.find((s) => s.severity === 'critical')?.count || 0) +
    (stats?.by_severity?.find((s) => s.severity === 'high')?.count || 0);
  const statsResolved = stats?.by_status?.find((s) => s.status === 'resolved')?.count || 0;
  const statsFalsePositive = stats?.by_status?.find((s) => s.status === 'false_positive')?.count || 0;

  return (
    <div className="flex flex-col h-full overflow-hidden bg-bg-primary text-text-primary">
      {/* ── Top SOC Statistics Bar ────────────────────────────────────────── */}
      <div className="px-5 py-3 border-b border-border bg-bg-secondary/40 flex-shrink-0">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-2.5">
          <div>
            <h1 className="text-base font-semibold text-text-primary flex items-center gap-2">
              Security Alert Management
              <span className="w-1.5 h-1.5 rounded-full bg-accent-emerald animate-pulse" />
            </h1>
            <p className="text-2xs text-text-muted">
              Live anomaly triage queue, analyst assignment, immutable audit history & incident escalation
            </p>
          </div>
          <button
            onClick={() => {
              fetchStats();
              fetchAlerts();
            }}
            className="ck-btn py-1 px-2.5 text-xs flex items-center gap-1.5"
            title="Refresh All"
          >
            <RefreshCw size={12} className={loading || statsLoading ? 'animate-spin' : ''} />
            <span>Refresh</span>
          </button>
        </div>

        {/* Metric Cards Grid */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
          {/* Total Alerts */}
          <div className="ck-card p-2.5 border-border bg-bg-card rounded flex items-center gap-2.5">
            <div className="p-2 rounded bg-bg-secondary text-text-muted">
              <Bell size={15} />
            </div>
            <div>
              <div className="text-2xs text-text-muted uppercase tracking-wider font-semibold">Total Alerts</div>
              <div className="text-sm font-bold font-mono text-text-primary">{statsTotal}</div>
            </div>
          </div>

          {/* New Alerts */}
          <div className="ck-card p-2.5 border-status-warning/40 bg-status-warning/5 rounded flex items-center gap-2.5">
            <div className="p-2 rounded bg-status-warning/15 text-status-warning">
              <AlertTriangle size={15} />
            </div>
            <div>
              <div className="text-2xs text-status-warning uppercase tracking-wider font-semibold">New / Unreviewed</div>
              <div className="text-sm font-bold font-mono text-status-warning">{statsNew}</div>
            </div>
          </div>

          {/* Investigating */}
          <div className="ck-card p-2.5 border-accent-cyan/40 bg-accent-cyan/5 rounded flex items-center gap-2.5">
            <div className="p-2 rounded bg-accent-cyan/15 text-accent-cyan">
              <Clock size={15} />
            </div>
            <div>
              <div className="text-2xs text-accent-cyan uppercase tracking-wider font-semibold">Investigating</div>
              <div className="text-sm font-bold font-mono text-accent-cyan">{statsInvestigating}</div>
            </div>
          </div>

          {/* Critical & High */}
          <div className="ck-card p-2.5 border-status-critical/40 bg-status-critical/5 rounded flex items-center gap-2.5">
            <div className="p-2 rounded bg-status-critical/15 text-status-critical">
              <AlertOctagon size={15} />
            </div>
            <div>
              <div className="text-2xs text-status-critical uppercase tracking-wider font-semibold">Crit & High</div>
              <div className="text-sm font-bold font-mono text-status-critical">{statsCriticalHigh}</div>
            </div>
          </div>

          {/* Resolved */}
          <div className="ck-card p-2.5 border-status-safe/40 bg-status-safe/5 rounded flex items-center gap-2.5">
            <div className="p-2 rounded bg-status-safe/15 text-status-safe">
              <CheckCircle size={15} />
            </div>
            <div>
              <div className="text-2xs text-status-safe uppercase tracking-wider font-semibold">Resolved</div>
              <div className="text-sm font-bold font-mono text-status-safe">{statsResolved}</div>
            </div>
          </div>

          {/* False Positive */}
          <div className="ck-card p-2.5 border-border bg-bg-card rounded flex items-center gap-2.5">
            <div className="p-2 rounded bg-bg-secondary text-text-muted">
              <Check size={15} />
            </div>
            <div>
              <div className="text-2xs text-text-muted uppercase tracking-wider font-semibold">False Positives</div>
              <div className="text-sm font-bold font-mono text-text-secondary">{statsFalsePositive}</div>
            </div>
          </div>
        </div>
      </div>

      {/* ── Search and Filter Controls ───────────────────────────────────── */}
      <div className="px-5 py-2.5 border-b border-border bg-bg-secondary/20 flex flex-wrap items-center justify-between gap-2.5 flex-shrink-0">
        <div className="flex flex-wrap items-center gap-2">
          {/* Search */}
          <div className="flex items-center gap-1.5 bg-bg-card border border-border rounded px-2.5 py-1 text-xs">
            <Search size={12} className="text-text-muted" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  setPage(1);
                  fetchAlerts();
                }
              }}
              placeholder="Search threat class, IP…"
              className="bg-transparent text-xs outline-none text-text-primary placeholder-text-muted w-36 sm:w-44"
            />
          </div>

          {/* Severity Filter */}
          <select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(1);
            }}
            className="ck-input py-1 text-xs w-28 sm:w-32"
          >
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s ? s.toUpperCase() : 'All Severity'}
              </option>
            ))}
          </select>

          {/* Status Filter */}
          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setPage(1);
            }}
            className="ck-input py-1 text-xs w-32 sm:w-36"
          >
            {STATUSES.map((st) => (
              <option key={st.value} value={st.value}>
                {st.label}
              </option>
            ))}
          </select>

          {/* Assignment Filter */}
          <select
            value={assignedTo}
            onChange={(e) => {
              setAssignedTo(e.target.value);
              setPage(1);
            }}
            className="ck-input py-1 text-xs w-36 sm:w-40"
          >
            <option value="">All Assignees</option>
            <option value="unassigned">Unassigned</option>
            <option value="me">Assigned to Me</option>
            <optgroup label="Security Analysts">
              {analysts.map((a) => (
                <option key={a.id} value={String(a.id)}>
                  {a.username} ({a.role || 'Analyst'})
                </option>
              ))}
            </optgroup>
          </select>

          {(severity || status || assignedTo || search) && (
            <button
              onClick={() => {
                setSeverity('');
                setStatus('');
                setAssignedTo('');
                setSearch('');
                setPage(1);
              }}
              className="text-2xs text-text-muted hover:text-text-primary underline px-1"
            >
              Reset filters
            </button>
          )}
        </div>
      </div>

      {/* ── Main Work Area: Queue Table & Detail Drawer ──────────────────── */}
      <div className="flex-1 flex overflow-hidden">
        {/* Table column */}
        <div className={`flex flex-col overflow-hidden ${selected ? 'w-full lg:w-3/5 border-r border-border' : 'w-full'}`}>
          <div className="flex-1 overflow-y-auto p-4">
            {loading && <LoadingState message="Fetching security alerts queue…" />}
            {error && <ErrorState message={error} onRetry={fetchAlerts} />}
            {!loading && !error && alerts.length === 0 && (
              <EmptyState
                icon={Bell}
                title="No security alerts match filters"
                description="Try clearing search or filters to see incoming security queue."
              />
            )}
            {!loading && !error && alerts.length > 0 && (
              <div className="ck-card border-border overflow-hidden rounded bg-bg-card">
                <table className="ck-table w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-border bg-bg-secondary/40 text-text-muted text-2xs uppercase tracking-wider font-semibold">
                      <th className="py-2.5 px-3">ID</th>
                      <th className="py-2.5 px-3">Threat Vector</th>
                      <th className="py-2.5 px-3">Severity</th>
                      <th className="py-2.5 px-3">Status</th>
                      <th className="py-2.5 px-3">Source IP</th>
                      <th className="py-2.5 px-3">Assigned Analyst</th>
                      <th className="py-2.5 px-3">Detected At</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {alerts.map((a) => {
                      const isSelected = selected?.id === a.id;
                      return (
                        <tr
                          key={a.id}
                          onClick={() => {
                            setSelected(a);
                            setAssignTargetId(a.assigned_to_user?.id ? String(a.assigned_to_user.id) : 'unassigned');
                          }}
                          className={`cursor-pointer transition-colors ${
                            isSelected
                              ? 'bg-bg-elevated border-l-2 border-accent-emerald'
                              : 'hover:bg-bg-secondary/30'
                          }`}
                        >
                          <td className="py-2 px-3 font-mono text-2xs text-text-muted font-bold">
                            #{a.id}
                          </td>
                          <td className="py-2 px-3 font-medium">
                            <PredictionBadge prediction={a.prediction} />
                          </td>
                          <td className="py-2 px-3">
                            <SeverityBadge level={a.severity} />
                          </td>
                          <td className="py-2 px-3">
                            <span
                              className={`text-2xs font-semibold uppercase tracking-wider font-mono px-1.5 py-0.5 rounded border ${
                                a.status === 'new'
                                  ? 'text-status-warning border-status-warning/30 bg-status-warning/10'
                                  : a.status === 'investigating'
                                  ? 'text-accent-cyan border-accent-cyan/30 bg-accent-cyan/10'
                                  : a.status === 'resolved'
                                  ? 'text-status-safe border-status-safe/30 bg-status-safe/10'
                                  : a.status === 'false_positive'
                                  ? 'text-text-muted border-border bg-bg-secondary'
                                  : 'text-text-muted border-border bg-bg-secondary'
                              }`}
                            >
                              {a.status === 'false_positive' ? 'False Pos' : a.status}
                            </span>
                          </td>
                          <td className="py-2 px-3 font-mono text-2xs text-accent-cyan font-medium">
                            {a.source_ip || 'N/A'}
                          </td>
                          <td className="py-2 px-3 text-2xs text-text-secondary">
                            {a.assigned_to_user ? (
                              <span className="flex items-center gap-1 font-mono text-text-primary">
                                <User size={11} className="text-accent-emerald" />
                                {a.assigned_to_user.username}
                              </span>
                            ) : (
                              <span className="text-text-muted italic">Unassigned</span>
                            )}
                          </td>
                          <td className="py-2 px-3 text-text-muted font-mono text-2xs whitespace-nowrap">
                            {new Date(a.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Pagination */}
          {total > PAGE_SIZE && (
            <div className="flex items-center justify-between px-4 py-2 border-t border-border text-xs text-text-muted bg-bg-secondary/30 flex-shrink-0">
              <span>{total} total alerts in queue</span>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  disabled={page === 1}
                  className="ck-btn p-1 disabled:opacity-40"
                  title="Previous Page"
                >
                  <ChevronLeft size={12} />
                </button>
                <span>Page {page} of {Math.ceil(total / PAGE_SIZE)}</span>
                <button
                  onClick={() => setPage((p) => p + 1)}
                  disabled={page >= Math.ceil(total / PAGE_SIZE)}
                  className="ck-btn p-1 disabled:opacity-40"
                  title="Next Page"
                >
                  <ChevronRight size={12} />
                </button>
              </div>
            </div>
          )}
        </div>

        {/* ── Detail Panel Column ─────────────────────────────────────────── */}
        {selected && (
          <div className="w-full lg:w-2/5 flex flex-col overflow-hidden bg-bg-secondary/20">
            {/* Detail Header */}
            <div className="p-4 border-b border-border bg-bg-card flex items-center justify-between">
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-2xs font-mono text-accent-emerald uppercase tracking-wider font-bold">
                    ALERT #{selected.id}
                  </span>
                  <span
                    className={`text-2xs font-semibold uppercase tracking-wider font-mono px-1.5 py-0.2 rounded border ${
                      selected.status === 'new'
                        ? 'text-status-warning border-status-warning/30 bg-status-warning/10'
                        : selected.status === 'investigating'
                        ? 'text-accent-cyan border-accent-cyan/30 bg-accent-cyan/10'
                        : selected.status === 'resolved'
                        ? 'text-status-safe border-status-safe/30 bg-status-safe/10'
                        : 'text-text-muted border-border bg-bg-secondary'
                    }`}
                  >
                    {selected.status}
                  </span>
                </div>
                <h3 className="text-sm font-semibold text-text-primary mt-1 flex items-center gap-2">
                  <PredictionBadge prediction={selected.prediction} />
                  <span>Threat Flag</span>
                </h3>
              </div>
              <button
                onClick={() => setSelected(null)}
                className="text-text-muted hover:text-text-primary p-1 rounded hover:bg-bg-secondary"
                title="Close Detail"
              >
                <X size={16} />
              </button>
            </div>

            {/* Navigation Tabs inside Detail Pane */}
            <div className="flex border-b border-border bg-bg-secondary/40 text-xs px-3">
              <button
                onClick={() => setDetailTab('details')}
                className={`py-2 px-3 border-b-2 font-medium flex items-center gap-1.5 transition-colors ${
                  detailTab === 'details'
                    ? 'border-accent-emerald text-accent-emerald font-semibold'
                    : 'border-transparent text-text-secondary hover:text-text-primary'
                }`}
              >
                <Shield size={12} /> Overview & Triage
              </button>
              <button
                onClick={() => setDetailTab('notes')}
                className={`py-2 px-3 border-b-2 font-medium flex items-center gap-1.5 transition-colors ${
                  detailTab === 'notes'
                    ? 'border-accent-emerald text-accent-emerald font-semibold'
                    : 'border-transparent text-text-secondary hover:text-text-primary'
                }`}
              >
                <FileText size={12} /> Notes
              </button>
              <button
                onClick={() => setDetailTab('history')}
                className={`py-2 px-3 border-b-2 font-medium flex items-center gap-1.5 transition-colors ${
                  detailTab === 'history'
                    ? 'border-accent-emerald text-accent-emerald font-semibold'
                    : 'border-transparent text-text-secondary hover:text-text-primary'
                }`}
              >
                <History size={12} /> Audit Trail
              </button>
            </div>

            {/* Tab Body */}
            <div className="flex-1 overflow-y-auto p-4 space-y-4">
              {/* TAB 1: OVERVIEW & TRIAGE */}
              {detailTab === 'details' && (
                <>
                  {/* Alert Parameters */}
                  <div className="ck-card p-3.5 space-y-2 text-xs border-border bg-bg-card rounded">
                    <div className="text-2xs font-semibold text-text-muted uppercase tracking-wider mb-2">
                      Alert Metadata
                    </div>
                    <div className="flex justify-between items-center py-1 border-b border-border/40">
                      <span className="text-text-muted">Assigned Severity</span>
                      <SeverityBadge level={selected.severity} />
                    </div>
                    <div className="flex justify-between items-center py-1 border-b border-border/40">
                      <span className="text-text-muted">Originating IP</span>
                      <span className="font-mono text-accent-cyan font-bold">{selected.source_ip || 'N/A'}</span>
                    </div>
                    <div className="flex justify-between items-center py-1 border-b border-border/40">
                      <span className="text-text-muted">Classifying Model</span>
                      <span className="text-text-primary font-medium">{selected.model_name || 'N/A'}</span>
                    </div>

                    {/* LiveDetection integration fields */}
                    {selected.live_detection_uuid && (
                      <div className="flex justify-between items-center py-1 border-b border-border/40">
                        <span className="text-text-muted">Live Flow UUID</span>
                        <span className="font-mono text-2xs text-text-primary" title={selected.live_detection_uuid}>
                          {selected.live_detection_uuid.slice(0, 8)}…{selected.live_detection_uuid.slice(-6)}
                        </span>
                      </div>
                    )}

                    {selected.detection_record && (
                      <div className="flex justify-between items-center py-1 border-b border-border/40">
                        <span className="text-text-muted">Legacy Detection Record</span>
                        <span className="font-mono text-2xs text-text-secondary">
                          #{selected.detection_record}
                        </span>
                      </div>
                    )}

                    <div className="flex justify-between items-center py-1 border-b border-border/40">
                      <span className="text-text-muted">Created Timestamp</span>
                      <span className="font-mono text-2xs text-text-secondary">
                        {new Date(selected.created_at).toLocaleString()}
                      </span>
                    </div>
                    <div className="flex justify-between items-center py-1">
                      <span className="text-text-muted">Last Updated</span>
                      <span className="font-mono text-2xs text-text-secondary">
                        {new Date(selected.updated_at).toLocaleString()}
                      </span>
                    </div>
                  </div>

                  {/* Closure Information if Closed */}
                  {selected.closed_at && (
                    <div className="ck-card p-3 border-status-safe/40 bg-status-safe/5 rounded text-xs space-y-1.5">
                      <div className="text-2xs font-semibold uppercase tracking-wider text-status-safe flex items-center gap-1.5">
                        <CheckCircle size={13} /> Closure Information
                      </div>
                      <div className="flex justify-between text-2xs">
                        <span className="text-text-muted">Closed By:</span>
                        <span className="font-semibold text-text-primary">
                          {selected.closed_by_user ? selected.closed_by_user.username : 'Unknown'}
                        </span>
                      </div>
                      <div className="flex justify-between text-2xs">
                        <span className="text-text-muted">Closed At:</span>
                        <span className="font-mono text-text-secondary">
                          {new Date(selected.closed_at).toLocaleString()}
                        </span>
                      </div>
                      {selected.closure_reason && (
                        <div className="mt-1 pt-1 border-t border-border/60 text-2xs">
                          <span className="text-text-muted font-medium">Reason:</span>
                          <p className="text-text-secondary italic mt-0.5">{selected.closure_reason}</p>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Workflow: Analyst Assignment */}
                  <div className="ck-card p-3.5 border-border bg-bg-card rounded space-y-2.5">
                    <div className="text-2xs font-semibold text-text-muted uppercase tracking-wider flex items-center justify-between">
                      <span>Analyst Assignment</span>
                      {selected.assigned_to_user && (
                        <span className="text-accent-emerald text-2xs font-mono font-medium flex items-center gap-1">
                          <UserCheck size={11} /> {selected.assigned_to_user.username} ({selected.assigned_to_user.role || 'Analyst'})
                        </span>
                      )}
                    </div>
                    <div className="flex flex-col sm:flex-row gap-2">
                      <select
                        value={assignTargetId}
                        onChange={(e) => setAssignTargetId(e.target.value)}
                        className="ck-input py-1.5 text-xs flex-1"
                      >
                        <option value="unassigned">-- Unassigned (Return to pool) --</option>
                        {user && (
                          <option value={String(user.id)}>Assign to Me ({user.username})</option>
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
                        onClick={executeAssignment}
                        disabled={assigning}
                        className="ck-btn py-1.5 px-3 text-xs flex items-center justify-center gap-1.5 font-medium disabled:opacity-40"
                      >
                        {assigning ? (
                          <RefreshCw size={11} className="animate-spin" />
                        ) : assignTargetId === 'unassigned' ? (
                          <UserX size={12} />
                        ) : (
                          <UserCheck size={12} />
                        )}
                        <span>{assignTargetId === 'unassigned' ? 'Unassign' : 'Save Assignee'}</span>
                      </button>
                    </div>
                    <input
                      value={assignComment}
                      onChange={(e) => setAssignComment(e.target.value)}
                      placeholder="Optional assignment note or handover reason…"
                      className="ck-input py-1 text-2xs w-full"
                    />
                  </div>

                  {/* Workflow: Status Triage */}
                  <div className="ck-card p-3.5 border-border bg-bg-card rounded space-y-2.5">
                    <div className="text-2xs font-semibold text-text-muted uppercase tracking-wider">
                      Triage Workflow Actions
                    </div>
                    <p className="text-2xs text-text-muted">
                      Select target state. Closures require justification; reopening resets closure metadata.
                    </p>
                    <div className="grid grid-cols-2 gap-2">
                      {(ALLOWED_UI_TRANSITIONS[selected.status] || []).map((targetSt) => {
                        const isClosing = ['resolved', 'false_positive', 'dismissed'].includes(targetSt);
                        return (
                          <button
                            key={targetSt}
                            onClick={() => {
                              if (isClosing) {
                                setTriageAction(targetSt);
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
                                ? (selected.status === 'new' ? 'Start Investigating' : 'Reopen Investigation')
                                : targetSt === 'resolved'
                                ? 'Resolve Alert'
                                : targetSt === 'false_positive'
                                ? 'False Positive'
                                : 'Dismiss Alert'}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Escalate to Incident Response Docket */}
                  <div className="p-3.5 bg-bg-secondary rounded border border-border space-y-2">
                    <div className="text-xs font-semibold text-text-primary flex items-center gap-1.5">
                      <ShieldAlert size={14} className="text-accent-emerald" />
                      <span>Promote to Formal Incident</span>
                    </div>
                    <p className="text-2xs text-text-muted leading-relaxed">
                      Escalate this validated alert to an active Incident Docket for full containment, remediation, and team collaboration.
                    </p>
                    <button
                      onClick={handleEscalate}
                      disabled={escalating}
                      className="ck-btn-primary w-full py-2 text-xs flex items-center justify-center gap-1.5 cursor-pointer shadow-glow-sm"
                    >
                      <span>{escalating ? 'Opening Incident Docket…' : 'Escalate to Formal Incident'}</span>
                      <ArrowUpRight size={13} />
                    </button>
                  </div>
                </>
              )}

              {/* TAB 2: INVESTIGATION NOTES */}
              {detailTab === 'notes' && (
                <div className="space-y-3">
                  <div className="ck-card p-3.5 border-border bg-bg-card rounded space-y-3">
                    <div className="text-2xs font-semibold text-text-muted uppercase tracking-wider flex items-center justify-between">
                      <span>Investigation Notes Log</span>
                      <span className="text-text-muted font-mono text-2xs">Append-Only</span>
                    </div>

                    {/* Existing Notes Display */}
                    <div className="max-h-72 overflow-y-auto p-3 bg-bg-secondary rounded border border-border text-xs font-mono space-y-2 whitespace-pre-wrap leading-relaxed">
                      {selected.investigation_notes ? (
                        selected.investigation_notes
                      ) : (
                        <span className="text-text-muted italic">No investigation notes entered yet.</span>
                      )}
                    </div>

                    {/* Add Note Form */}
                    <form onSubmit={handleAddNote} className="space-y-2">
                      <label className="text-2xs font-medium text-text-secondary block">
                        Append Note Entry:
                      </label>
                      <textarea
                        value={newNote}
                        onChange={(e) => setNewNote(e.target.value)}
                        placeholder="Log packet observations, threat intelligence correlations, host status…"
                        rows={3}
                        className="ck-input w-full text-xs font-sans p-2 resize-none"
                      />
                      <button
                        type="submit"
                        disabled={submittingNote || !newNote.trim()}
                        className="ck-btn py-1.5 px-3 text-xs flex items-center gap-1.5 ml-auto font-medium disabled:opacity-40"
                      >
                        {submittingNote ? <RefreshCw size={11} className="animate-spin" /> : <FileText size={12} />}
                        <span>Append Note</span>
                      </button>
                    </form>
                  </div>
                </div>
              )}

              {/* TAB 3: AUDIT TRAIL */}
              {detailTab === 'history' && (
                <div className="space-y-3">
                  <div className="flex items-center justify-between text-2xs text-text-muted uppercase tracking-wider font-semibold">
                    <span>Audit Log History</span>
                    <button
                      onClick={() => fetchHistory(selected.id)}
                      className="hover:text-text-primary p-0.5"
                      title="Refresh History"
                    >
                      <RefreshCw size={11} className={historyLoading ? 'animate-spin' : ''} />
                    </button>
                  </div>

                  {historyLoading ? (
                    <LoadingState message="Loading immutable audit trail…" size="sm" />
                  ) : historyList.length === 0 ? (
                    <div className="py-8 text-center text-xs text-text-muted">
                      No audit history records available for this alert.
                    </div>
                  ) : (
                    <div className="space-y-2.5">
                      {historyList.map((hist) => (
                        <div
                          key={hist.id}
                          className="ck-card p-2.5 border-border bg-bg-card rounded text-2xs space-y-1.5 font-sans"
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-accent-emerald uppercase font-mono tracking-wider">
                              {hist.action}
                            </span>
                            <span className="font-mono text-text-muted">
                              {new Date(hist.timestamp).toLocaleString()}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5 text-text-secondary">
                            <span className="text-text-muted">Actor:</span>
                            <span className="font-medium text-text-primary font-mono">
                              {hist.actor_username || 'system'}
                            </span>
                          </div>

                          {(hist.previous_status || hist.new_status) && (
                            <div className="flex items-center gap-1.5 text-text-secondary font-mono">
                              <span className="text-text-muted font-sans">Status:</span>
                              <span>{hist.previous_status || 'none'}</span>
                              <span>→</span>
                              <span className="text-accent-cyan font-bold">{hist.new_status}</span>
                            </div>
                          )}

                          {(hist.previous_assignee_username || hist.new_assignee_username) && (
                            <div className="flex items-center gap-1.5 text-text-secondary font-mono">
                              <span className="text-text-muted font-sans">Assignee:</span>
                              <span>{hist.previous_assignee_username || 'Unassigned'}</span>
                              <span>→</span>
                              <span className="text-accent-emerald font-bold">
                                {hist.new_assignee_username || 'Unassigned'}
                              </span>
                            </div>
                          )}

                          {hist.comment && (
                            <p className="text-text-secondary italic border-t border-border/40 pt-1 mt-1">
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
        )}
      </div>

      {/* ── Closure Reason Dialog ────────────────────────────────────────── */}
      {triageAction && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-xs flex items-center justify-center z-50 p-4">
          <div className="ck-card border-border bg-bg-card max-w-md w-full p-4 rounded shadow-xl space-y-3 animate-scale-up">
            <div className="flex items-center justify-between pb-2 border-b border-border">
              <h4 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                <AlertTriangle size={15} className="text-status-warning" />
                <span>Confirm {triageAction === 'resolved' ? 'Resolution' : triageAction === 'false_positive' ? 'False Positive' : 'Dismissal'}</span>
              </h4>
              <button
                onClick={() => setTriageAction(null)}
                className="text-text-muted hover:text-text-primary p-1"
              >
                <X size={15} />
              </button>
            </div>

            <p className="text-xs text-text-secondary">
              Closing Alert #{selected?.id}. Please document the root-cause justification for audit compliance.
            </p>

            <div className="space-y-1">
              <label className="text-2xs font-semibold text-text-muted uppercase tracking-wider block">
                Closure Reason <span className="text-status-critical">*</span>
              </label>
              <textarea
                value={closureReason}
                onChange={(e) => setClosureReason(e.target.value)}
                placeholder="e.g. Authorized security penetration test by internal DevOps team..."
                rows={2}
                className="ck-input w-full text-xs p-2 resize-none"
              />
            </div>

            <div className="space-y-1">
              <label className="text-2xs font-semibold text-text-muted uppercase tracking-wider block">
                Additional Triage Comment
              </label>
              <input
                value={triageComment}
                onChange={(e) => setTriageComment(e.target.value)}
                placeholder="Optional audit log remark…"
                className="ck-input w-full py-1 text-xs px-2"
              />
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-border">
              <button
                onClick={() => setTriageAction(null)}
                className="ck-btn py-1 px-3 text-xs"
              >
                Cancel
              </button>
              <button
                onClick={() => executeTriage(triageAction)}
                disabled={triaging}
                className="ck-btn-primary py-1 px-3 text-xs flex items-center gap-1.5"
              >
                {triaging && <RefreshCw size={11} className="animate-spin" />}
                <span>Confirm Closure</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
