import React, { useState, useEffect, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { LoadingState, ErrorState } from '../components/common/States';
import { alertService, incidentService } from '../services/otherServices';
import { useApp } from '../context/AppContext';
import { useAuth } from '../context/AuthContext';

import AlertsHeader from '../components/alerts/AlertsHeader';
import AlertStatistics from '../components/alerts/AlertStatistics';
import AlertFilters from '../components/alerts/AlertFilters';
import AlertQueue from '../components/alerts/AlertQueue';
import AlertDetailPanel from '../components/alerts/AlertDetailPanel';
import AlertClosureDialog from '../components/alerts/AlertClosureDialog';
import ThreatResponsePanel from '../components/response/ThreatResponsePanel';
import AttackTimelinePanel from '../components/alerts/AttackTimelinePanel';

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
  const [lastUpdated, setLastUpdated] = useState(null);

  // Filters (respect deep-link query params from Investigator Overview)
  const initialQuery = new URLSearchParams(window.location.search);
  const initialSev = SEVERITIES.includes(initialQuery.get('severity') || '') ? (initialQuery.get('severity') || '') : '';
  const validStatusSet = new Set(STATUSES.map((s) => s.value));
  const initialStatus = validStatusSet.has(initialQuery.get('status') || '') ? (initialQuery.get('status') || '') : '';

  const [severity, setSeverity] = useState(initialSev);
  const [status, setStatus] = useState(initialStatus);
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
  const [triageAction, setTriageAction] = useState(null);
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
  const { addNotification, systemStatus } = useApp();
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

  // Fetch Alert Statistics
  const fetchStats = useCallback(async () => {
    setStatsLoading(true);
    try {
      const data = await alertService.statistics();
      if (isMountedRef.current) {
        setStats(data);
        setLastUpdated(new Date());
      }
    } catch {
      // Graceful fallback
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
        setLastUpdated(new Date());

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

  // Initial mount fetch
  useEffect(() => {
    isMountedRef.current = true;
    fetchAnalysts();
    fetchStats();
    const qSelected = new URLSearchParams(window.location.search).get('selected');
    if (qSelected) {
      alertService
        .get(qSelected)
        .then((res) => {
          if (isMountedRef.current && res) {
            setSelected(res);
            fetchHistory(res.id);
          }
        })
        .catch(() => {});
    }
    return () => {
      isMountedRef.current = false;
    };
  }, [fetchAnalysts, fetchStats, fetchHistory]);

  // Reactive queue fetch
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

  return (
    <div className="flex flex-col min-h-full bg-bg-primary text-text-primary p-4 md:p-6 space-y-4">
      {/* ── 1. Top Header Bar ── */}
      <AlertsHeader
        systemStatus={systemStatus}
        lastUpdated={lastUpdated}
        loading={loading || statsLoading}
        onRefresh={() => {
          fetchStats();
          fetchAlerts();
        }}
      />

      {/* ── 2. Alert Statistics Overview ── */}
      <AlertStatistics stats={stats} />

      {/* ── 3. Filters and Search ── */}
      <AlertFilters
        search={search}
        onSearchChange={setSearch}
        onSearchSubmit={() => {
          setPage(1);
          fetchAlerts();
        }}
        severity={severity}
        onSeverityChange={(val) => {
          setSeverity(val);
          setPage(1);
        }}
        severities={SEVERITIES}
        status={status}
        onStatusChange={(val) => {
          setStatus(val);
          setPage(1);
        }}
        statuses={STATUSES}
        assignedTo={assignedTo}
        onAssignedToChange={(val) => {
          setAssignedTo(val);
          setPage(1);
        }}
        analysts={analysts}
        onResetFilters={() => {
          setSeverity('');
          setStatus('');
          setAssignedTo('');
          setSearch('');
          setPage(1);
        }}
      />

      {/* ── 4. Main Work Area: Queue & Detail Workspace ── */}
      <div className="flex flex-col lg:flex-row gap-3 min-h-[280px]">
        {/* Alerts Table Queue */}
        <div className={`flex flex-col min-w-0 ${selected ? 'w-full lg:w-3/5' : 'w-full'}`}>
          {loading && <LoadingState message="Fetching security alerts queue…" />}
          {error && <ErrorState message={error} onRetry={fetchAlerts} />}
          {!loading && !error && (
            <AlertQueue
              alerts={alerts}
              total={total}
              selected={selected}
              onSelectAlert={(alert) => {
                setSelected(alert);
                setAssignTargetId(alert.assigned_to_user?.id ? String(alert.assigned_to_user.id) : 'unassigned');
              }}
              page={page}
              pageSize={PAGE_SIZE}
              onPageChange={setPage}
            />
          )}
        </div>

        {/* Selected Alert Detail Drawer */}
        {selected && (
          <AlertDetailPanel
            selected={selected}
            onClose={() => setSelected(null)}
            detailTab={detailTab}
            onTabChange={setDetailTab}
            allowedTransitions={ALLOWED_UI_TRANSITIONS}
            onTriageActionSelect={setTriageAction}
            executeTriage={executeTriage}
            triaging={triaging}
            assignTargetId={assignTargetId}
            onAssignTargetIdChange={setAssignTargetId}
            assignComment={assignComment}
            onAssignCommentChange={setAssignComment}
            executeAssignment={executeAssignment}
            assigning={assigning}
            analysts={analysts}
            currentUser={user}
            newNote={newNote}
            onNewNoteChange={setNewNote}
            onAddNote={handleAddNote}
            submittingNote={submittingNote}
            historyList={historyList}
            historyLoading={historyLoading}
            onRefreshHistory={() => fetchHistory(selected.id)}
            onEscalateToIncident={handleEscalate}
            escalating={escalating}
          />
        )}
      </div>

      {/* ── 5. Closure Confirmation Modal ── */}
      <AlertClosureDialog
        triageAction={triageAction}
        alertId={selected?.id}
        closureReason={closureReason}
        onClosureReasonChange={setClosureReason}
        triageComment={triageComment}
        onTriageCommentChange={setTriageComment}
        onClose={() => setTriageAction(null)}
        onConfirm={() => executeTriage(triageAction)}
        triaging={triaging}
      />

      {/* ── 6. P6 Safe Threat Response Simulation (Investigator View) ── */}
      <ThreatResponsePanel roleMode="investigator" />

      {/* ── 7. Unified IP Attack Timeline ── */}
      <AttackTimelinePanel />
    </div>
  );
}
