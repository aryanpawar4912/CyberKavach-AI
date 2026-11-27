import React, { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ShieldAlert, RefreshCw, Clock, Filter, AlertTriangle,
  Zap, Copy, Check, ChevronLeft, ChevronRight, Activity,
  Database, Crosshair, BarChart3, ArrowUpRight, X
} from 'lucide-react';
import {
  ResponsiveContainer, PieChart, Pie, Cell, Tooltip, Legend,
  AreaChart, Area, XAxis, YAxis, CartesianGrid
} from 'recharts';
import { detectionService } from '../services/detectionService';
import { alertService } from '../services/otherServices';
import { useApp } from '../context/AppContext';
import { LoadingState, EmptyState } from '../components/common/States';

const TIME_WINDOWS = [
  { label: 'Last 15m', minutes: 15 },
  { label: 'Last 30m', minutes: 30 },
  { label: 'Last 60m', minutes: 60 },
  { label: 'Last 6h', minutes: 360 },
  { label: 'Last 24h', minutes: 1440 },
];

const PREDICTED_CLASSES = ['All', 'BruteForce', 'DDoS', 'PortScan'];

const CLASS_COLORS = {
  BruteForce: '#984E43', // critical warm
  DDoS: '#9A713D',       // warning amber
  PortScan: '#65796B',   // muted teal
};

const CustomTooltipStyle = {
  contentStyle: {
    background: '#FBF9F2',
    border: '1px solid #D3CEBF',
    borderRadius: '6px',
    fontSize: '11px',
    boxShadow: '0 4px 12px rgba(48,46,37,0.08)'
  },
  labelStyle: { color: '#292D27', fontWeight: 600, marginBottom: '2px' },
  itemStyle: { color: '#596055' },
};

export default function LiveMonitoring() {
  // State: Filter and window
  const [selectedWindow, setSelectedWindow] = useState(60);
  const [selectedClass, setSelectedClass] = useState('All');
  const [page, setPage] = useState(1);
  const PAGE_SIZE = 25;

  // State: Data
  const [stats, setStats] = useState(null);
  const [detections, setDetections] = useState([]);
  const [totalDetectionsCount, setTotalDetectionsCount] = useState(0);

  // State: UI status
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [copiedId, setCopiedId] = useState(null);
  const [escalatingUuid, setEscalatingUuid] = useState(null);
  const [escalatedAlert, setEscalatedAlert] = useState(null);

  const navigate = useNavigate();
  const { addNotification } = useApp();

  // Refs for request lifecycle & unmount protection
  const abortControllerRef = useRef(null);
  const isMountedRef = useRef(true);
  const requestIdRef = useRef(0);

  // Copy to clipboard helper
  const handleCopy = (text, id) => {
    if (navigator?.clipboard?.writeText) {
      navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 2000);
    }
  };

  // Escalate live detection flow to Security Alert
  const handleEscalateFlow = async (flow) => {
    if (!flow?.flow_uuid || escalatingUuid) return;
    setEscalatingUuid(flow.flow_uuid);
    try {
      const res = await alertService.fromDetection({
        flow_uuid: flow.flow_uuid,
        comment: `Escalated from Live Detection dashboard: ${flow.predicted_class} flow.`,
      });

      const alertData = res.alert || res;
      const isDuplicate = !!res.message && res.message.includes('already exists');

      if (isMountedRef.current) {
        setEscalatedAlert({
          ...alertData,
          isDuplicate,
          flowUuid: flow.flow_uuid,
          message: res.message || `Successfully created Alert #${alertData.id}`,
        });
      }

      addNotification({
        message: isDuplicate
          ? `Flow already escalated: Alert #${alertData.id}`
          : `Alert #${alertData.id} created for ${flow.predicted_class} flow`,
        time: 'Just now',
      });
    } catch (err) {
      const msg = err.response?.data?.error || err.response?.data?.detail || 'Failed to escalate flow to security alert.';
      alert(`Escalation Error: ${msg}`);
    } finally {
      if (isMountedRef.current) {
        setEscalatingUuid(null);
      }
    }
  };

  // Main data fetcher
  const fetchData = useCallback(async (isManual = false) => {
    // Increment request ID generation to invalidate any in-flight response
    const currentRequestId = ++requestIdRef.current;

    // Abort previous in-flight request if present
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    const controller = new AbortController();
    abortControllerRef.current = controller;

    if (isManual) {
      setRefreshing(true);
    }

    try {
      // Calculate ISO 8601 start time based on selected window
      const now = new Date();
      const startTime = new Date(now.getTime() - selectedWindow * 60 * 1000).toISOString();

      const listParams = {
        page,
        page_size: PAGE_SIZE,
        start: startTime,
        end: now.toISOString(),
      };
      if (selectedClass !== 'All') {
        listParams.predicted_class = selectedClass;
      }

      // Parallel fetch: stats and detections
      const [statsData, detectionsData] = await Promise.all([
        detectionService.getLiveDetectionStats(
          { window_minutes: selectedWindow },
          { signal: controller.signal }
        ),
        detectionService.getLiveDetections(
          listParams,
          { signal: controller.signal }
        ),
      ]);

      // Only commit state if this request is still the newest generation and component is mounted
      if (isMountedRef.current && currentRequestId === requestIdRef.current) {
        setStats(statsData);
        setDetections(detectionsData.results || []);
        setTotalDetectionsCount(detectionsData.count || 0);
        setError(null);
        setLastUpdated(new Date());
      }
    } catch (err) {
      if (err.name === 'CanceledError' || err.code === 'ERR_CANCELED') {
        // Ignored: request aborted due to new request superseding it or unmount
        return;
      }
      if (isMountedRef.current && currentRequestId === requestIdRef.current) {
        setError(err.response?.data?.error || err.message || 'Failed to fetch live detection data.');
      }
    } finally {
      // Only the active/newest request generation can clear loading and refreshing states
      if (isMountedRef.current && currentRequestId === requestIdRef.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, [selectedWindow, selectedClass, page]);

  // Initial fetch and dependency re-fetch
  useEffect(() => {
    isMountedRef.current = true;
    fetchData();

    return () => {
      isMountedRef.current = false;
      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
    };
  }, [fetchData]);

  // 15-second automatic refresh with tab-visibility awareness
  useEffect(() => {
    const interval = setInterval(() => {
      if (document.visibilityState === 'visible') {
        fetchData();
      }
    }, 15000);

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        fetchData();
      }
    };

    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      clearInterval(interval);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [fetchData]);

  // Prepare Attack Distribution Pie Chart Data
  const pieData = useMemo(() => {
    if (!stats || !stats.class_distribution) return [];
    return Object.entries(stats.class_distribution)
      .map(([name, value]) => ({ name, value }))
      .filter((item) => item.value > 0);
  }, [stats]);

  // Prepare Loaded Detections Activity Chart Data (from currently loaded page)
  const activityData = useMemo(() => {
    if (!detections || detections.length === 0) return [];

    // Bucket by true 5-minute boundaries using numeric timestamp keys (ms)
    // 5 minutes in milliseconds = 5 * 60 * 1000 = 300,000 ms
    const FIVE_MINUTES_MS = 5 * 60 * 1000;
    const bucketMap = new Map();

    detections.forEach((d) => {
      if (!d.detected_at) return;
      const timeMs = new Date(d.detected_at).getTime();
      if (Number.isNaN(timeMs)) return;

      const bucketKey = Math.floor(timeMs / FIVE_MINUTES_MS) * FIVE_MINUTES_MS;
      if (!bucketMap.has(bucketKey)) {
        bucketMap.set(bucketKey, {
          bucketTime: bucketKey,
          count: 0,
          BruteForce: 0,
          DDoS: 0,
          PortScan: 0,
        });
      }
      const entry = bucketMap.get(bucketKey);
      entry.count += 1;
      if (entry[d.predicted_class] !== undefined) {
        entry[d.predicted_class] += 1;
      }
    });

    // Sort chronologically ascending
    const sortedBucketKeys = Array.from(bucketMap.keys()).sort((a, b) => a - b);

    // Format human-readable time label including date if window spans across days or > 12h
    const now = new Date();
    const isMultiDay = selectedWindow > 720; // > 12 hours

    return sortedBucketKeys.map((bucketKey) => {
      const entry = bucketMap.get(bucketKey);
      const dt = new Date(bucketKey);

      let timeLabel = `${dt.getHours().toString().padStart(2, '0')}:${dt.getMinutes().toString().padStart(2, '0')}`;
      if (isMultiDay || dt.toDateString() !== now.toDateString()) {
        const month = (dt.getMonth() + 1).toString().padStart(2, '0');
        const day = dt.getDate().toString().padStart(2, '0');
        timeLabel = `${month}/${day} ${timeLabel}`;
      }

      return {
        ...entry,
        time: timeLabel,
      };
    });
  }, [detections, selectedWindow]);

  const totalPages = Math.ceil(totalDetectionsCount / PAGE_SIZE) || 1;

  return (
    <div className="flex-1 overflow-y-auto p-4 md:p-6 space-y-5 bg-bg-primary text-text-primary">
      {/* ── Dashboard Header ────────────────────────────────────────────── */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-3 border-b border-border">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-xl md:text-2xl font-display font-semibold text-text-primary tracking-tight">
              Real-Time Security Monitoring
            </h1>
            <span className="inline-flex items-center px-2 py-0.5 rounded text-2xs font-mono bg-bg-secondary text-text-secondary border border-border">
              Live Detection Feed
            </span>
          </div>
          <p className="text-xs text-text-muted mt-0.5">
            Monitor ML-based live network threat detections.
          </p>
        </div>

        {/* Header Controls: Time window, last updated, auto-refresh badge, manual refresh */}
        <div className="flex flex-wrap items-center gap-2.5">
          {/* Time window selector */}
          <div className="flex items-center bg-bg-secondary p-0.5 rounded border border-border">
            {TIME_WINDOWS.map((tw) => (
              <button
                key={tw.minutes}
                onClick={() => {
                  setSelectedWindow(tw.minutes);
                  setPage(1);
                }}
                className={`px-2 py-1 text-2xs font-medium rounded transition-colors ${
                  selectedWindow === tw.minutes
                    ? 'bg-accent-emerald text-text-inverse font-semibold shadow-sm'
                    : 'text-text-secondary hover:text-text-primary'
                }`}
              >
                {tw.label}
              </button>
            ))}
          </div>

          {/* Auto-refresh indicator */}
          <div className="hidden sm:flex items-center gap-1 text-2xs text-text-muted bg-bg-secondary px-2 py-1 rounded border border-border">
            <span className="w-1.5 h-1.5 rounded-full bg-accent-emerald" />
            <span>Auto-refresh: 15s</span>
          </div>

          {/* Last updated timestamp */}
          {lastUpdated && (
            <span className="text-2xs text-text-muted font-mono flex items-center gap-1">
              <Clock size={11} />
              {lastUpdated.toLocaleTimeString()}
            </span>
          )}

          {/* Manual refresh button */}
          <button
            onClick={() => fetchData(true)}
            disabled={refreshing}
            className="ck-btn flex items-center gap-1.5 text-xs py-1 px-2.5 bg-bg-secondary hover:bg-bg-elevated border border-border rounded"
            title="Refresh dashboard data"
          >
            <RefreshCw size={12} className={refreshing ? 'animate-spin text-accent-emerald' : ''} />
            <span className="hidden sm:inline">Refresh</span>
          </button>
        </div>
      </div>

      {/* ── Error Banner (if any) ───────────────────────────────────────── */}
      {error && (
        <div className="p-3 bg-status-critical-dim border border-status-critical/30 rounded-md flex items-start gap-2.5 text-xs text-status-critical">
          <AlertTriangle size={16} className="flex-shrink-0 mt-0.5" />
          <div className="flex-1">
            <span className="font-semibold">Detection API Error:</span> {error}
          </div>
          <button onClick={() => fetchData(true)} className="text-2xs underline hover:text-text-primary">
            Retry
          </button>
        </div>
      )}

      {/* ── Initial Loading State ───────────────────────────────────────── */}
      {loading ? (
        <LoadingState message="Loading detection data…" size="lg" />
      ) : (
        <>
          {/* ── KPI Metric Cards (6 Cards) ─────────────────────────────────── */}
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
            {/* Card 1: Total Live Detections */}
            <div className="ck-card p-3 border border-border bg-bg-card rounded-md">
              <div className="flex items-center justify-between text-text-muted">
                <span className="text-2xs uppercase tracking-wider font-semibold">Total Detections</span>
                <ShieldAlert size={14} className="text-text-muted" />
              </div>
              <div className="text-lg md:text-xl font-semibold text-text-primary font-mono mt-1">
                {stats?.total_detections ?? 0}
              </div>
              <div className="text-2xs text-text-muted mt-0.5">Non-benign flows</div>
            </div>

            {/* Card 2: BruteForce Detections */}
            <div className="ck-card p-3 border border-border bg-bg-card rounded-md">
              <div className="flex items-center justify-between text-text-muted">
                <span className="text-2xs uppercase tracking-wider font-semibold">Brute Force</span>
                <Crosshair size={14} className="text-[#984E43]" />
              </div>
              <div className="text-lg md:text-xl font-semibold text-text-primary font-mono mt-1">
                {stats?.class_distribution?.BruteForce ?? 0}
              </div>
              <div className="text-2xs text-text-muted mt-0.5">Authentication probes</div>
            </div>

            {/* Card 3: DDoS Detections */}
            <div className="ck-card p-3 border border-border bg-bg-card rounded-md">
              <div className="flex items-center justify-between text-text-muted">
                <span className="text-2xs uppercase tracking-wider font-semibold">DDoS Volumetric</span>
                <Zap size={14} className="text-[#9A713D]" />
              </div>
              <div className="text-lg md:text-xl font-semibold text-text-primary font-mono mt-1">
                {stats?.class_distribution?.DDoS ?? 0}
              </div>
              <div className="text-2xs text-text-muted mt-0.5">High-volume streams</div>
            </div>

            {/* Card 4: Port Scan Detections */}
            <div className="ck-card p-3 border border-border bg-bg-card rounded-md">
              <div className="flex items-center justify-between text-text-muted">
                <span className="text-2xs uppercase tracking-wider font-semibold">Port Scan</span>
                <BarChart3 size={14} className="text-[#65796B]" />
              </div>
              <div className="text-lg md:text-xl font-semibold text-text-primary font-mono mt-1">
                {stats?.class_distribution?.PortScan ?? 0}
              </div>
              <div className="text-2xs text-text-muted mt-0.5">Host reconnaissance</div>
            </div>

            {/* Card 5: Average Prediction Probability */}
            <div className="ck-card p-3 border border-border bg-bg-card rounded-md">
              <div className="flex items-center justify-between text-text-muted">
                <span className="text-2xs uppercase tracking-wider font-semibold">Avg Probability</span>
                <Activity size={14} className="text-text-muted" />
              </div>
              <div className="text-lg md:text-xl font-semibold text-text-primary font-mono mt-1">
                {stats?.average_probability ? `${(stats.average_probability * 100).toFixed(1)}%` : '0.0%'}
              </div>
              <div className="text-2xs text-text-muted mt-0.5">Model output mean</div>
            </div>

            {/* Card 6: Average Inference Latency */}
            <div className="ck-card p-3 border border-border bg-bg-card rounded-md">
              <div className="flex items-center justify-between text-text-muted">
                <span className="text-2xs uppercase tracking-wider font-semibold">Avg Latency</span>
                <Clock size={14} className="text-text-muted" />
              </div>
              <div className="text-lg md:text-xl font-semibold text-text-primary font-mono mt-1">
                {stats?.average_latency_ms ? `${stats.average_latency_ms.toFixed(1)} ms` : '0.0 ms'}
              </div>
              <div className="text-2xs text-text-muted mt-0.5">Inference time</div>
            </div>
          </div>

          {/* ── Charts Grid (Distribution & Loaded Activity) ────────────────── */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Chart 1: Attack Class Distribution */}
            <div className="ck-card p-4 border border-border bg-bg-card rounded-md flex flex-col">
              <div className="flex items-center justify-between mb-2">
                <div className="text-xs font-semibold text-text-primary uppercase tracking-wider">
                  Attack Distribution by Class
                </div>
                <span className="text-2xs text-text-muted font-mono">Window: {selectedWindow}m</span>
              </div>

              {pieData.length === 0 ? (
                <div className="flex-1 flex flex-col items-center justify-center py-10 text-center">
                  <Database size={24} className="text-text-muted/60 mb-2" />
                  <div className="text-xs text-text-secondary">No Attack Distribution Data</div>
                  <div className="text-2xs text-text-muted max-w-xs mt-0.5">
                    No non-benign live detections were recorded within the selected time window.
                  </div>
                </div>
              ) : (
                <div className="h-48 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={pieData}
                        cx="50%"
                        cy="50%"
                        innerRadius="48%"
                        outerRadius="72%"
                        paddingAngle={3}
                        dataKey="value"
                        nameKey="name"
                      >
                        {pieData.map((entry) => (
                          <Cell
                            key={`cell-${entry.name}`}
                            fill={CLASS_COLORS[entry.name] || '#77786C'}
                          />
                        ))}
                      </Pie>
                      <Tooltip {...CustomTooltipStyle} />
                      <Legend
                        verticalAlign="bottom"
                        height={24}
                        formatter={(val) => <span className="text-2xs text-text-secondary">{val}</span>}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>

            {/* Chart 2: Recent Activity (Loaded Detections) */}
            <div className="ck-card p-4 border border-border bg-bg-card rounded-md flex flex-col">
              <div className="flex items-center justify-between mb-1">
                <div className="text-xs font-semibold text-text-primary uppercase tracking-wider">
                  Recent Activity – Currently Loaded Detections
                </div>
                <span className="text-2xs text-text-muted font-mono">{detections.length} flows</span>
              </div>
              <p className="text-2xs text-text-muted mb-2">
                Activity is calculated from the records currently loaded by the dashboard, not a complete historical time-series aggregate.
              </p>

              {activityData.length === 0 ? (
                <div className="flex-1 flex flex-col items-center justify-center py-10 text-center">
                  <Activity size={24} className="text-text-muted/60 mb-2" />
                  <div className="text-xs text-text-secondary">No Loaded Detections</div>
                  <div className="text-2xs text-text-muted max-w-xs mt-0.5">
                    No live detection records match the current filter and window.
                  </div>
                </div>
              ) : (
                <div className="h-44 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={activityData} margin={{ top: 8, right: 10, left: -20, bottom: 0 }}>
                      <CartesianGrid stroke="#E3DECE" strokeDasharray="3 3" vertical={false} />
                      <XAxis dataKey="time" tick={{ fill: '#77786C', fontSize: 9 }} tickLine={false} axisLine={false} />
                      <YAxis tick={{ fill: '#77786C', fontSize: 9 }} tickLine={false} axisLine={false} allowDecimals={false} />
                      <Tooltip {...CustomTooltipStyle} />
                      <Area
                        type="monotone"
                        dataKey="count"
                        name="Flows"
                        stroke="#435B46"
                        fill="rgba(67,91,70,0.18)"
                        strokeWidth={1.5}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          {/* ── Live Detection Table Section ─────────────────────────────────── */}
          <div className="ck-card border border-border bg-bg-card rounded-md overflow-hidden">
            {/* Table header & Class filter */}
            <div className="p-3.5 border-b border-border flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <div className="text-xs font-semibold text-text-primary uppercase tracking-wider">
                  Live Detected Flows
                </div>
                <div className="text-2xs text-text-muted">
                  Showing {detections.length} of {totalDetectionsCount} detections
                </div>
              </div>

              {/* Class Filter Tabs */}
              <div className="flex items-center gap-1.5 bg-bg-secondary p-0.5 rounded border border-border text-2xs">
                <span className="text-text-muted px-1.5 flex items-center gap-1">
                  <Filter size={10} /> Filter:
                </span>
                {PREDICTED_CLASSES.map((cls) => (
                  <button
                    key={cls}
                    onClick={() => {
                      setSelectedClass(cls);
                      setPage(1);
                    }}
                    className={`px-2 py-0.5 rounded transition-colors ${
                      selectedClass === cls
                        ? 'bg-accent-emerald text-text-inverse font-semibold'
                        : 'text-text-secondary hover:text-text-primary'
                    }`}
                  >
                    {cls}
                  </button>
                ))}
              </div>
            </div>

            {/* Table body */}
            <div className="overflow-x-auto">
              {detections.length === 0 ? (
                <div className="py-12">
                  <EmptyState
                    icon={ShieldAlert}
                    title="No Live Detections Found"
                    description="No live detections recorded during the selected time window."
                  />
                </div>
              ) : (
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-border bg-bg-secondary/40 text-text-muted text-2xs uppercase tracking-wider font-semibold">
                      <th className="py-2.5 px-3">Flow UUID</th>
                      <th className="py-2.5 px-3">Attack Class</th>
                      <th className="py-2.5 px-3">Probability</th>
                      <th className="py-2.5 px-3">Detection Time</th>
                      <th className="py-2.5 px-3">Inference Latency</th>
                      <th className="py-2.5 px-3">Model Hash</th>
                      <th className="py-2.5 px-3 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {detections.map((row) => (
                      <tr key={row.id || row.flow_uuid} className="hover:bg-bg-elevated/40 transition-colors">
                        {/* Flow UUID with copy button */}
                        <td className="py-2 px-3 font-mono text-2xs text-text-primary">
                          <div className="flex items-center gap-1.5">
                            <span title={row.flow_uuid}>
                              {row.flow_uuid ? `${row.flow_uuid.slice(0, 8)}…${row.flow_uuid.slice(-6)}` : '—'}
                            </span>
                            <button
                              onClick={() => handleCopy(row.flow_uuid, row.flow_uuid)}
                              className="text-text-muted hover:text-text-primary p-0.5 rounded"
                              title="Copy full UUID"
                            >
                              {copiedId === row.flow_uuid ? (
                                <Check size={11} className="text-status-safe" />
                              ) : (
                                <Copy size={11} />
                              )}
                            </button>
                          </div>
                        </td>

                        {/* Attack Class Badge */}
                        <td className="py-2 px-3">
                          <span
                            className="inline-flex items-center px-2 py-0.5 rounded text-2xs font-semibold"
                            style={{
                              backgroundColor: `${CLASS_COLORS[row.predicted_class] || '#77786C'}15`,
                              color: CLASS_COLORS[row.predicted_class] || '#596055',
                              border: `1px solid ${CLASS_COLORS[row.predicted_class] || '#77786C'}35`,
                            }}
                          >
                            {row.predicted_class}
                          </span>
                        </td>

                        {/* Prediction Probability */}
                        <td className="py-2 px-3 font-mono text-xs">
                          {row.predicted_class_probability !== undefined && row.predicted_class_probability !== null
                            ? `${(row.predicted_class_probability * 100).toFixed(1)}%`
                            : '—'}
                        </td>

                        {/* Timestamp */}
                        <td className="py-2 px-3 font-mono text-2xs text-text-secondary whitespace-nowrap">
                          {row.detected_at ? new Date(row.detected_at).toLocaleString() : '—'}
                        </td>

                        {/* Latency */}
                        <td className="py-2 px-3 font-mono text-2xs text-text-secondary">
                          {row.latency_ms !== undefined && row.latency_ms !== null
                            ? `${row.latency_ms.toFixed(2)} ms`
                            : '—'}
                        </td>

                        {/* Model Hash */}
                        <td className="py-2 px-3 font-mono text-2xs text-text-muted">
                          <div className="flex items-center gap-1.5">
                            <span title={row.model_sha256}>
                              {row.model_sha256 ? `${row.model_sha256.slice(0, 8)}…` : '—'}
                            </span>
                            {row.model_sha256 && (
                              <button
                                onClick={() => handleCopy(row.model_sha256, `hash-${row.id}`)}
                                className="text-text-muted hover:text-text-primary p-0.5 rounded"
                                title="Copy Model SHA-256"
                              >
                                {copiedId === `hash-${row.id}` ? (
                                  <Check size={11} className="text-status-safe" />
                                ) : (
                                  <Copy size={11} />
                                )}
                              </button>
                            )}
                          </div>
                        </td>

                        {/* Actions: Escalate to Security Alert */}
                        <td className="py-2 px-3 text-right">
                          <button
                            onClick={() => handleEscalateFlow(row)}
                            disabled={escalatingUuid === row.flow_uuid}
                            className="ck-btn py-1 px-2 text-2xs flex items-center gap-1 ml-auto font-medium disabled:opacity-40 hover:border-accent-emerald hover:text-accent-emerald transition-colors"
                            title="Escalate flow to Security Alert"
                          >
                            {escalatingUuid === row.flow_uuid ? (
                              <RefreshCw size={10} className="animate-spin text-accent-emerald" />
                            ) : (
                              <ShieldAlert size={11} className="text-status-warning" />
                            )}
                            <span>{escalatingUuid === row.flow_uuid ? 'Escalating…' : 'Escalate'}</span>
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>

            {/* Pagination Controls */}
            {totalDetectionsCount > PAGE_SIZE && (
              <div className="p-3 border-t border-border flex items-center justify-between text-xs text-text-secondary bg-bg-secondary/30">
                <div>
                  Page <span className="font-semibold text-text-primary">{page}</span> of{' '}
                  <span className="font-semibold text-text-primary">{totalPages}</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    disabled={page === 1}
                    className="ck-btn py-1 px-2 flex items-center gap-1 text-2xs border border-border rounded disabled:opacity-40"
                  >
                    <ChevronLeft size={12} /> Previous
                  </button>
                  <button
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    disabled={page === totalPages}
                    className="ck-btn py-1 px-2 flex items-center gap-1 text-2xs border border-border rounded disabled:opacity-40"
                  >
                    Next <ChevronRight size={12} />
                  </button>
                </div>
              </div>
            )}
          </div>
        </>
      )}

      {/* ── Escalation Result Modal ─────────────────────────────────────── */}
      {escalatedAlert && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-xs flex items-center justify-center z-50 p-4">
          <div className="ck-card border-border bg-bg-card max-w-md w-full p-4 rounded shadow-xl space-y-3 animate-scale-up">
            <div className="flex items-center justify-between pb-2 border-b border-border">
              <h4 className="text-sm font-semibold text-text-primary flex items-center gap-2">
                <ShieldAlert size={16} className="text-accent-emerald" />
                <span>{escalatedAlert.isDuplicate ? 'Alert Already Exists' : 'Alert Escalated Successfully'}</span>
              </h4>
              <button
                onClick={() => setEscalatedAlert(null)}
                className="text-text-muted hover:text-text-primary p-1"
              >
                <X size={15} />
              </button>
            </div>

            <p className="text-xs text-text-secondary">
              {escalatedAlert.message}
            </p>

            <div className="ck-card p-3 bg-bg-secondary rounded border border-border text-xs space-y-1.5 font-mono">
              <div className="flex justify-between">
                <span className="text-text-muted">Alert ID:</span>
                <span className="font-bold text-accent-emerald">#{escalatedAlert.id}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-text-muted">Prediction:</span>
                <span className="font-semibold text-text-primary">{escalatedAlert.prediction}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-text-muted">Severity:</span>
                <span className="uppercase text-status-warning font-semibold">{escalatedAlert.severity}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-text-muted">Status:</span>
                <span className="uppercase text-text-secondary">{escalatedAlert.status}</span>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-border">
              <button
                onClick={() => setEscalatedAlert(null)}
                className="ck-btn py-1 px-3 text-xs"
              >
                Close
              </button>
              <button
                onClick={() => {
                  setEscalatedAlert(null);
                  navigate('/alerts');
                }}
                className="ck-btn-primary py-1 px-3 text-xs flex items-center gap-1.5"
              >
                <span>View Alert in Queue</span>
                <ArrowUpRight size={12} />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
