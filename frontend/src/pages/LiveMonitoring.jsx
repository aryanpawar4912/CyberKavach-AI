import React, { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle } from 'lucide-react';
import { detectionService } from '../services/detectionService';
import { alertService, networkService } from '../services/otherServices';
import { useApp } from '../context/AppContext';
import { LoadingState } from '../components/common/States';

import MonitoringHeader from '../components/monitoring/MonitoringHeader';
import MonitoringStats from '../components/monitoring/MonitoringStats';
import TrafficChart from '../components/monitoring/TrafficChart';
import DetectionFeed from '../components/monitoring/DetectionFeed';
import DetectionEscalationModal from '../components/monitoring/DetectionEscalationModal';
import BehavioralAlertsPanel from '../components/monitoring/BehavioralAlertsPanel';
import CapturePipelineStrip from '../components/monitoring/CapturePipelineStrip';

const TIME_WINDOWS = [
  { label: '15M', minutes: 15 },
  { label: '30M', minutes: 30 },
  { label: '60M', minutes: 60 },
  { label: '6H', minutes: 360 },
  { label: '24H', minutes: 1440 },
];

const PREDICTED_CLASSES = ['All', 'BruteForce', 'DDoS', 'PortScan'];
const PAGE_SIZE = 25;

export default function LiveMonitoring() {
  // State: Filters and window
  const [selectedWindow, setSelectedWindow] = useState(60);
  const [selectedClass, setSelectedClass] = useState('All');
  const [page, setPage] = useState(1);

  // State: Backend Data
  const [stats, setStats] = useState(null);
  const [detections, setDetections] = useState([]);
  const [totalDetectionsCount, setTotalDetectionsCount] = useState(0);
  const [captureStatus, setCaptureStatus] = useState(null);
  const [queueMetrics, setQueueMetrics] = useState(null);
  const [behavioralAlerts, setBehavioralAlerts] = useState([]);
  const [behavioralTotalCount, setBehavioralTotalCount] = useState(0);

  // State: Telemetry and Lifecycle UI
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [copiedId, setCopiedId] = useState(null);
  const [escalatingUuid, setEscalatingUuid] = useState(null);
  const [escalatedAlert, setEscalatedAlert] = useState(null);

  const navigate = useNavigate();
  const { addNotification, systemStatus } = useApp();

  // Lifecycle refs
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

  // Escalate flow into SecurityAlert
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
    const currentRequestId = ++requestIdRef.current;

    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    const controller = new AbortController();
    abortControllerRef.current = controller;

    if (isManual) {
      setRefreshing(true);
    }

    try {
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

      const [statsData, detectionsData, capData, qData, behData] = await Promise.all([
        detectionService.getLiveDetectionStats(
          { window_minutes: selectedWindow },
          { signal: controller.signal }
        ),
        detectionService.getLiveDetections(
          listParams,
          { signal: controller.signal }
        ),
        networkService.monitorStatus({ signal: controller.signal }).catch(() => null),
        networkService.queueMetrics({ signal: controller.signal }).catch(() => null),
        networkService.behavioralAlerts({ window_minutes: selectedWindow }, { signal: controller.signal }).catch(() => null),
      ]);

      if (isMountedRef.current && currentRequestId === requestIdRef.current) {
        setStats(statsData);
        setDetections(detectionsData.results || []);
        setTotalDetectionsCount(detectionsData.count || 0);
        setCaptureStatus(capData);
        setQueueMetrics(qData);
        setBehavioralAlerts(behData?.results || []);
        setBehavioralTotalCount(behData?.total_count || 0);
        setError(null);
        setLastUpdated(new Date());
      }
    } catch (err) {
      if (err.name === 'CanceledError' || err.code === 'ERR_CANCELED') {
        return;
      }
      if (isMountedRef.current && currentRequestId === requestIdRef.current) {
        setError(err.response?.data?.error || err.message || 'Failed to fetch live detection telemetry.');
      }
    } finally {
      if (isMountedRef.current && currentRequestId === requestIdRef.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, [selectedWindow, selectedClass, page]);

  // Initial and reactive fetch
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

  // Periodic 15s refresh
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

  // Pie chart class distribution
  const pieData = useMemo(() => {
    if (!stats?.class_distribution) return [];
    return Object.entries(stats.class_distribution)
      .map(([name, value]) => ({ name, value }))
      .filter((item) => item.value > 0);
  }, [stats]);

  // Activity timeline based on 5-minute buckets
  const activityData = useMemo(() => {
    if (!detections || detections.length === 0) return [];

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

    const sortedBucketKeys = Array.from(bucketMap.keys()).sort((a, b) => a - b);
    const nowTime = Date.now();
    const isMultiDay = selectedWindow > 720;

    return sortedBucketKeys.map((bucketKey) => {
      const entry = bucketMap.get(bucketKey);
      const dt = new Date(bucketKey);

      let timeLabel = `${dt.getHours().toString().padStart(2, '0')}:${dt.getMinutes().toString().padStart(2, '0')}`;
      if (isMultiDay || dt.toDateString() !== new Date(nowTime).toDateString()) {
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
      {/* ── 1. Page Header ── */}
      <MonitoringHeader
        systemStatus={systemStatus}
        captureStatus={captureStatus}
        queueMetrics={queueMetrics}
        selectedWindow={selectedWindow}
        timeWindows={TIME_WINDOWS}
        onSelectWindow={(w) => {
          setSelectedWindow(w);
          setPage(1);
        }}
        lastUpdated={lastUpdated}
        refreshing={refreshing}
        onRefresh={() => fetchData(true)}
      />

      {/* ── Capture Status Error Banner ── */}
      {captureStatus?.last_error && (
        <div className="p-3 bg-status-warning-dim/50 border border-status-warning/30 rounded-md flex items-start gap-2.5 text-xs text-status-warning font-mono">
          <AlertTriangle size={15} className="flex-shrink-0 mt-0.5" />
          <div className="flex-1">
            <span className="font-bold">{captureStatus.status}:</span> {captureStatus.last_error}
          </div>
        </div>
      )}

      {/* ── Error Banner ── */}
      {error && (
        <div className="p-3 bg-status-critical-dim/60 border border-status-critical/30 rounded-md flex items-start gap-2.5 text-xs text-status-critical font-mono">
          <AlertTriangle size={15} className="flex-shrink-0 mt-0.5" />
          <div className="flex-1">
            <span className="font-bold">TELEMETRY ERROR:</span> {error}
          </div>
          <button
            type="button"
            onClick={() => fetchData(true)}
            className="text-2xs underline hover:text-text-primary"
          >
            RETRY
          </button>
        </div>
      )}

      {/* ── Initial Loading State ── */}
      {loading ? (
        <LoadingState message="Connecting to live detection telemetry pipeline…" size="lg" />
      ) : (
        <>
          {/* ── 2. Honest Capture & Inference Pipeline Telemetry ── */}
          <CapturePipelineStrip
            captureStatus={captureStatus}
            queueMetrics={queueMetrics}
            behavioralTotalCount={behavioralTotalCount}
          />

          {/* ── 3. Telemetry KPI Metric Cards ── */}
          <MonitoringStats stats={stats} />

          {/* ── 3. Traffic & Distribution Visualizations ── */}
          <TrafficChart
            pieData={pieData}
            activityData={activityData}
            selectedWindow={selectedWindow}
            detectionsCount={detections.length}
          />

          {/* ── 4. Live Detection Feed & Paging ── */}
          <DetectionFeed
            detections={detections}
            totalCount={totalDetectionsCount}
            selectedClass={selectedClass}
            predictedClasses={PREDICTED_CLASSES}
            onSelectClass={(cls) => {
              setSelectedClass(cls);
              setPage(1);
            }}
            page={page}
            pageSize={PAGE_SIZE}
            totalPages={totalPages}
            onPageChange={setPage}
            copiedId={copiedId}
            onCopy={handleCopy}
            escalatingUuid={escalatingUuid}
            onEscalate={handleEscalateFlow}
          />

          {/* ── 4b. Behavioral PortScan Heuristic Alerts (Non-ML) ── */}
          <BehavioralAlertsPanel
            alerts={behavioralAlerts}
            totalCount={behavioralTotalCount}
            selectedWindow={selectedWindow}
          />
        </>
      )}

      {/* ── 5. Escalation Result Modal ── */}
      <DetectionEscalationModal
        escalatedAlert={escalatedAlert}
        onClose={() => setEscalatedAlert(null)}
        onNavigateAlerts={() => {
          setEscalatedAlert(null);
          navigate('/alerts');
        }}
      />
    </div>
  );
}
