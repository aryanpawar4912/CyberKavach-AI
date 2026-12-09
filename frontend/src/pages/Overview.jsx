import React, { useCallback, useEffect, useMemo, useState, lazy, Suspense } from 'react';
import { Activity, AlertTriangle, Database, RefreshCw, Shield, Cpu, Radio, Radar } from 'lucide-react';
import { ActivityChart, ThreatBarChart, ThreatDonut } from '../components/charts/Charts';
import { EmptyState, ErrorState, LoadingState } from '../components/common/States';
import { AnimatedCounter, SkeletonCard, SocCard, SocPageHeader } from '../components/common/SocPrimitives';
import { dashboardService } from '../services/dashboardService';
import { datasetService } from '../services/datasetService';

const CyberEarthGlobe = lazy(() => import('../components/globe/CyberEarthGlobe'));

const cardClass = 'ck-card p-4';

function formatCount(value) {
  return Number.isFinite(value) ? value.toLocaleString() : 'N/A';
}

function DataPanel({ title, children }) {
  return (
    <section className={cardClass}>
      <h2 className="mb-3 text-sm font-semibold text-text-primary">{title}</h2>
      {children}
    </section>
  );
}

export default function Overview() {
  const [summary, setSummary] = useState(null);
  const [activity, setActivity] = useState([]);
  const [distribution, setDistribution] = useState([]);
  const [categories, setCategories] = useState([]);
  const [alerts, setAlerts] = useState(null);
  const [recent, setRecent] = useState(null);
  const [datasets, setDatasets] = useState([]);
  const [datasetId, setDatasetId] = useState('');
  const [days, setDays] = useState(14);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [refreshKey, setRefreshKey] = useState(0);

  const query = useMemo(() => datasetId ? { dataset_id: datasetId } : {}, [datasetId]);
  const loadDashboard = useCallback(async (signal) => {
    setLoading(true);
    setError('');
    setSummary(null);
    setActivity([]);
    setDistribution([]);
    setCategories([]);
    setAlerts(null);
    setRecent(null);
    try {
      const results = await Promise.allSettled([
        dashboardService.getSummary({ params: query, signal }),
        dashboardService.getActivity(days, { params: query, signal }),
        dashboardService.getPredictionDistribution({ params: query, signal }),
        dashboardService.getThreatCategories(query, { signal }),
        dashboardService.getAlertStatistics({ params: query, signal }),
        dashboardService.getRecentDetections({ ...query, limit: 10 }, { signal }),
      ]);

      const [summaryRes, activityRes, distributionRes, categoryRes, alertRes, recentRes] = results;

      if (summaryRes.status === 'fulfilled') setSummary(summaryRes.value);
      if (activityRes.status === 'fulfilled') setActivity(activityRes.value);
      if (distributionRes.status === 'fulfilled') setDistribution(distributionRes.value);
      if (categoryRes.status === 'fulfilled') setCategories(categoryRes.value);
      if (alertRes.status === 'fulfilled') setAlerts(alertRes.value);
      if (recentRes.status === 'fulfilled') setRecent(recentRes.value);

      if (summaryRes.status === 'rejected') {
        const requestError = summaryRes.reason;
        if (requestError?.code !== 'ERR_CANCELED') {
          setError(requestError?.response?.data?.error || 'Dashboard summary data could not be loaded.');
        }
      }
    } catch (requestError) {
      if (requestError.code !== 'ERR_CANCELED') {
        setError(requestError.response?.data?.error || 'Dashboard data could not be loaded.');
      }
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [days, query, refreshKey]);

  useEffect(() => {
    const controller = new AbortController();
    loadDashboard(controller.signal);
    return () => controller.abort();
  }, [loadDashboard]);

  useEffect(() => {
    const controller = new AbortController();
    datasetService.list({ signal: controller.signal })
      .then((response) => setDatasets(response.results || response || []))
      .catch((requestError) => {
        if (requestError.code !== 'ERR_CANCELED') {
          setError(requestError.response?.data?.error || 'Dataset filter options could not be loaded.');
        }
      });
    return () => controller.abort();
  }, []);

  const metricCards = summary ? [
    { label: 'Records analysed', value: summary.total_records, icon: Activity, definition: 'Persisted detection records in the selected dataset scope.' },
    { label: 'Benign predictions', value: summary.benign, icon: Shield, definition: 'Saved predictions labelled benign, normal, or 0.' },
    { label: 'Suspicious predictions', value: summary.suspicious, icon: AlertTriangle, definition: 'Saved labels supported by a trained model target class; unknown labels are not included.' },
    { label: 'Unclassified predictions', value: summary.unclassified, icon: Activity, definition: 'Saved predictions not classified as benign or as a supported threat class.' },
    { label: 'Active alerts', value: summary.active_alerts, icon: AlertTriangle, definition: 'Persisted alerts whose status is new or investigating.' },
    { label: 'Datasets processed', value: summary.datasets_processed, icon: Database, definition: 'Successfully processed datasets in the selected scope.' },
    { label: 'Available model artifacts', value: summary.available_models, icon: Cpu, definition: 'Stored models whose artifact file exists; this does not mean the model is loaded.' },
  ] : [];

  const categoryChartData = categories.map(({ name, value }) => ({ category: name, count: value }));
  const alertChartData = (alerts?.by_severity || []).map(({ severity, count }) => ({
    category: severity,
    count,
  }));
  const alertStatusChartData = (alerts?.by_status || []).map(({ status, count }) => ({
    category: status,
    count,
  }));
  const updatedAt = summary?.last_updated
    ? new Date(summary.last_updated).toLocaleString()
    : null;

  const liveTel = summary?.live_telemetry || null;
  const latestSess = liveTel?.latest_capture_session || null;
  const activeModel = liveTel?.active_live_model || null;

  return (
    <div className="flex h-full flex-col overflow-hidden bg-bg-primary text-text-primary">
      <SocPageHeader
        title="Security Operations Overview"
        subtitle="Real-time backend aggregates from persisted detections, behavioral alerts, capture sessions, datasets, and governed models."
        badge={
          <span className="ck-badge border-accent-cyan/30 bg-accent-cyan-dim/40 text-accent-cyan font-mono">
            {latestSess?.status || 'NO CAPTURE'}
          </span>
        }
        actions={
          <>
            <label className="text-xs text-text-secondary flex items-center gap-1.5">
              <span>Window</span>
              <select
                value={days}
                onChange={(event) => setDays(Number(event.target.value))}
                className="rounded-lg border border-border bg-bg-card px-2.5 py-1.5 text-xs text-text-primary"
              >
                <option value={7}>7 days</option>
                <option value={14}>14 days</option>
                <option value={30}>30 days</option>
                <option value={90}>90 days</option>
              </select>
            </label>
            <label className="text-xs text-text-secondary flex items-center gap-1.5">
              <span>Dataset</span>
              <select
                value={datasetId}
                onChange={(event) => setDatasetId(event.target.value)}
                className="max-w-44 rounded-lg border border-border bg-bg-card px-2.5 py-1.5 text-xs text-text-primary"
              >
                <option value="">All datasets</option>
                {datasets.map((dataset) => (
                  <option key={dataset.id} value={dataset.id}>{dataset.name}</option>
                ))}
              </select>
            </label>
            <button
              type="button"
              onClick={() => setRefreshKey((key) => key + 1)}
              disabled={loading}
              className="ck-btn flex items-center gap-1.5 text-xs"
            >
              <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
              Refresh
            </button>
          </>
        }
      />

      <main className="flex-1 space-y-4 overflow-y-auto p-4 sm:p-5">
        {updatedAt && (
          <p className="text-right font-mono text-[10px] text-text-muted">Data as of {updatedAt}</p>
        )}
        {error && <ErrorState message={error} onRetry={() => setRefreshKey((key) => key + 1)} />}
        {loading && !summary && (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <SkeletonCard lines={2} />
            <SkeletonCard lines={2} />
            <SkeletonCard lines={2} />
            <SkeletonCard lines={2} />
          </div>
        )}
        {!loading && !error && !summary && (
          <EmptyState title="Dashboard data unavailable" description="The API returned no dashboard summary." />
        )}

        {summary && (
          <>
            <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 md:grid-cols-3 xl:grid-cols-7">
              {metricCards.map(({ label, value, icon: Icon, definition }, idx) => (
                <SocCard key={label} delay={idx * 0.03} className="p-4">
                  <div title={definition}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-medium text-text-secondary">{label}</span>
                      <Icon size={14} className="shrink-0 text-accent-cyan" />
                    </div>
                    <div className="mt-2 font-mono text-xl font-semibold text-text-primary">
                      <AnimatedCounter value={value} />
                    </div>
                  </div>
                </SocCard>
              ))}
            </section>

            {/* Live Capture, Inference & Governance Telemetry (Real Persisted State) */}
            {liveTel && (
              <SocCard className="p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5">
                  <div className="flex items-center gap-2">
                    <Radio size={15} className="text-accent-emerald" />
                    <h2 className="text-sm font-semibold text-text-primary">Live Capture &amp; Inference Telemetry</h2>
                  </div>
                  <span className="font-mono text-[10px] text-text-muted">
                    Persisted CaptureSession + LiveDetection + BehavioralPortScanAlert
                  </span>
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <div className="rounded-lg border border-border/70 bg-bg-secondary/60 p-3">
                    <div className="text-[10px] uppercase tracking-wider text-text-muted">Persisted Live ML Detections</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-text-primary">
                      <AnimatedCounter value={liveTel.live_detections_total} />
                    </div>
                    <div className="mt-1 font-mono text-[10px] text-text-secondary">
                      BruteForce {liveTel.live_detections_by_class?.BruteForce ?? 0} · DDoS {liveTel.live_detections_by_class?.DDoS ?? 0} · PortScan {liveTel.live_detections_by_class?.PortScan ?? 0}
                    </div>
                  </div>
                  <div className="rounded-lg border border-border/70 bg-bg-secondary/60 p-3">
                    <div className="flex items-center justify-between">
                      <span className="text-[10px] uppercase tracking-wider text-text-muted">Behavioral PortScan Alerts</span>
                      <Radar size={13} className="text-status-warning" />
                    </div>
                    <div className="mt-1 font-mono text-lg font-semibold text-status-warning">
                      <AnimatedCounter value={liveTel.behavioral_portscan_alerts_total} />
                    </div>
                    <div className="mt-1 font-mono text-[10px] text-text-muted">Non-ML SYN heuristic</div>
                  </div>
                  <div className="rounded-lg border border-border/70 bg-bg-secondary/60 p-3">
                    <div className="text-[10px] uppercase tracking-wider text-text-muted">Latest Capture Session</div>
                    {latestSess ? (
                      <>
                        <div className="mt-1 flex items-center gap-2 font-mono text-xs font-semibold text-text-primary">
                          <span>{latestSess.status}</span>
                          <span className="text-text-muted">({latestSess.capture_source} / {latestSess.inference_mode})</span>
                        </div>
                        <div className="mt-1 font-mono text-[10px] text-text-secondary">
                          {latestSess.packets_received?.toLocaleString()} pkts · {latestSess.flows_generated?.toLocaleString()} flows · {latestSess.benign_skipped?.toLocaleString()} benign
                        </div>
                      </>
                    ) : (
                      <div className="mt-1 text-xs text-text-muted">No capture session recorded</div>
                    )}
                  </div>
                  <div className="rounded-lg border border-border/70 bg-bg-secondary/60 p-3">
                    <div className="text-[10px] uppercase tracking-wider text-text-muted">Active Live ML Model</div>
                    {activeModel ? (
                      <>
                        <div className="mt-1 truncate font-mono text-xs font-semibold text-accent-emerald">
                          {activeModel.model_name} ({activeModel.model_version})
                        </div>
                        <div className="mt-1 truncate font-mono text-[10px] text-text-muted">
                          SHA-256: {activeModel.artifact_sha256 ? `${activeModel.artifact_sha256.slice(0, 16)}…` : 'N/A'}
                        </div>
                      </>
                    ) : (
                      <div className="mt-1 text-xs text-text-muted">Unavailable</div>
                    )}
                  </div>
                </div>
              </SocCard>
            )}

            {/* Cyber Earth — Global Threat Surface */}
            <section className="w-full">
              <Suspense
                fallback={
                  <div className="w-full h-80 rounded-lg border border-border bg-bg-card flex items-center justify-center">
                    <LoadingState message="Loading Cyber Earth module…" />
                  </div>
                }
              >
                <CyberEarthGlobe />
              </Suspense>
            </section>

            <section className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              <DataPanel title={`Detection activity · ${days} days`}>
                {loading ? <LoadingState size="sm" /> : activity.length
                  ? <ActivityChart data={activity} height={220} />
                  : <EmptyState title="No detections in this interval" description="Activity appears after prediction results are stored." />}
              </DataPanel>
              <DataPanel title="Prediction distribution">
                {loading ? <LoadingState size="sm" /> : distribution.some((item) => item.value > 0)
                  ? <ThreatDonut data={distribution} height={220} />
                  : <EmptyState title="No detections available" description="Distribution is based on saved prediction labels." />}
              </DataPanel>
              <DataPanel title="Observed threat categories">
                {loading ? <LoadingState size="sm" /> : categoryChartData.length
                  ? <ThreatBarChart data={categoryChartData} height={220} />
                  : <EmptyState title="No threat categories recorded" description="Only categories present in stored detections are shown." />}
              </DataPanel>
              <DataPanel title="Persisted alerts by severity and status">
                <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  <div>
                    <h3 className="mb-1 text-[10px] uppercase tracking-wide text-text-secondary">By severity</h3>
                    {loading ? <LoadingState size="sm" /> : alertChartData.length
                      ? <ThreatBarChart data={alertChartData} height={180} />
                      : <EmptyState title="No alerts recorded" description="Severity counts use persisted alerts." />}
                  </div>
                  <div>
                    <h3 className="mb-1 text-[10px] uppercase tracking-wide text-text-secondary">By status</h3>
                    {loading ? <LoadingState size="sm" /> : alertStatusChartData.length
                      ? <ThreatBarChart data={alertStatusChartData} height={180} />
                      : <EmptyState title="No alerts recorded" description="Status counts use persisted alerts." />}
                  </div>
                </div>
                {alerts && (
                  <p className="mt-2 text-[10px] text-text-secondary">
                    {formatCount(alerts.total)} total · {formatCount(alerts.active)} active · grouped by stored severity
                  </p>
                )}
              </DataPanel>
            </section>

            <DataPanel title="Recent detection records">
              {loading ? <LoadingState size="sm" /> : recent?.results?.length ? (
                <div className="overflow-x-auto">
                  <table className="ck-table">
                    <thead>
                      <tr><th>Prediction</th><th>Model</th><th>Dataset</th><th>Source</th><th>Destination</th><th>Timestamp</th></tr>
                    </thead>
                    <tbody>
                      {recent.results.map((record) => (
                        <tr key={record.id}>
                          <td>{record.prediction}</td>
                          <td>{record.model_name}</td>
                          <td>{record.dataset_name || 'N/A'}</td>
                          <td className="font-mono">{record.source_ip || 'N/A'}</td>
                          <td className="font-mono">{record.destination_ip || 'N/A'}</td>
                          <td>{new Date(record.timestamp).toLocaleString()}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <p className="mt-2 text-[10px] text-text-secondary">
                    Showing {recent.results.length} of {formatCount(recent.count)} records.
                  </p>
                </div>
              ) : (
                <EmptyState title="No detections available" description="Saved prediction records will appear here." />
              )}
            </DataPanel>
          </>
        )}
      </main>
    </div>
  );
}
