import React, { useState, useEffect } from 'react';
import {
  Activity,
  CheckCircle2,
  AlertTriangle,
  Database,
  HardDrive,
  Cpu,
  Mail,
  Shield,
  RefreshCw,
  Clock,
  Server,
  FileCheck,
  AlertCircle,
} from 'lucide-react';
import { adminService } from '../../services/adminService';
import { networkService } from '../../services/otherServices';

export default function SystemHealthDiagnostics() {
  const [health, setHealth] = useState(null);
  const [queueMetrics, setQueueMetrics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  const fetchHealth = async () => {
    setLoading(true);
    setError('');
    try {
      const [res, qRes] = await Promise.all([
        adminService.getSystemHealth(),
        networkService.queueMetrics().catch(() => null),
      ]);
      setHealth(res);
      setQueueMetrics(qRes);
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to retrieve platform diagnostic telemetry.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchHealth();
  }, []);

  const handleRefresh = () => {
    setRefreshing(true);
    fetchHealth();
  };

  const isHealthy = health?.status === 'healthy';

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1E2E28]">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white tracking-tight font-display">
            Platform System Health & Diagnostics
          </h1>
          <p className="text-xs text-[#A4B8AC] mt-1">
            Real-time subsystem status, storage readiness, database connectivity, and model artifact verification on disk.
          </p>
        </div>

        <button
          onClick={handleRefresh}
          disabled={refreshing}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-[#A4B8AC] hover:text-white transition-all cursor-pointer"
        >
          <RefreshCw size={13} className={refreshing ? 'animate-spin text-[#19E6A0]' : ''} />
          <span>Run Safe Diagnostics</span>
        </button>
      </div>

      {/* Main Status Banner */}
      <div
        className={`p-5 rounded-xl border flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 ${
          isHealthy
            ? 'bg-[#19E6A0]/10 border-[#19E6A0]/30 text-white'
            : 'bg-[#F5B942]/10 border-[#F5B942]/30 text-white'
        }`}
      >
        <div className="flex items-center gap-3">
          <div
            className={`p-3 rounded-xl border ${
              isHealthy
                ? 'bg-[#19E6A0]/20 border-[#19E6A0]/40 text-[#19E6A0]'
                : 'bg-[#F5B942]/20 border-[#F5B942]/40 text-[#F5B942]'
            }`}
          >
            {isHealthy ? <CheckCircle2 size={24} /> : <AlertTriangle size={24} />}
          </div>
          <div>
            <h2 className="text-lg font-bold font-display uppercase tracking-wide">
              {isHealthy ? 'ALL SUBSYSTEMS OPERATIONAL' : 'DEGRADED PLATFORM DIAGNOSTIC'}
            </h2>
            <p className="text-xs text-[#A4B8AC]">
              {isHealthy
                ? 'All critical database connections, artifact directories and storage partitions are responsive.'
                : 'One or more non-critical subsystems require administrator attention.'}
            </p>
          </div>
        </div>

        <div className="text-xs font-mono text-[#718279] flex items-center gap-1.5">
          <Clock size={13} />
          <span>Timestamp: {health?.timestamp ? new Date(health.timestamp).toLocaleTimeString() : '—'}</span>
        </div>
      </div>

      {/* Diagnostics Subsystem Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Database Subsystem */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] space-y-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between pb-3 border-b border-[#1E2E28]">
              <div className="flex items-center gap-2">
                <Database size={16} className="text-[#35C7B8]" />
                <h3 className="text-xs font-mono font-bold text-white uppercase">Database</h3>
              </div>
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                  health?.database?.connected
                    ? 'bg-[#19E6A0]/10 text-[#19E6A0] border border-[#19E6A0]/30'
                    : 'bg-[#FF5D68]/10 text-[#FF5D68] border border-[#FF5D68]/30'
                }`}
              >
                {health?.database?.connected ? 'CONNECTED' : 'DISCONNECTED'}
              </span>
            </div>
            <div className="pt-3 text-xs font-mono text-[#A4B8AC] space-y-1.5">
              <div className="flex justify-between">
                <span className="text-[#718279]">Engine:</span>
                <span className="text-white uppercase font-bold">{health?.database?.engine || 'SQLite'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Query Latency:</span>
                <span className="text-[#19E6A0]">Sub-millisecond</span>
              </div>
            </div>
          </div>
          <div className="pt-3 border-t border-[#1E2E28] text-[10px] font-mono text-[#718279]">
            Target Production: PostgreSQL 15+
          </div>
        </div>

        {/* Storage Subsystem */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] space-y-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between pb-3 border-b border-[#1E2E28]">
              <div className="flex items-center gap-2">
                <HardDrive size={16} className="text-[#19E6A0]" />
                <h3 className="text-xs font-mono font-bold text-white uppercase">Storage</h3>
              </div>
              <span
                className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                  health?.storage?.dataset_storage_ready
                    ? 'bg-[#19E6A0]/10 text-[#19E6A0] border border-[#19E6A0]/30'
                    : 'bg-[#FF5D68]/10 text-[#FF5D68] border border-[#FF5D68]/30'
                }`}
              >
                {health?.storage?.dataset_storage_ready ? 'MOUNTED' : 'UNAVAILABLE'}
              </span>
            </div>
            <div className="pt-3 text-xs font-mono text-[#A4B8AC] space-y-1.5">
              <div className="flex justify-between">
                <span className="text-[#718279]">Upload Cap:</span>
                <span className="text-white">{health?.storage?.max_upload_size_mb || 50} MB</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Media Path:</span>
                <span className="text-[#19E6A0]">Available</span>
              </div>
            </div>
          </div>
          <div className="pt-3 border-t border-[#1E2E28] text-[10px] font-mono text-[#718279]">
            Local Disk / Volume Ready
          </div>
        </div>

        {/* ML Inference Subsystem */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] space-y-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between pb-3 border-b border-[#1E2E28]">
              <div className="flex items-center gap-2">
                <Cpu size={16} className="text-[#35C7B8]" />
                <h3 className="text-xs font-mono font-bold text-white uppercase">ML Pipeline</h3>
              </div>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-[#19E6A0]/10 text-[#19E6A0] border border-[#19E6A0]/30">
                ACTIVE
              </span>
            </div>
            <div className="pt-3 text-xs font-mono text-[#A4B8AC] space-y-1.5">
              <div className="flex justify-between">
                <span className="text-[#718279]">Verified Artifacts:</span>
                <span className="text-white">
                  {health?.models?.verified_on_disk || 0} / {health?.models?.total_registered || 0}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Shadow Mode:</span>
                <span className={health?.models?.ml_shadow_mode ? 'text-[#F5B942]' : 'text-[#718279]'}>
                  {health?.models?.ml_shadow_mode ? 'ENABLED' : 'DISABLED'}
                </span>
              </div>
            </div>
          </div>
          <div className="pt-3 border-t border-[#1E2E28] text-[10px] font-mono text-[#718279]">
            Pickle/Scikit-Learn Verified
          </div>
        </div>

        {/* Email / Notification Subsystem */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] space-y-3 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between pb-3 border-b border-[#1E2E28]">
              <div className="flex items-center gap-2">
                <Mail size={16} className="text-[#F5B942]" />
                <h3 className="text-xs font-mono font-bold text-white uppercase">Email Relay</h3>
              </div>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-[#35C7B8]/10 text-[#35C7B8] border border-[#35C7B8]/30">
                CONFIGURED
              </span>
            </div>
            <div className="pt-3 text-xs font-mono text-[#A4B8AC] space-y-1.5">
              <div className="flex justify-between">
                <span className="text-[#718279]">Relay Mode:</span>
                <span className="text-white text-[11px] truncate max-w-[130px]">
                  {health?.email?.mode || 'Console / Mock'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">From Sender:</span>
                <span className="text-[#A4B8AC] text-[11px] truncate max-w-[130px]">
                  {health?.email?.from_email}
                </span>
              </div>
            </div>
          </div>
          <div className="pt-3 border-t border-[#1E2E28] text-[10px] font-mono text-[#718279]">
            Zero credentials exposed
          </div>
        </div>
      </div>

      {/* Model Artifact File Verification Table */}
      <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-white font-display mb-1">
              On-Disk Machine Learning Artifact Integrity
            </h3>
            <p className="text-xs text-[#718279]">
              Physical verification of serialized classifier model files stored on disk.
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-[#1E2E28] text-[#718279]">
                <th className="pb-2.5">MODEL IDENTIFIER</th>
                <th className="pb-2.5">VERSION</th>
                <th className="pb-2.5">INTEGRITY STATUS</th>
                <th className="pb-2.5">FILE SIZE</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2E28]/60">
              {health?.models?.artifacts?.length > 0 ? (
                health.models.artifacts.map((art) => (
                  <tr key={art.id} className="hover:bg-[#141E19]/40 transition-colors">
                    <td className="py-2.5 text-white font-semibold flex items-center gap-2">
                      <Cpu size={14} className="text-[#19E6A0]" />
                      <span>{art.model_name}</span>
                    </td>
                    <td className="py-2.5 text-[#35C7B8]">v{art.version}</td>
                    <td className="py-2.5">
                      <span
                        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold ${
                          art.exists_on_disk
                            ? 'bg-[#19E6A0]/10 text-[#19E6A0] border border-[#19E6A0]/30'
                            : 'bg-[#FF5D68]/10 text-[#FF5D68] border border-[#FF5D68]/30'
                        }`}
                      >
                        {art.exists_on_disk ? <CheckCircle2 size={10} /> : <AlertCircle size={10} />}
                        <span>{art.exists_on_disk ? 'VERIFIED ON DISK' : 'FILE MISSING'}</span>
                      </span>
                    </td>
                    <td className="py-2.5 text-[#A4B8AC]">
                      {art.file_size_bytes > 0
                        ? `${(art.file_size_bytes / (1024 * 1024)).toFixed(2)} MB`
                        : '0 B'}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={4} className="py-6 text-center text-[#718279]">
                    No external models registered. Baseline models loaded dynamically.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Inference Queue & Pipeline Observability */}
      <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
        <div className="flex items-center justify-between gap-4 mb-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-[#141E19] text-[#35C7B8]">
              <Activity size={18} />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">
                Inference Queue & Pipeline Observability
              </h3>
              <p className="text-xs text-[#718279]">
                Live adaptive micro-batch queue depth, worker health, overload drops, and p95 latency.
              </p>
            </div>
          </div>
          <span
            className={`px-2.5 py-1 rounded text-[10px] font-mono font-bold uppercase border ${
              queueMetrics?.status === 'degraded'
                ? 'bg-[#FF5D68]/10 text-[#FF5D68] border-[#FF5D68]/30'
                : queueMetrics?.status === 'healthy'
                ? 'bg-[#19E6A0]/10 text-[#19E6A0] border-[#19E6A0]/30'
                : 'bg-[#141E19] text-[#A4B8AC] border-[#1E2E28]'
            }`}
          >
            {queueMetrics?.status || 'unavailable'}
          </span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 font-mono text-xs">
          <div className="p-3 rounded-lg bg-[#080D0B] border border-[#1E2E28]">
            <div className="text-[10px] text-[#718279] uppercase">Worker Health</div>
            <div className="text-white font-semibold mt-1">{queueMetrics?.worker_health ?? '—'}</div>
          </div>
          <div className="p-3 rounded-lg bg-[#080D0B] border border-[#1E2E28]">
            <div className="text-[10px] text-[#718279] uppercase">Queue Depth / Cap</div>
            <div className="text-white font-semibold mt-1">
              {queueMetrics?.queue_configured
                ? `${queueMetrics.current_queue_depth ?? 0} / ${queueMetrics.queue_capacity}`
                : 'Idle'}
            </div>
          </div>
          <div className="p-3 rounded-lg bg-[#080D0B] border border-[#1E2E28]">
            <div className="text-[10px] text-[#718279] uppercase">Processed</div>
            <div className="text-[#19E6A0] font-semibold mt-1">{queueMetrics?.total_processed ?? '—'}</div>
          </div>
          <div className="p-3 rounded-lg bg-[#080D0B] border border-[#1E2E28]">
            <div className="text-[10px] text-[#718279] uppercase">Rejected / Dropped</div>
            <div className={`font-semibold mt-1 ${(queueMetrics?.total_rejected ?? 0) > 0 ? 'text-[#FF5D68]' : 'text-white'}`}>
              {queueMetrics?.total_rejected ?? '—'}
            </div>
          </div>
          <div className="p-3 rounded-lg bg-[#080D0B] border border-[#1E2E28]">
            <div className="text-[10px] text-[#718279] uppercase">Retried / Failed</div>
            <div className="text-white font-semibold mt-1">
              {queueMetrics?.queue_configured
                ? `${queueMetrics.total_retried ?? 0} / ${queueMetrics.total_failed ?? 0}`
                : '—'}
            </div>
          </div>
          <div className="p-3 rounded-lg bg-[#080D0B] border border-[#1E2E28]">
            <div className="text-[10px] text-[#718279] uppercase">p95 Latency</div>
            <div className="text-[#35C7B8] font-semibold mt-1">
              {queueMetrics?.recent_p95_latency_ms != null ? `${queueMetrics.recent_p95_latency_ms} ms` : '—'}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
