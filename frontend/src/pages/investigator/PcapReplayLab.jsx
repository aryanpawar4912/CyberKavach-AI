import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  Upload, Play, Pause, Square, Trash2, RefreshCw, ShieldAlert,
  Cpu, FileCode2, AlertTriangle, CheckCircle2, Clock, Activity
} from 'lucide-react';
import { networkService } from '../../services/otherServices';

const STATUS_BADGE = {
  UPLOADED: 'bg-[#35C7B8]/15 text-[#35C7B8] border-[#35C7B8]/30',
  RUNNING: 'bg-[#19E6A0]/15 text-[#19E6A0] border-[#19E6A0]/30',
  PAUSED: 'bg-[#F5B942]/15 text-[#F5B942] border-[#F5B942]/30',
  COMPLETED: 'bg-[#19E6A0]/15 text-[#19E6A0] border-[#19E6A0]/30',
  STOPPED: 'bg-[#718279]/15 text-[#A4B8AC] border-[#1E2E28]',
  FAILED: 'bg-[#FF5D68]/15 text-[#FF5D68] border-[#FF5D68]/30',
};

export default function PcapReplayLab() {
  const [sessions, setSessions] = useState([]);
  const [limits, setLimits] = useState(null);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [busyAction, setBusyAction] = useState('');
  const [speed, setSpeed] = useState(2);
  const [error, setError] = useState('');
  const [infoMsg, setInfoMsg] = useState('');
  const fileRef = useRef(null);

  const loadSessions = useCallback(async () => {
    try {
      const data = await networkService.pcapReplaySessions();
      const list = data.sessions || [];
      setSessions(list);
      setLimits(data.limits || null);
      setSelected((prev) => {
        if (!prev) return list[0] || null;
        return list.find((s) => s.session_id === prev.session_id) || list[0] || null;
      });
    } catch (err) {
      setError(err.response?.data?.error || 'Could not load offline PCAP replay sessions.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSessions();
  }, [loadSessions]);

  // Poll active replay session
  useEffect(() => {
    if (!selected || !['RUNNING', 'PAUSED'].includes(selected.status)) return undefined;
    const timer = window.setInterval(async () => {
      try {
        const res = await networkService.pcapReplayDetail(selected.session_id);
        if (res.session) {
          setSelected(res.session);
          setSessions((prev) =>
            prev.map((s) => (s.session_id === res.session.session_id ? res.session : s))
          );
        }
      } catch {
        // non-fatal polling error
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [selected?.session_id, selected?.status]);

  const handleUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setError('');
    setInfoMsg('');
    try {
      const fd = new FormData();
      fd.append('file', file);
      const res = await networkService.pcapReplayUpload(fd);
      if (res.session) {
        setSessions((prev) => [res.session, ...prev]);
        setSelected(res.session);
        setInfoMsg(`Staged '${res.session.original_filename}' (${res.session.total_packets_in_file} packets).`);
      }
    } catch (err) {
      setError(err.response?.data?.error || 'PCAP upload failed validation.');
    } finally {
      setUploading(false);
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  const handleControl = async (action) => {
    if (!selected) return;
    setBusyAction(action);
    setError('');
    try {
      const res = await networkService.pcapReplayControl(
        selected.session_id,
        action,
        action === 'start' ? { speed } : {}
      );
      if (res.session) {
        setSelected(res.session);
        setSessions((prev) =>
          prev.map((s) => (s.session_id === res.session.session_id ? res.session : s))
        );
      }
    } catch (err) {
      setError(err.response?.data?.error || `Replay ${action} failed.`);
    } finally {
      setBusyAction('');
    }
  };

  const handleDelete = async (sessionId) => {
    setBusyAction(`delete:${sessionId}`);
    setError('');
    try {
      await networkService.pcapReplayDelete(sessionId);
      setSessions((prev) => {
        const next = prev.filter((s) => s.session_id !== sessionId);
        if (selected?.session_id === sessionId) setSelected(next[0] || null);
        return next;
      });
    } catch (err) {
      setError(err.response?.data?.error || 'Could not delete replay session.');
    } finally {
      setBusyAction('');
    }
  };

  const progressPct =
    selected && selected.total_packets_in_file > 0
      ? Math.min(100, Math.round((selected.packets_processed / selected.total_packets_in_file) * 100))
      : 0;

  return (
    <div className="space-y-5">
      {/* Header & Isolation Banner */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-[#1E2E28]">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-xl font-bold text-white tracking-tight font-display">
              Offline PCAP / PCAPNG Replay Lab
            </h1>
            <span className="px-2.5 py-0.5 rounded text-[10px] font-mono font-bold bg-[#F5B942]/15 border border-[#F5B942]/40 text-[#F5B942] whitespace-nowrap">
              OFFLINE PCAP REPLAY — NOT NATIVE LIVE TRAFFIC
            </span>
          </div>
          <p className="text-xs text-[#A4B8AC] mt-1">
            Bounded, non-transmitting replay through FlowTable, 8-feature FeatureExtractor, pinned RF v2, and Behavioral PortScan Detector.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <input
            ref={fileRef}
            type="file"
            accept=".pcap,.pcapng"
            onChange={handleUpload}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            disabled={uploading}
            className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#19E6A0] hover:bg-[#19E6A0]/90 text-[#070D0B] font-semibold text-xs cursor-pointer disabled:opacity-50 whitespace-nowrap"
          >
            <Upload size={14} />
            <span>{uploading ? 'Validating Capture…' : 'Upload .pcap / .pcapng'}</span>
          </button>
          <button
            type="button"
            onClick={loadSessions}
            className="p-2 rounded-lg bg-[#0E1512] border border-[#1E2E28] text-[#A4B8AC] hover:text-white cursor-pointer"
            title="Refresh Replay Sessions"
          >
            <RefreshCw size={14} />
          </button>
        </div>
      </div>

      {limits && (
        <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-[#A4B8AC] bg-[#0A100D] border border-[#1E2E28] rounded-lg px-3.5 py-2">
          <span>Max Upload: <strong className="text-white">{Math.round(limits.max_upload_bytes / (1024 * 1024))} MB</strong></span>
          <span>·</span>
          <span>Max Packets: <strong className="text-white">{limits.max_packets.toLocaleString()}</strong></span>
          <span>·</span>
          <span>Max Duration: <strong className="text-white">{limits.max_duration_seconds}s</strong></span>
          <span>·</span>
          <span>Npcap / Network Injection: <strong className="text-[#19E6A0]">DISABLED</strong></span>
        </div>
      )}

      {error && (
        <div className="p-3 rounded-lg bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-xs font-mono text-[#FF5D68] flex items-center gap-2">
          <AlertTriangle size={14} className="shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {infoMsg && (
        <div className="p-3 rounded-lg bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-xs font-mono text-[#19E6A0] flex items-center gap-2">
          <CheckCircle2 size={14} className="shrink-0" />
          <span>{infoMsg}</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Session History List */}
        <div className="lg:col-span-4 rounded-xl bg-[#0A100D] border border-[#1E2E28] p-3.5 space-y-2.5 min-w-0">
          <div className="flex items-center justify-between border-b border-[#1E2E28] pb-2">
            <span className="text-xs font-mono font-semibold uppercase tracking-wider text-white">
              Replay History ({sessions.length})
            </span>
          </div>

          {loading ? (
            <div className="py-8 text-center text-xs text-[#718279] font-mono">Loading replay sessions…</div>
          ) : sessions.length === 0 ? (
            <div className="py-8 text-center text-xs text-[#718279]">
              Upload a .pcap or .pcapng capture to start an isolated replay.
            </div>
          ) : (
            <div className="space-y-2 max-h-[460px] overflow-y-auto pr-1">
              {sessions.map((s) => {
                const isSel = selected?.session_id === s.session_id;
                return (
                  <div
                    key={s.session_id}
                    onClick={() => setSelected(s)}
                    className={`p-3 rounded-lg border cursor-pointer transition-all ${
                      isSel
                        ? 'bg-[#141E19] border-[#19E6A0]/40'
                        : 'bg-[#0E1512] border-[#1E2E28] hover:border-[#35C7B8]/40'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-white truncate" title={s.original_filename}>
                          {s.original_filename}
                        </div>
                        <div className="text-[10px] font-mono text-[#718279] mt-0.5">
                          {s.file_format.toUpperCase()} · {s.total_packets_in_file} pkts · {(s.file_size_bytes / 1024).toFixed(1)} KB
                        </div>
                      </div>
                      <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold border whitespace-nowrap ${STATUS_BADGE[s.status] || STATUS_BADGE.STOPPED}`}>
                        {s.status}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Selected Replay Workspace */}
        <div className="lg:col-span-8 space-y-4 min-w-0">
          {!selected ? (
            <div className="rounded-xl bg-[#0A100D] border border-[#1E2E28] p-10 text-center text-xs text-[#718279] font-mono">
              Select or upload a capture file to inspect replay controls and results.
            </div>
          ) : (
            <>
              {/* Controls & Progress Card */}
              <div className="rounded-xl bg-[#0A100D] border border-[#1E2E28] p-4 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#1E2E28] pb-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <FileCode2 size={15} className="text-[#19E6A0] shrink-0" />
                      <h2 className="text-sm font-bold text-white break-all">{selected.original_filename}</h2>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${STATUS_BADGE[selected.status] || STATUS_BADGE.STOPPED}`}>
                        {selected.status}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-[#718279] mt-1">
                      Session: {selected.session_id.slice(0, 8)}… · SHA-256: {selected.file_sha256.slice(0, 16)}…
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <select
                      aria-label="Replay speed"
                      value={speed}
                      onChange={(e) => setSpeed(Number(e.target.value))}
                      disabled={selected.status === 'RUNNING'}
                      className="bg-[#141E19] border border-[#1E2E28] rounded px-2 py-1 text-xs font-mono text-white"
                    >
                      <option value={1}>1x</option>
                      <option value={2}>2x</option>
                      <option value={5}>5x</option>
                      <option value={10}>10x</option>
                      <option value={0}>Max Safe</option>
                    </select>

                    {selected.status === 'UPLOADED' && (
                      <button
                        type="button"
                        onClick={() => handleControl('start')}
                        disabled={Boolean(busyAction)}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-[#19E6A0] text-[#070D0B] font-semibold text-xs cursor-pointer"
                      >
                        <Play size={12} /> Start
                      </button>
                    )}

                    {selected.status === 'RUNNING' && (
                      <button
                        type="button"
                        onClick={() => handleControl('pause')}
                        disabled={Boolean(busyAction)}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-[#F5B942]/15 border border-[#F5B942]/40 text-[#F5B942] text-xs font-mono cursor-pointer"
                      >
                        <Pause size={12} /> Pause
                      </button>
                    )}

                    {selected.status === 'PAUSED' && (
                      <button
                        type="button"
                        onClick={() => handleControl('resume')}
                        disabled={Boolean(busyAction)}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-[#19E6A0]/15 border border-[#19E6A0]/40 text-[#19E6A0] text-xs font-mono cursor-pointer"
                      >
                        <Play size={12} /> Resume
                      </button>
                    )}

                    {['RUNNING', 'PAUSED'].includes(selected.status) && (
                      <button
                        type="button"
                        onClick={() => handleControl('stop')}
                        disabled={Boolean(busyAction)}
                        className="flex items-center gap-1 px-3 py-1.5 rounded bg-[#FF5D68]/15 border border-[#FF5D68]/40 text-[#FF5D68] text-xs font-mono cursor-pointer"
                      >
                        <Square size={12} /> Stop
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => handleDelete(selected.session_id)}
                      disabled={Boolean(busyAction)}
                      className="p-1.5 rounded bg-[#141E19] border border-[#1E2E28] text-[#A4B8AC] hover:text-[#FF5D68] cursor-pointer"
                      title="Delete Replay Session"
                    >
                      <Trash2 size={13} />
                    </button>
                  </div>
                </div>

                {/* Progress Bar */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-[11px] font-mono text-[#A4B8AC]">
                    <span>Replay Progress</span>
                    <span>{selected.packets_processed} / {selected.total_packets_in_file} packets ({progressPct}%)</span>
                  </div>
                  <div className="w-full h-2 rounded-full bg-[#141E19] overflow-hidden">
                    <div
                      className="h-full bg-[#19E6A0] transition-all duration-300"
                      style={{ width: `${progressPct}%` }}
                    />
                  </div>
                </div>

                {/* Telemetry Counters */}
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-center font-mono">
                  <div className="p-2.5 rounded-lg bg-[#0E1512] border border-[#1E2E28]">
                    <div className="text-[10px] text-[#718279]">FLOWS</div>
                    <div className="text-base font-bold text-white">{selected.flows_generated}</div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#0E1512] border border-[#1E2E28]">
                    <div className="text-[10px] text-[#718279]">INF OK</div>
                    <div className="text-base font-bold text-[#19E6A0]">{selected.inference_success}</div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#0E1512] border border-[#1E2E28]">
                    <div className="text-[10px] text-[#718279]">INF FAIL</div>
                    <div className="text-base font-bold text-[#FF5D68]">{selected.inference_failures}</div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#0E1512] border border-[#1E2E28]">
                    <div className="text-[10px] text-[#718279]">BENIGN SKIP</div>
                    <div className="text-base font-bold text-[#35C7B8]">{selected.benign_skipped}</div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#0E1512] border border-[#1E2E28]">
                    <div className="text-[10px] text-[#718279]">BEHAVIORAL</div>
                    <div className="text-base font-bold text-[#F5B942]">{(selected.behavioral_alerts || []).length}</div>
                  </div>
                </div>

                {selected.error_message && (
                  <div className="p-2.5 rounded bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-xs font-mono text-[#FF5D68]">
                    {selected.error_message}
                  </div>
                )}
              </div>

              {/* ML Detections Panel */}
              <div className="rounded-xl bg-[#0A100D] border border-[#1E2E28] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2E28] pb-2">
                  <div className="flex items-center gap-2">
                    <Cpu size={14} className="text-[#19E6A0]" />
                    <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-white">
                      ML Replay Detections (Pinned RF v2)
                    </h3>
                  </div>
                  <span className="text-[10px] font-mono text-[#F5B942]">
                    {selected.provenance_label}
                  </span>
                </div>

                {Object.keys(selected.class_distribution || {}).length > 0 && (
                  <div className="flex flex-wrap gap-2 text-[11px] font-mono">
                    {Object.entries(selected.class_distribution).map(([cls, count]) => (
                      <span key={cls} className="px-2 py-0.5 rounded bg-[#141E19] border border-[#1E2E28] text-[#A4B8AC]">
                        {cls}: <strong className="text-white">{count}</strong>
                      </span>
                    ))}
                  </div>
                )}

                {(selected.ml_detections || []).length === 0 ? (
                  <div className="py-4 text-center text-xs text-[#718279] font-mono">
                    No non-BENIGN ML detections recorded for this replay.
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs font-mono">
                      <thead>
                        <tr className="border-b border-[#1E2E28] text-[10px] text-[#718279] uppercase">
                          <th className="py-2 px-2">Source → Dest</th>
                          <th className="py-2 px-2">Port</th>
                          <th className="py-2 px-2">Class</th>
                          <th className="py-2 px-2">Prob</th>
                          <th className="py-2 px-2">Latency</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1E2E28]/50">
                        {selected.ml_detections.map((d, idx) => (
                          <tr key={d.flow_uuid || idx}>
                            <td className="py-2 px-2 text-white whitespace-nowrap">{d.source_ip} → {d.destination_ip}</td>
                            <td className="py-2 px-2 text-[#A4B8AC]">{d.destination_port}</td>
                            <td className="py-2 px-2 text-[#FF5D68] font-bold">{d.prediction}</td>
                            <td className="py-2 px-2 text-[#19E6A0]">
                              {d.probability != null ? `${(d.probability * 100).toFixed(1)}%` : '—'}
                            </td>
                            <td className="py-2 px-2 text-[#A4B8AC]">
                              {d.inference_latency_ms != null ? `${d.inference_latency_ms} ms` : '—'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Behavioral PortScan Alerts Panel (Strictly Separated) */}
              <div className="rounded-xl bg-[#0A100D] border border-[#1E2E28] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2E28] pb-2">
                  <div className="flex items-center gap-2">
                    <ShieldAlert size={14} className="text-[#F5B942]" />
                    <h3 className="text-xs font-mono font-bold uppercase tracking-wider text-white">
                      Behavioral TCP SYN PortScan Alerts (Non-ML Heuristic)
                    </h3>
                  </div>
                  <span className="text-[10px] font-mono text-[#F5B942]">
                    {selected.provenance_label}
                  </span>
                </div>

                {(selected.behavioral_alerts || []).length === 0 ? (
                  <div className="py-4 text-center text-xs text-[#718279] font-mono">
                    No behavioral TCP SYN PortScan alerts triggered during replay.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {selected.behavioral_alerts.map((a, idx) => (
                      <div key={a.event_uuid || idx} className="p-3 rounded-lg bg-[#0E1512] border border-[#F5B942]/30 text-xs font-mono space-y-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-white font-bold">{a.source_ip} → {a.destination_ip}</span>
                          <span className="text-[#F5B942]">{a.distinct_port_count} distinct ports (threshold ≥ {a.threshold})</span>
                        </div>
                        <div className="text-[11px] text-[#A4B8AC]">
                          Ports: {(a.destination_ports || []).join(', ')} · Detector: {a.detector}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
