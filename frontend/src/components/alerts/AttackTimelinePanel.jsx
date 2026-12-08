import React, { useState, useEffect, useCallback } from 'react';
import { Clock, Search, RefreshCw, ChevronLeft, ChevronRight, ShieldAlert, Cpu, AlertTriangle } from 'lucide-react';
import { alertService } from '../../services/otherServices';
import { SeverityBadge } from '../common/Badges';

export default function AttackTimelinePanel() {
  const [events, setEvents] = useState([]);
  const [uncorrelated, setUncorrelated] = useState([]);
  const [uncorrelatedCount, setUncorrelatedCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [sourceIp, setSourceIp] = useState('');
  const [destIp, setDestIp] = useState('');
  const [provenance, setProvenance] = useState('');
  const [category, setCategory] = useState('');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [totalCount, setTotalCount] = useState(0);

  const fetchTimeline = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params = { page, page_size: 10 };
      if (sourceIp.trim()) params.source_ip = sourceIp.trim();
      if (destIp.trim()) params.destination_ip = destIp.trim();
      if (provenance) params.provenance = provenance;
      if (category.trim()) params.category = category.trim();
      const res = await alertService.timeline(params);
      setEvents(res.events || []);
      setUncorrelated(res.uncorrelated_events || []);
      setUncorrelatedCount(res.uncorrelated_count || 0);
      setTotalPages(res.total_pages || 1);
      setTotalCount(res.count || 0);
    } catch (err) {
      setError(err.response?.data?.error || 'Could not load unified IP attack timeline.');
    } finally {
      setLoading(false);
    }
  }, [page, sourceIp, destIp, provenance, category]);

  useEffect(() => {
    fetchTimeline();
  }, [fetchTimeline]);

  return (
    <div className="ck-card border border-[#1E2E28] bg-[#0A100D] p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E2E28] pb-3">
        <div>
          <div className="flex items-center gap-2">
            <Clock size={15} className="text-[#35C7B8]" />
            <h2 className="text-xs font-mono font-bold uppercase tracking-wider text-white">
              Unified IP Attack Timeline
            </h2>
            <span className="px-2 py-0.5 rounded bg-[#141E19] border border-[#1E2E28] text-[10px] font-mono text-[#A4B8AC]">
              {totalCount} IP-Correlated Events
            </span>
          </div>
          <p className="text-[11px] text-[#718279] mt-0.5">
            Chronological correlation across SecurityAlerts and Behavioral PortScan heuristics using actual IP fields. Records without IP data are separated below.
          </p>
        </div>

        <button
          type="button"
          onClick={fetchTimeline}
          className="ck-btn flex items-center gap-1.5 text-xs whitespace-nowrap"
        >
          <RefreshCw size={12} className={loading ? 'animate-spin text-[#19E6A0]' : ''} />
          <span>Refresh Timeline</span>
        </button>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex items-center gap-1.5 bg-[#0E1512] border border-[#1E2E28] rounded px-2.5 py-1 flex-1 min-w-[140px] sm:flex-none">
          <Search size={12} className="text-[#718279] shrink-0" />
          <input
            value={sourceIp}
            onChange={(e) => { setSourceIp(e.target.value); setPage(1); }}
            placeholder="Source IP…"
            className="bg-transparent text-xs font-mono text-white placeholder-[#718279] outline-none w-full sm:w-28"
          />
        </div>
        <input
          value={destIp}
          onChange={(e) => { setDestIp(e.target.value); setPage(1); }}
          placeholder="Destination IP…"
          className="bg-[#0E1512] border border-[#1E2E28] rounded px-2.5 py-1 text-xs font-mono text-white placeholder-[#718279] outline-none flex-1 min-w-[140px] sm:flex-none sm:w-32"
        />
        <input
          value={category}
          onChange={(e) => { setCategory(e.target.value); setPage(1); }}
          placeholder="Category (e.g. PortScan)"
          className="bg-[#0E1512] border border-[#1E2E28] rounded px-2.5 py-1 text-xs font-mono text-white placeholder-[#718279] outline-none flex-1 min-w-[140px] sm:flex-none sm:w-36"
        />
        <select
          aria-label="Filter timeline provenance"
          value={provenance}
          onChange={(e) => { setProvenance(e.target.value); setPage(1); }}
          className="bg-[#0E1512] border border-[#1E2E28] rounded px-2.5 py-1 text-xs font-mono text-white outline-none"
        >
          <option value="">All Provenances</option>
          <option value="security_alert">Security Alerts</option>
          <option value="behavioral_portscan_heuristic">Behavioral PortScan</option>
          <option value="ml_live_detection">Live ML Detections</option>
          <option value="incident">Incidents</option>
        </select>
      </div>

      {error && (
        <div className="p-2.5 rounded bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-xs font-mono text-[#FF5D68] flex items-center gap-2">
          <AlertTriangle size={13} />
          <span>{error}</span>
        </div>
      )}

      {loading ? (
        <div className="py-6 text-center text-xs font-mono text-[#718279]">Loading chronological timeline…</div>
      ) : events.length === 0 ? (
        <div className="py-6 text-center text-xs font-mono text-[#718279] border border-dashed border-[#1E2E28] rounded">
          No IP-correlated events match the current filters.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-[#1E2E28] text-[10px] text-[#718279] uppercase">
                <th className="py-2 px-2">Timestamp</th>
                <th className="py-2 px-2">Source → Dest</th>
                <th className="py-2 px-2">Category</th>
                <th className="py-2 px-2">Provenance</th>
                <th className="py-2 px-2">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2E28]/50">
              {events.map((ev) => (
                <tr key={ev.event_id} className="hover:bg-[#141E19]/40">
                  <td className="py-2 px-2 text-[#A4B8AC] whitespace-nowrap">
                    {new Date(ev.timestamp).toLocaleString()}
                  </td>
                  <td className="py-2 px-2 text-white whitespace-nowrap">
                    {ev.source_ip || '—'} → {ev.destination_ip || '—'}
                  </td>
                  <td className="py-2 px-2">
                    <div className="flex items-center gap-1.5">
                      <span className="text-white font-semibold">{ev.event_category}</span>
                      {ev.severity && <SeverityBadge level={ev.severity} />}
                    </div>
                  </td>
                  <td className="py-2 px-2">
                    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] border whitespace-nowrap ${
                      ev.provenance === 'behavioral_portscan_heuristic'
                        ? 'bg-[#F5B942]/10 border-[#F5B942]/30 text-[#F5B942]'
                        : 'bg-[#19E6A0]/10 border-[#19E6A0]/30 text-[#19E6A0]'
                    }`}>
                      {ev.provenance === 'behavioral_portscan_heuristic' ? <ShieldAlert size={10} /> : <Cpu size={10} />}
                      <span>{ev.detection_source}</span>
                    </span>
                  </td>
                  <td className="py-2 px-2 text-[#A4B8AC]">
                    {ev.behavioral_distinct_ports != null
                      ? `${ev.behavioral_distinct_ports} distinct ports (≥ ${ev.behavioral_threshold})`
                      : ev.ml_probability != null
                        ? `ML Prob: ${(ev.ml_probability * 100).toFixed(1)}%`
                        : ev.related_alert_id
                          ? `Alert #${ev.related_alert_id}`
                          : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {totalPages > 1 && (
        <div className="flex items-center justify-between pt-2 border-t border-[#1E2E28] text-xs font-mono text-[#A4B8AC]">
          <span>Page {page} of {totalPages}</span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="p-1 rounded bg-[#141E19] border border-[#1E2E28] disabled:opacity-40 cursor-pointer"
            >
              <ChevronLeft size={14} />
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="p-1 rounded bg-[#141E19] border border-[#1E2E28] disabled:opacity-40 cursor-pointer"
            >
              <ChevronRight size={14} />
            </button>
          </div>
        </div>
      )}

      {uncorrelatedCount > 0 && (
        <div className="pt-2 border-t border-[#1E2E28] space-y-1.5">
          <div className="text-[11px] font-mono text-[#718279]">
            Uncorrelated Events Without Structured IP Fields ({uncorrelatedCount})
          </div>
          <div className="flex flex-wrap gap-2">
            {uncorrelated.slice(0, 6).map((u) => (
              <span key={u.event_id} className="px-2 py-1 rounded bg-[#0E1512] border border-[#1E2E28] text-[10px] font-mono text-[#A4B8AC]">
                {u.event_category} · {u.detection_source} · {new Date(u.timestamp).toLocaleTimeString()}
              </span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
