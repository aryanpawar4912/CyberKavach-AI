import React, { useState, useEffect } from 'react';
import {
  ScrollText,
  Search,
  Filter,
  RefreshCw,
  Clock,
  Shield,
  CheckCircle2,
  AlertTriangle,
  Lock,
  ChevronRight,
  X,
  FileText,
} from 'lucide-react';
import { adminService } from '../../services/adminService';

export default function AdminAuditLogs() {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  // Filters
  const [searchTerm, setSearchTerm] = useState('');
  const [outcomeFilter, setOutcomeFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [currentPage, setCurrentPage] = useState(1);
  const [totalCount, setTotalCount] = useState(0);

  const AUDIT_CATEGORIES = [
    { id: 'all', label: 'All' },
    { id: 'auth', label: 'Auth' },
    { id: 'backups', label: 'Backups' },
    { id: 'governance', label: 'User Governance' },
  ];

  // Selected Log Drawer
  const [selectedLog, setSelectedLog] = useState(null);

  const fetchAuditLogs = async () => {
    setLoading(true);
    setError('');
    try {
      const params = { page: currentPage };
      if (searchTerm) params.search = searchTerm;
      if (outcomeFilter !== 'all') params.outcome = outcomeFilter;
      if (categoryFilter !== 'all') params.category = categoryFilter;
      const res = await adminService.getAuditLogs(params);
      if (res.results) {
        setLogs(res.results);
        setTotalCount(res.count || res.results.length);
      } else {
        setLogs(Array.isArray(res) ? res : []);
        setTotalCount(Array.isArray(res) ? res.length : 0);
      }
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to retrieve compliance audit logs.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchAuditLogs();
  }, [currentPage, outcomeFilter, categoryFilter]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setCurrentPage(1);
    fetchAuditLogs();
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1E2E28]">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white tracking-tight font-display">
            Immutable Audit Trail & Telemetry
          </h1>
          <p className="text-xs text-[#A4B8AC] mt-1">
            Tamper-evident, append-only record of administrative mutations, identity lifecycle events and security decisions.
          </p>
        </div>

        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0E1512] border border-[#1E2E28] text-xs font-mono text-[#A4B8AC] whitespace-nowrap shrink-0 self-start lg:self-auto">
          <Lock size={13} className="text-[#19E6A0] shrink-0" />
          <span>WORM COMPLIANT // APPEND-ONLY</span>
        </div>
      </div>

      {/* Security Immutability Notice Banner */}
      <div className="p-4 rounded-xl bg-[#0A100D] border border-[#1E2E28] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="flex items-center gap-3">
          <Shield size={20} className="text-[#19E6A0] flex-shrink-0" />
          <div className="text-xs text-[#A4B8AC]">
            <strong className="text-white">Audit Log Integrity Policy:</strong> Audit logs are cryptographically indexed and strictly immutable. No operator, analyst, or platform administrator possesses permissions to truncate, modify, or delete historical audit entries.
          </div>
        </div>

        <button
          onClick={() => {
            setRefreshing(true);
            fetchAuditLogs();
          }}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#141E19] hover:bg-[#1E2E28] border border-[#1E2E28] text-xs font-mono text-[#A4B8AC] hover:text-white transition-all cursor-pointer flex-shrink-0"
        >
          <RefreshCw size={13} className={refreshing ? 'animate-spin text-[#19E6A0]' : ''} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Category Quick Filter Chips */}
      <div
        role="group"
        aria-label="Audit event category filters"
        className="flex flex-wrap items-center gap-2"
      >
        {AUDIT_CATEGORIES.map((cat) => {
          const isActive = categoryFilter === cat.id;
          return (
            <button
              key={cat.id}
              type="button"
              aria-pressed={isActive}
              onClick={() => {
                setCategoryFilter(cat.id);
                setCurrentPage(1);
              }}
              className={`px-3 py-1.5 rounded-lg text-xs font-mono transition-all cursor-pointer border ${
                isActive
                  ? 'bg-[#19E6A0]/15 text-[#19E6A0] border-[#19E6A0]/40 font-semibold shadow-glow-sm'
                  : 'bg-[#0E1512] text-[#A4B8AC] border-[#1E2E28] hover:text-white hover:border-[#35C7B8]/40'
              }`}
            >
              {cat.label}
            </button>
          );
        })}
      </div>

      {/* Search and Filters */}
      <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28] flex flex-col md:flex-row items-center justify-between gap-3">
        <form onSubmit={handleSearchSubmit} className="flex items-center gap-2 w-full md:w-80">
          <div className="relative flex-1">
            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#718279]" />
            <input
              type="text"
              placeholder="Search actor or action..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full bg-[#141E19] border border-[#1E2E28] rounded-lg pl-9 pr-3 py-1.5 text-xs font-mono text-white placeholder-[#718279] focus:outline-none focus:border-[#19E6A0]/50"
            />
          </div>
          <button
            type="submit"
            className="px-3 py-1.5 bg-[#141E19] border border-[#1E2E28] text-xs font-mono text-[#A4B8AC] hover:text-white rounded-lg cursor-pointer"
          >
            Filter
          </button>
        </form>

        <div className="flex items-center gap-3 w-full md:w-auto justify-end">
          <div className="flex items-center gap-2 text-xs font-mono">
            <span className="text-[#718279]">Outcome:</span>
            <select
              value={outcomeFilter}
              onChange={(e) => {
                setOutcomeFilter(e.target.value);
                setCurrentPage(1);
              }}
              className="bg-[#141E19] border border-[#1E2E28] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none whitespace-nowrap min-w-[130px]"
            >
              <option value="all">All Outcomes</option>
              <option value="success">Success</option>
              <option value="failure">Failure / Denied</option>
            </select>
          </div>
        </div>
      </div>

      {/* Audit Log Table */}
      <div className="rounded-xl bg-[#0E1512] border border-[#1E2E28] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-[#1E2E28] bg-[#0A100D] text-[#718279]">
                <th className="py-3 px-4">TIMESTAMP</th>
                <th className="py-3 px-4">ACTOR</th>
                <th className="py-3 px-4">SECURITY ACTION</th>
                <th className="py-3 px-4">TARGET OBJECT</th>
                <th className="py-3 px-4">OUTCOME</th>
                <th className="py-3 px-4 text-right">DETAILS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2E28]/60">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-[#718279]">
                    <div className="flex flex-col items-center gap-2">
                      <div className="w-6 h-6 border-2 border-[#1E2E28] border-t-[#19E6A0] rounded-full animate-spin" />
                      <span>Loading Audit Telemetry…</span>
                    </div>
                  </td>
                </tr>
              ) : logs.length > 0 ? (
                logs.map((log) => (
                  <tr key={log.id} className="hover:bg-[#141E19]/30 transition-colors">
                    <td className="py-3 px-4 text-[#A4B8AC] whitespace-nowrap">
                      <div className="flex items-center gap-1.5">
                        <Clock size={11} className="text-[#718279]" />
                        <span>{new Date(log.timestamp).toLocaleString()}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4 text-white font-semibold">
                      {log.actor || 'System'}
                    </td>
                    <td className="py-3 px-4 text-[#E7F0EA]">
                      {log.action}
                    </td>
                    <td className="py-3 px-4 text-[#718279]">
                      {log.object_id || 'Global'}
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-bold tracking-wide uppercase ${
                          log.outcome === 'success'
                            ? 'bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0]'
                            : 'bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-[#FF5D68]'
                        }`}
                      >
                        {log.outcome === 'success' ? <CheckCircle2 size={10} /> : <AlertTriangle size={10} />}
                        <span>{log.outcome || 'INFO'}</span>
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => setSelectedLog(log)}
                        className="px-2 py-1 rounded bg-[#141E19] hover:bg-[#1E2E28] border border-[#1E2E28] text-xs text-[#35C7B8] inline-flex items-center gap-1 cursor-pointer"
                      >
                        <span>View</span>
                        <ChevronRight size={11} />
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-[#718279]">
                    No audit events matching current search parameters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Detail Drawer */}
      {selectedLog && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs">
          <div className="w-full max-w-md bg-[#0E1512] border-l border-[#1E2E28] h-full overflow-y-auto p-6 space-y-5 shadow-2xl">
            <div className="flex items-center justify-between pb-4 border-b border-[#1E2E28]">
              <div className="flex items-center gap-2">
                <FileText size={18} className="text-[#19E6A0]" />
                <h3 className="text-base font-bold text-white font-display">
                  Audit Entry Telemetry
                </h3>
              </div>
              <button
                onClick={() => setSelectedLog(null)}
                className="p-1 rounded hover:bg-[#141E19] text-[#718279] hover:text-white"
              >
                <X size={16} />
              </button>
            </div>

            <div className="p-4 rounded-xl bg-[#070D0B] border border-[#1E2E28] space-y-3 text-xs font-mono">
              <div className="flex justify-between">
                <span className="text-[#718279]">Log Event ID:</span>
                <span className="text-white font-bold">#{selectedLog.id}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Timestamp:</span>
                <span className="text-white">{new Date(selectedLog.timestamp).toISOString()}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Security Actor:</span>
                <span className="text-[#19E6A0] font-bold">{selectedLog.actor}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Outcome:</span>
                <span className="text-white uppercase font-bold">{selectedLog.outcome}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Target Object:</span>
                <span className="text-[#35C7B8]">{selectedLog.object_id || 'System'}</span>
              </div>
            </div>

            <div>
              <h4 className="text-xs font-mono font-bold text-white uppercase tracking-wider mb-2">
                Security Action Payload
              </h4>
              <div className="p-4 rounded-xl bg-[#070D0B] border border-[#1E2E28] text-xs font-mono text-[#E7F0EA] leading-relaxed">
                {selectedLog.action}
              </div>
            </div>

            <div className="p-3 rounded-lg bg-[#141E19] border border-[#1E2E28] text-[11px] font-mono text-[#718279]">
              Verified by SOC Cryptographic Audit Logger. Tampering with this record triggers immediate administrative alarms.
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
