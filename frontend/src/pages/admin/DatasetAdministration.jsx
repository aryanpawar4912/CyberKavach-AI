import React, { useState, useEffect } from 'react';
import {
  Database,
  Search,
  Filter,
  RefreshCw,
  FileText,
  User,
  Clock,
  CheckCircle2,
  AlertTriangle,
  Layers,
  ChevronRight,
  X,
  HardDrive,
  BarChart2,
} from 'lucide-react';
import { adminService } from '../../services/adminService';

export default function DatasetAdministration() {
  const [datasets, setDatasets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  // Filters & Pagination
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [currentPage, setCurrentPage] = useState(1);
  const [totalCount, setTotalCount] = useState(0);

  // Detail Drawer
  const [selectedDataset, setSelectedDataset] = useState(null);

  const fetchDatasets = async () => {
    setLoading(true);
    setError('');
    try {
      const params = { page: currentPage };
      if (statusFilter !== 'all') params.status = statusFilter;
      if (searchTerm) params.search = searchTerm;
      const res = await adminService.getDatasets(params);
      if (res.results) {
        setDatasets(res.results);
        setTotalCount(res.count || res.results.length);
      } else {
        setDatasets(Array.isArray(res) ? res : []);
        setTotalCount(Array.isArray(res) ? res.length : 0);
      }
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load dataset repository.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchDatasets();
  }, [currentPage, statusFilter]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    setCurrentPage(1);
    fetchDatasets();
  };

  const formatBytes = (bytes) => {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${(bytes / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`;
  };

  const totalRows = datasets.reduce((acc, d) => acc + (d.rows || 0), 0);
  const totalBytes = datasets.reduce((acc, d) => acc + (d.file_size_bytes || 0), 0);

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1E2E28]">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white tracking-tight font-display">
            Dataset Repository Administration
          </h1>
          <p className="text-xs text-[#A4B8AC] mt-1">
            Global repository governance of uploaded threat datasets, schema compliance and linked inference pipelines.
          </p>
        </div>

        <button
          onClick={() => {
            setRefreshing(true);
            fetchDatasets();
          }}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-[#A4B8AC] hover:text-white transition-all cursor-pointer"
        >
          <RefreshCw size={13} className={refreshing ? 'animate-spin text-[#19E6A0]' : ''} />
          <span>Refresh</span>
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3.5">
        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Total Datasets
          </div>
          <div className="text-2xl font-bold font-mono text-white">{totalCount || datasets.length}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">Non-Demo Repositories</div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Processed Rows
          </div>
          <div className="text-2xl font-bold font-mono text-[#35C7B8]">{totalRows.toLocaleString()}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">Telemetry Records</div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Storage Footprint
          </div>
          <div className="text-2xl font-bold font-mono text-[#19E6A0]">{formatBytes(totalBytes)}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">On-Disk Raw Data</div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Active Status
          </div>
          <div className="text-2xl font-bold font-mono text-white">READY</div>
          <div className="text-[10px] text-[#19E6A0] mt-1">Inference Engine Synced</div>
        </div>
      </div>

      {/* Search and Filters */}
      <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28] flex flex-col md:flex-row items-center justify-between gap-3">
        <form onSubmit={handleSearchSubmit} className="flex items-center gap-2 w-full md:w-80">
          <div className="relative flex-1">
            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#718279]" />
            <input
              type="text"
              placeholder="Search dataset name or schema..."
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
            <span className="text-[#718279]">Status:</span>
            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setCurrentPage(1);
              }}
              className="bg-[#141E19] border border-[#1E2E28] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none"
            >
              <option value="all">All Statuses</option>
              <option value="ready">Ready</option>
              <option value="processing">Processing</option>
              <option value="failed">Failed</option>
            </select>
          </div>
        </div>
      </div>

      {/* Dataset Table */}
      <div className="rounded-xl bg-[#0E1512] border border-[#1E2E28] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-[#1E2E28] bg-[#0A100D] text-[#718279]">
                <th className="py-3 px-4">DATASET NAME</th>
                <th className="py-3 px-4">UPLOADER</th>
                <th className="py-3 px-4">SCHEMA</th>
                <th className="py-3 px-4">STATUS</th>
                <th className="py-3 px-4">ROWS x COLS</th>
                <th className="py-3 px-4">SIZE</th>
                <th className="py-3 px-4">DETECTIONS</th>
                <th className="py-3 px-4 text-right">ACTION</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2E28]/60">
              {loading ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-[#718279]">
                    <div className="flex flex-col items-center gap-2">
                      <div className="w-6 h-6 border-2 border-[#1E2E28] border-t-[#19E6A0] rounded-full animate-spin" />
                      <span>Loading Dataset Repositories…</span>
                    </div>
                  </td>
                </tr>
              ) : datasets.length > 0 ? (
                datasets.map((d) => (
                  <tr key={d.id} className="hover:bg-[#141E19]/30 transition-colors">
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <Database size={14} className="text-[#35C7B8] flex-shrink-0" />
                        <div>
                          <div className="text-white font-semibold">{d.name}</div>
                          <div className="text-[10px] text-[#718279]">
                            {d.uploaded_at ? new Date(d.uploaded_at).toLocaleDateString() : '—'}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="py-3 px-4 text-[#A4B8AC]">
                      <div className="flex items-center gap-1.5">
                        <User size={12} className="text-[#718279]" />
                        <span>{d.uploaded_by}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <span className="text-[#35C7B8] bg-[#35C7B8]/10 border border-[#35C7B8]/25 px-2 py-0.5 rounded text-[10px] uppercase font-bold">
                        {d.schema_type || 'STANDARD'}
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-bold tracking-wide uppercase ${
                          d.status === 'ready'
                            ? 'bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0]'
                            : d.status === 'processing'
                            ? 'bg-[#F5B942]/10 border border-[#F5B942]/30 text-[#F5B942]'
                            : 'bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-[#FF5D68]'
                        }`}
                      >
                        {d.status === 'ready' ? <CheckCircle2 size={10} /> : <AlertTriangle size={10} />}
                        <span>{d.status}</span>
                      </span>
                    </td>
                    <td className="py-3 px-4 text-[#E7F0EA]">
                      {d.rows?.toLocaleString() || 0} × {d.columns || 0}
                    </td>
                    <td className="py-3 px-4 text-[#A4B8AC]">
                      {formatBytes(d.file_size_bytes)}
                    </td>
                    <td className="py-3 px-4 text-[#19E6A0] font-bold">
                      {d.detections_count || 0}
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => setSelectedDataset(d)}
                        className="px-2.5 py-1 rounded bg-[#141E19] hover:bg-[#1E2E28] border border-[#1E2E28] text-xs text-[#19E6A0] flex items-center gap-1 ml-auto cursor-pointer"
                      >
                        <span>Inspect</span>
                        <ChevronRight size={12} />
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-[#718279]">
                    No datasets matching filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Dataset Detail Drawer */}
      {selectedDataset && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs">
          <div className="w-full max-w-lg bg-[#0E1512] border-l border-[#1E2E28] h-full overflow-y-auto p-6 space-y-6 shadow-2xl">
            <div className="flex items-center justify-between pb-4 border-b border-[#1E2E28]">
              <div className="flex items-center gap-2">
                <Database size={18} className="text-[#19E6A0]" />
                <h3 className="text-base font-bold text-white font-display">
                  Dataset Inspection
                </h3>
              </div>
              <button
                onClick={() => setSelectedDataset(null)}
                className="p-1 rounded-lg hover:bg-[#141E19] text-[#718279] hover:text-white"
              >
                <X size={16} />
              </button>
            </div>

            {/* General Properties */}
            <div className="p-4 rounded-xl bg-[#070D0B] border border-[#1E2E28] space-y-3 text-xs font-mono">
              <div className="flex justify-between">
                <span className="text-[#718279]">Dataset Name:</span>
                <span className="text-white font-semibold">{selectedDataset.name}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Uploader Account:</span>
                <span className="text-[#35C7B8]">{selectedDataset.uploaded_by}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Schema Profile:</span>
                <span className="text-[#19E6A0]">{selectedDataset.schema_type}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Dimensions:</span>
                <span className="text-white">
                  {selectedDataset.rows?.toLocaleString()} rows × {selectedDataset.columns} columns
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Raw File Size:</span>
                <span className="text-white">{formatBytes(selectedDataset.file_size_bytes)}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#718279]">Linked Detections:</span>
                <span className="text-[#19E6A0] font-bold">{selectedDataset.detections_count} runs</span>
              </div>
            </div>

            {/* Features List */}
            <div>
              <h4 className="text-xs font-mono font-bold text-white uppercase tracking-wider mb-2">
                Extracted Features ({selectedDataset.features_list?.length || 0})
              </h4>
              <div className="flex flex-wrap gap-1.5 max-h-48 overflow-y-auto p-3 rounded-xl bg-[#070D0B] border border-[#1E2E28]">
                {selectedDataset.features_list?.length > 0 ? (
                  selectedDataset.features_list.map((f, i) => (
                    <span
                      key={i}
                      className="px-2 py-0.5 rounded bg-[#141E19] border border-[#1E2E28] text-[11px] font-mono text-[#A4B8AC]"
                    >
                      {f}
                    </span>
                  ))
                ) : (
                  <span className="text-[#718279] text-xs font-mono">No feature manifest available.</span>
                )}
              </div>
            </div>

            {/* Label Distribution */}
            {selectedDataset.label_distribution && Object.keys(selectedDataset.label_distribution).length > 0 && (
              <div>
                <h4 className="text-xs font-mono font-bold text-white uppercase tracking-wider mb-2">
                  Label Distribution
                </h4>
                <div className="p-3 rounded-xl bg-[#070D0B] border border-[#1E2E28] space-y-2">
                  {Object.entries(selectedDataset.label_distribution).map(([label, count]) => (
                    <div key={label} className="flex justify-between text-xs font-mono">
                      <span className="text-[#A4B8AC]">{label}:</span>
                      <span className="text-[#19E6A0] font-bold">{count.toLocaleString()}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
