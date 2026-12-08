import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import {
  Users,
  ShieldCheck,
  Database,
  Cpu,
  AlertTriangle,
  Activity,
  FileText,
  UserPlus,
  ArrowUpRight,
  RefreshCw,
  Clock,
  Shield,
  Layers,
} from 'lucide-react';
import {
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import { adminService } from '../../services/adminService';
import ThreatResponsePanel from '../../components/response/ThreatResponsePanel';

const ROLE_COLORS = {
  standard_user: '#35C7B8',
  investigator: '#19E6A0',
  administrator: '#FF5D68',
};

export default function AdminOverview() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  const fetchOverview = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await adminService.getOverview();
      setData(res);
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load platform overview metrics.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchOverview();
  }, []);

  const handleRefresh = () => {
    setRefreshing(true);
    fetchOverview();
  };

  if (loading && !data) {
    return (
      <div className="flex h-96 items-center justify-center">
        <div className="flex flex-col items-center gap-3">
          <div className="w-8 h-8 border-2 border-[#1E2E28] border-t-[#19E6A0] rounded-full animate-spin" />
          <span className="text-xs font-mono text-[#718279]">Loading Platform Telemetry…</span>
        </div>
      </div>
    );
  }

  if (error && !data) {
    return (
      <div className="p-6 rounded-xl bg-[#0E1512] border border-[#FF5D68]/30 text-center">
        <AlertTriangle className="w-10 h-10 text-[#FF5D68] mx-auto mb-3" />
        <h3 className="text-sm font-semibold text-white mb-1">Telemetry Error</h3>
        <p className="text-xs text-[#A4B8AC] mb-4">{error}</p>
        <button
          onClick={fetchOverview}
          className="px-4 py-2 bg-[#141E19] border border-[#1E2E28] rounded-lg text-xs font-mono text-white hover:border-[#19E6A0]/50"
        >
          Retry Connection
        </button>
      </div>
    );
  }

  const roleDistributionData = [
    { name: 'Standard Users', value: data?.users?.standard_users || 0, color: ROLE_COLORS.standard_user },
    { name: 'Investigators', value: data?.users?.investigators || 0, color: ROLE_COLORS.investigator },
    { name: 'Administrators', value: data?.users?.administrators || 0, color: ROLE_COLORS.administrator },
  ];

  const registrationTrend = data?.registration_trend || [];

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1E2E28]">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white tracking-tight font-display">
            Platform Governance Overview
          </h1>
          <p className="text-xs text-[#A4B8AC] mt-1">
            Real-time administrative telemetry, identity governance and threat surface status.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={handleRefresh}
            disabled={refreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-[#A4B8AC] hover:text-white transition-all cursor-pointer"
          >
            <RefreshCw size={13} className={refreshing ? 'animate-spin text-[#19E6A0]' : ''} />
            <span>Refresh</span>
          </button>

          <Link
            to="/admin-panel/investigators"
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#19E6A0] hover:bg-[#19E6A0]/90 text-[#070D0B] font-semibold text-xs transition-all shadow-[0_0_15px_rgba(25,230,160,0.3)] no-underline"
          >
            <UserPlus size={14} />
            <span>Invite Investigator</span>
          </Link>
        </div>
      </div>

      {/* 10 Core Metrics Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-3.5">
        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/30 transition-all">
          <div className="flex items-center justify-between text-[#718279] mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider">Total Users</span>
            <Users size={15} className="text-[#35C7B8]" />
          </div>
          <div className="text-2xl font-bold font-mono text-white">{data?.users?.total || 0}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">
            {data?.users?.active || 0} Active / {data?.users?.inactive || 0} Inactive
          </div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/30 transition-all">
          <div className="flex items-center justify-between text-[#718279] mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider">Investigators</span>
            <ShieldCheck size={15} className="text-[#19E6A0]" />
          </div>
          <div className="text-2xl font-bold font-mono text-[#19E6A0]">{data?.users?.investigators || 0}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">
            {data?.users?.pending_invitations || 0} Pending Invites
          </div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/30 transition-all">
          <div className="flex items-center justify-between text-[#718279] mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider">Administrators</span>
            <Shield size={15} className="text-[#FF5D68]" />
          </div>
          <div className="text-2xl font-bold font-mono text-[#FF5D68]">{data?.users?.administrators || 0}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">Superuser Governed</div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/30 transition-all">
          <div className="flex items-center justify-between text-[#718279] mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider">Datasets</span>
            <Database size={15} className="text-[#35C7B8]" />
          </div>
          <div className="text-2xl font-bold font-mono text-white">{data?.datasets?.total || 0}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">
            {data?.datasets?.ready || 0} Ready for inference
          </div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/30 transition-all">
          <div className="flex items-center justify-between text-[#718279] mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider">ML Models</span>
            <Cpu size={15} className="text-[#19E6A0]" />
          </div>
          <div className="text-2xl font-bold font-mono text-white">{data?.models?.total || 0}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">
            {data?.models?.deployed || 0} Production Active
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-3.5">
        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="flex items-center justify-between text-[#718279] mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider">Platform Health</span>
            <Activity size={15} className={data?.health?.status === 'healthy' ? 'text-[#19E6A0]' : 'text-[#F5B942]'} />
          </div>
          <div className="text-lg font-bold font-mono text-white uppercase">{data?.health?.status || 'Unknown'}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">
            DB: {data?.health?.database_engine || 'SQLite'}
          </div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="flex items-center justify-between text-[#718279] mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider">Active Alerts</span>
            <AlertTriangle size={15} className="text-[#F5B942]" />
          </div>
          <div className="text-2xl font-bold font-mono text-white">{data?.telemetry?.active_alerts || 0}</div>
          <div className="text-[10px] text-[#FF5D68] mt-1">
            {data?.telemetry?.critical_alerts || 0} Critical Severity
          </div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="flex items-center justify-between text-[#718279] mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider">Open Incidents</span>
            <Layers size={15} className="text-[#FF5D68]" />
          </div>
          <div className="text-2xl font-bold font-mono text-white">{data?.telemetry?.open_incidents || 0}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">Under Investigation</div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="flex items-center justify-between text-[#718279] mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider">Audit Events</span>
            <FileText size={15} className="text-[#35C7B8]" />
          </div>
          <div className="text-2xl font-bold font-mono text-white">{data?.telemetry?.audit_events_24h || 0}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">Last 24 Hours</div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="flex items-center justify-between text-[#718279] mb-2">
            <span className="text-[11px] font-mono uppercase tracking-wider">Public Reg</span>
            <ShieldCheck size={15} className="text-[#19E6A0]" />
          </div>
          <div className="text-lg font-bold font-mono text-white">ENABLED</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">Standard User Only</div>
        </div>
      </div>

      {/* Visual Charts: Role Distribution & 14-Day Registration Trend */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Role Distribution Pie Chart */}
        <div className="lg:col-span-4 p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-semibold text-white font-display mb-1">
              Identity Role Distribution
            </h3>
            <p className="text-xs text-[#718279] mb-4">
              Breakdown of accounts governed across the 3 application tiers.
            </p>
          </div>

          <div className="h-56 w-full relative flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={roleDistributionData}
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={80}
                  paddingAngle={5}
                  dataKey="value"
                >
                  {roleDistributionData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} stroke="#070D0B" strokeWidth={2} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0E1512',
                    borderColor: '#1E2E28',
                    borderRadius: '8px',
                    color: '#fff',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="absolute text-center pointer-events-none">
              <span className="text-2xl font-bold font-mono text-white">{data?.users?.total || 0}</span>
              <span className="block text-[10px] font-mono text-[#718279] uppercase">Accounts</span>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-2 pt-4 border-t border-[#1E2E28] text-center">
            <div>
              <span className="text-[10px] font-mono text-[#718279] block">Standard</span>
              <span className="text-xs font-mono font-bold text-[#35C7B8]">
                {data?.users?.standard_users || 0}
              </span>
            </div>
            <div>
              <span className="text-[10px] font-mono text-[#718279] block">Investigator</span>
              <span className="text-xs font-mono font-bold text-[#19E6A0]">
                {data?.users?.investigators || 0}
              </span>
            </div>
            <div>
              <span className="text-[10px] font-mono text-[#718279] block">Admin</span>
              <span className="text-xs font-mono font-bold text-[#FF5D68]">
                {data?.users?.administrators || 0}
              </span>
            </div>
          </div>
        </div>

        {/* 14-Day Registration Trend Bar Chart */}
        <div className="lg:col-span-8 p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-white font-display mb-1">
                New User Registration Inflow (14 Days)
              </h3>
              <p className="text-xs text-[#718279]">
                Telemetry tracking self-registration and invited operator provisioning.
              </p>
            </div>
            <span className="text-[11px] font-mono text-[#19E6A0] bg-[#19E6A0]/10 border border-[#19E6A0]/20 px-2.5 py-0.5 rounded-full">
              LIVE CADENCE
            </span>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={registrationTrend} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E2E28" vertical={false} />
                <XAxis dataKey="date" stroke="#718279" fontSize={10} tickLine={false} />
                <YAxis stroke="#718279" fontSize={10} tickLine={false} allowDecimals={false} />
                <Tooltip
                  cursor={{ fill: '#141E19' }}
                  contentStyle={{
                    backgroundColor: '#0E1512',
                    borderColor: '#1E2E28',
                    borderRadius: '8px',
                    color: '#fff',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                  }}
                />
                <Bar dataKey="count" fill="#19E6A0" radius={[4, 4, 0, 0]} name="Registrations" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Recent Audit Telemetry Table */}
      <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-white font-display mb-1">
              Recent Administrative Audit Trail
            </h3>
            <p className="text-xs text-[#718279]">
              Immutable record of security mutations, authentication events, and governance actions.
            </p>
          </div>
          <Link
            to="/admin-panel/audit-logs"
            className="text-xs font-mono text-[#19E6A0] hover:underline flex items-center gap-1 no-underline"
          >
            <span>View Full Log</span>
            <ArrowUpRight size={13} />
          </Link>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-[#1E2E28] text-[#718279]">
                <th className="pb-2.5">TIMESTAMP</th>
                <th className="pb-2.5">ACTOR</th>
                <th className="pb-2.5">ACTION</th>
                <th className="pb-2.5">TARGET</th>
                <th className="pb-2.5">OUTCOME</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2E28]/60">
              {data?.recent_audit_events?.length > 0 ? (
                data.recent_audit_events.map((log) => (
                  <tr key={log.id} className="hover:bg-[#141E19]/40 transition-colors">
                    <td className="py-2.5 text-[#A4B8AC] flex items-center gap-1.5">
                      <Clock size={11} className="text-[#718279]" />
                      <span>{new Date(log.timestamp).toLocaleString()}</span>
                    </td>
                    <td className="py-2.5 text-white font-semibold">{log.actor}</td>
                    <td className="py-2.5 text-[#E7F0EA]">{log.action}</td>
                    <td className="py-2.5 text-[#718279]">{log.object_id || 'System'}</td>
                    <td className="py-2.5">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          log.outcome === 'success'
                            ? 'bg-[#19E6A0]/10 text-[#19E6A0] border border-[#19E6A0]/30'
                            : 'bg-[#FF5D68]/10 text-[#FF5D68] border border-[#FF5D68]/30'
                        }`}
                      >
                        {log.outcome ? log.outcome.toUpperCase() : 'INFO'}
                      </span>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={5} className="py-6 text-center text-[#718279]">
                    No audit records registered yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <ThreatResponsePanel roleMode="administrator" />
    </div>
  );
}
