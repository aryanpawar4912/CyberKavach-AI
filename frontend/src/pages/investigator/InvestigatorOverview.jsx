import React, { useState, useEffect, useCallback } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ShieldAlert,
  Inbox,
  UserCheck,
  Activity,
  Flame,
  AlertTriangle,
  RefreshCw,
  Clock,
  ArrowRight,
  TrendingUp,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
} from 'recharts';
import { alertService, incidentService } from '../../services/otherServices';
import { useAuth } from '../../context/AuthContext';
import { SeverityBadge, StatusBadge } from '../../components/common/Badges';

const SEVERITY_COLORS = {
  critical: '#FF5D68',
  high: '#FF8A65',
  medium: '#F5B942',
  warning: '#F5B942',
  low: '#19E6A0',
};

const STATUS_COLORS = {
  new: '#35C7B8',
  investigating: '#F5B942',
  resolved: '#19E6A0',
  false_positive: '#718279',
  dismissed: '#4E665C',
};

export default function InvestigatorOverview() {
  const { user } = useAuth();
  const navigate = useNavigate();

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [error, setError] = useState('');

  // Metrics
  const [stats, setStats] = useState({
    total: 0,
    unassigned: 0,
    assignedToMe: 0,
    investigating: 0,
    critical: 0,
    openIncidents: 0,
  });

  const [severityData, setSeverityData] = useState([]);
  const [statusData, setStatusData] = useState([]);
  const [recentAlerts, setRecentAlerts] = useState([]);

  const loadOverviewData = useCallback(async () => {
    setError('');
    const [statsResult, unassignedResult, meResult, incidentsResult, recentAlertsResult] =
      await Promise.allSettled([
        alertService.statistics(),
        alertService.list({ assigned_to: 'unassigned', page_size: 1 }),
        alertService.list({ assigned_to: 'me', page_size: 1 }),
        incidentService.list(),
        alertService.list({ page_size: 6 }),
      ]);

    const failedEndpoints = [
      statsResult.status === 'rejected' && 'alert statistics',
      unassignedResult.status === 'rejected' && 'unassigned queue',
      meResult.status === 'rejected' && 'assigned alerts',
      incidentsResult.status === 'rejected' && 'incidents',
      recentAlertsResult.status === 'rejected' && 'recent alerts',
    ].filter(Boolean);

    if (failedEndpoints.length > 0) {
      setError(`Failed to load ${failedEndpoints.join(', ')} from the backend API. Displayed counts may be incomplete.`);
    }

    // Parse statistics
    let totalCount = 0;
    let criticalCount = 0;
    let investigatingCount = 0;
    let sevBreakdown = [];
    let stBreakdown = [];

    if (statsResult.status === 'fulfilled' && statsResult.value) {
      const data = statsResult.value;
      totalCount = data.total || 0;

      // Parse severity
      if (Array.isArray(data.by_severity)) {
        sevBreakdown = data.by_severity.map((item) => ({
          name: (item.severity || '').toUpperCase(),
          rawName: item.severity,
          count: item.count || 0,
        }));
        const critItem = data.by_severity.find((i) => i.severity === 'critical');
        criticalCount = critItem ? critItem.count : 0;
      } else if (data.severity_counts) {
        sevBreakdown = Object.entries(data.severity_counts).map(([name, count]) => ({
          name: name.toUpperCase(),
          rawName: name,
          count,
        }));
        criticalCount = data.severity_counts.critical || 0;
      }

      // Parse status
      if (Array.isArray(data.by_status)) {
        stBreakdown = data.by_status.map((item) => ({
          name: (item.status || '').replace('_', ' ').toUpperCase(),
          rawName: item.status,
          count: item.count || 0,
        }));
        const invItem = data.by_status.find((i) => i.status === 'investigating');
        investigatingCount = invItem ? invItem.count : 0;
      } else if (data.status_counts) {
        stBreakdown = Object.entries(data.status_counts).map(([name, count]) => ({
          name: name.replace('_', ' ').toUpperCase(),
          rawName: name,
          count,
        }));
        investigatingCount = data.status_counts.investigating || 0;
      }
    }

    // Unassigned alerts count
    let unassignedCount = 0;
    if (unassignedResult.status === 'fulfilled' && unassignedResult.value) {
      unassignedCount =
        unassignedResult.value.count !== undefined
          ? unassignedResult.value.count
          : (unassignedResult.value.results || unassignedResult.value || []).length;
    }

    // Assigned to me count
    let myCount = 0;
    if (meResult.status === 'fulfilled' && meResult.value) {
      myCount =
        meResult.value.count !== undefined
          ? meResult.value.count
          : (meResult.value.results || meResult.value || []).length;
    }

    // Open incidents count
    let openIncidentsCount = 0;
    if (incidentsResult.status === 'fulfilled' && incidentsResult.value) {
      const incList =
        incidentsResult.value.results || incidentsResult.value || [];
      openIncidentsCount = incList.filter(
        (i) => i.status === 'open' || i.status === 'investigating'
      ).length;
    }

    // Recent alerts
    let recent = [];
    if (recentAlertsResult.status === 'fulfilled' && recentAlertsResult.value) {
      recent =
        recentAlertsResult.value.results || recentAlertsResult.value || [];
    }

    setStats({
      total: totalCount,
      unassigned: unassignedCount,
      assignedToMe: myCount,
      investigating: investigatingCount,
      critical: criticalCount,
      openIncidents: openIncidentsCount,
    });

    setSeverityData(sevBreakdown);
    setStatusData(stBreakdown);
    setRecentAlerts(recent);
    setLastUpdated(new Date());
    setLoading(false);
    setRefreshing(false);
  }, []);

  useEffect(() => {
    loadOverviewData();
  }, [loadOverviewData]);

  const handleRefresh = () => {
    setRefreshing(true);
    loadOverviewData();
  };

  const metricCards = [
    {
      title: 'Unassigned Queue',
      value: stats.unassigned,
      icon: Inbox,
      color: '#35C7B8',
      link: '/investigator/queue',
      sub: 'Ready for assignment',
    },
    {
      title: 'Assigned to Me',
      value: stats.assignedToMe,
      icon: UserCheck,
      color: '#19E6A0',
      link: '/investigator/queue?tab=me',
      sub: `Operator: ${user?.username || 'analyst'}`,
    },
    {
      title: 'Active In Triage',
      value: stats.investigating,
      icon: Activity,
      color: '#F5B942',
      link: '/investigator/alerts?status=investigating',
      sub: 'Currently in investigation',
    },
    {
      title: 'Critical Alerts',
      value: stats.critical,
      icon: ShieldAlert,
      color: '#FF5D68',
      link: '/investigator/alerts?severity=critical',
      sub: 'Immediate action required',
    },
    {
      title: 'Open Incidents',
      value: stats.openIncidents,
      icon: Flame,
      color: '#FF8A65',
      link: '/investigator/incidents',
      sub: 'Escalated cases active',
    },
    {
      title: 'Total Alert Pool',
      value: stats.total,
      icon: TrendingUp,
      color: '#A4B8AC',
      link: '/investigator/alerts',
      sub: 'All recorded detections',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Title & Controls Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2 border-b border-[#1E2E28]">
        <div>
          <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            <span>SOC Investigation Overview</span>
          </h1>
          <p className="text-xs text-[#718279] mt-0.5">
            Real-time tactical intelligence, unassigned queue telemetry, and incident oversight.
          </p>
        </div>

        <div className="flex items-center gap-3">
          {lastUpdated && (
            <div className="flex items-center gap-1.5 text-[11px] font-mono text-[#718279]">
              <Clock size={12} />
              <span>{lastUpdated.toLocaleTimeString()}</span>
            </div>
          )}
          <button
            onClick={handleRefresh}
            disabled={refreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#141E19] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs text-[#A4B8AC] hover:text-white transition-all disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw size={12} className={refreshing ? 'animate-spin text-[#19E6A0]' : ''} />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-xs text-[#FF5D68] flex items-center gap-2">
          <AlertTriangle size={14} />
          <span>{error}</span>
        </div>
      )}

      {/* KPI Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        {metricCards.map((card) => {
          const Icon = card.icon;
          return (
            <Link
              key={card.title}
              to={card.link}
              className="p-3.5 rounded-xl bg-[#0A100D] border border-[#1E2E28] hover:border-[#35C7B8]/40 hover:bg-[#0E1512] transition-all group no-underline flex flex-col justify-between min-w-0"
            >
              <div className="flex items-start justify-between gap-2">
                <span className="text-[11px] font-medium text-[#718279] group-hover:text-[#A4B8AC] transition-colors leading-snug">
                  {card.title}
                </span>
                <div
                  className="w-7 h-7 rounded-lg flex items-center justify-center flex-shrink-0"
                  style={{ backgroundColor: `${card.color}15` }}
                >
                  <Icon size={14} style={{ color: card.color }} />
                </div>
              </div>
              <div className="mt-2.5">
                <div className="text-2xl font-bold font-mono text-white tracking-tight">
                  {loading ? '—' : card.value}
                </div>
                <div className="text-[10px] text-[#718279] leading-snug mt-0.5">{card.sub}</div>
              </div>
            </Link>
          );
        })}
      </div>

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Severity Distribution */}
        <div className="p-4 rounded-xl bg-[#0A100D] border border-[#1E2E28] flex flex-col">
          <div className="flex items-center justify-between pb-3 mb-2 border-b border-[#1E2E28]">
            <span className="text-xs font-semibold text-white uppercase tracking-wider font-mono">
              Alerts by Severity
            </span>
            <span className="text-[10px] font-mono text-[#718279]">DISTRIBUTION</span>
          </div>
          <div className="h-56 w-full">
            {severityData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#718279]">
                No severity telemetry available.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <XAxis
                    dataKey="name"
                    stroke="#718279"
                    fontSize={10}
                    tickLine={false}
                    axisLine={{ stroke: '#1E2E28' }}
                  />
                  <YAxis
                    stroke="#718279"
                    fontSize={10}
                    tickLine={false}
                    axisLine={{ stroke: '#1E2E28' }}
                    allowDecimals={false}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0E1512',
                      borderColor: '#1E2E28',
                      borderRadius: '8px',
                      fontSize: '11px',
                    }}
                  />
                  <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                    {severityData.map((entry) => (
                      <Cell
                        key={`cell-${entry.rawName}`}
                        fill={SEVERITY_COLORS[entry.rawName] || '#19E6A0'}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Status Distribution */}
        <div className="p-4 rounded-xl bg-[#0A100D] border border-[#1E2E28] flex flex-col">
          <div className="flex items-center justify-between pb-3 mb-2 border-b border-[#1E2E28]">
            <span className="text-xs font-semibold text-white uppercase tracking-wider font-mono">
              Alert Triage Lifecycle
            </span>
            <span className="text-[10px] font-mono text-[#718279]">STATUS OVERVIEW</span>
          </div>
          <div className="h-56 w-full flex items-center justify-center">
            {statusData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#718279]">
                No status lifecycle telemetry recorded.
              </div>
            ) : (
              <div className="w-full h-full flex flex-col sm:flex-row items-center justify-around gap-2">
                <div className="w-44 h-44">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={statusData}
                        dataKey="count"
                        nameKey="name"
                        cx="50%"
                        cy="50%"
                        innerRadius={38}
                        outerRadius={65}
                        paddingAngle={3}
                      >
                        {statusData.map((entry) => (
                          <Cell
                            key={`cell-${entry.rawName}`}
                            fill={STATUS_COLORS[entry.rawName] || '#35C7B8'}
                          />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0E1512',
                          borderColor: '#1E2E28',
                          borderRadius: '8px',
                          fontSize: '11px',
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                {/* Legend list */}
                <div className="space-y-1.5 text-xs font-mono min-w-36">
                  {statusData.map((s) => (
                    <div key={s.rawName} className="flex items-center justify-between gap-3 text-[11px]">
                      <div className="flex items-center gap-1.5">
                        <span
                          className="w-2 h-2 rounded-full"
                          style={{ backgroundColor: STATUS_COLORS[s.rawName] || '#35C7B8' }}
                        />
                        <span className="text-[#A4B8AC] capitalize">{s.rawName.replace('_', ' ')}</span>
                      </div>
                      <span className="font-bold text-white">{s.count}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Recent Alerts Quick Triage Table */}
      <div className="p-4 rounded-xl bg-[#0A100D] border border-[#1E2E28] min-w-0 overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-3 mb-3 border-b border-[#1E2E28]">
          <div className="flex items-center gap-2">
            <span className="text-xs font-semibold text-white uppercase tracking-wider font-mono">
              Recent Alerts Ingestion
            </span>
            <span className="px-2 py-0.5 rounded-full bg-[#35C7B8]/10 text-[#35C7B8] text-[10px] font-mono">
              Live Feed
            </span>
          </div>
          <Link
            to="/investigator/alerts"
            className="text-xs text-[#35C7B8] hover:text-[#19E6A0] transition-colors flex items-center gap-1 no-underline font-medium"
          >
            <span>View All Alerts</span>
            <ArrowRight size={13} />
          </Link>
        </div>

        {recentAlerts.length === 0 ? (
          <div className="py-8 text-center text-xs text-[#718279]">
            No recent security alerts found in database.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#1E2E28] text-[11px] font-mono text-[#718279] uppercase">
                  <th className="pb-2 font-normal">Alert ID</th>
                  <th className="pb-2 font-normal">Threat Prediction</th>
                  <th className="pb-2 font-normal">Severity</th>
                  <th className="pb-2 font-normal">Status</th>
                  <th className="pb-2 font-normal">Assignee</th>
                  <th className="pb-2 font-normal">Ingested At</th>
                  <th className="pb-2 font-normal text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#141E19]">
                {recentAlerts.map((alert) => (
                  <tr key={alert.id} className="hover:bg-[#141E19]/60 transition-colors">
                    <td className="py-2.5 font-mono text-[#19E6A0]">
                      #{alert.id}
                    </td>
                    <td className="py-2.5 text-white font-medium">
                      {alert.prediction || 'Unknown Threat'}
                    </td>
                    <td className="py-2.5">
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td className="py-2.5">
                      <StatusBadge status={alert.status} />
                    </td>
                    <td className="py-2.5 text-xs text-[#A4B8AC] font-mono">
                      {alert.assigned_to_user?.username ? (
                        <span className="text-[#35C7B8]">@{alert.assigned_to_user.username}</span>
                      ) : (
                        <span className="text-[#718279] italic">Unassigned</span>
                      )}
                    </td>
                    <td className="py-2.5 text-[11px] font-mono text-[#718279]">
                      {alert.created_at ? new Date(alert.created_at).toLocaleString() : '—'}
                    </td>
                    <td className="py-2.5 text-right">
                      <button
                        onClick={() => navigate(`/investigator/alerts?selected=${alert.id}`)}
                        className="px-2.5 py-1 rounded bg-[#141E19] hover:bg-[#35C7B8]/20 text-[#35C7B8] hover:text-[#19E6A0] text-[11px] font-medium transition-all cursor-pointer border border-[#1E2E28]"
                      >
                        Investigate
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
