import React from 'react';
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  Legend,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
} from 'recharts';
import { Database, Activity } from 'lucide-react';

const CLASS_COLORS = {
  BruteForce: '#FF5D68', // Critical red
  DDoS: '#F5B942',       // Warning amber
  PortScan: '#35C7B8',   // Tactical cyan
};

const CustomTooltipStyle = {
  contentStyle: {
    background: '#0E1512',
    border: '1px solid #1E2E28',
    borderRadius: '6px',
    fontSize: '11px',
    color: '#E7F0EA',
    boxShadow: '0 8px 24px rgba(0,0,0,0.4)',
  },
  labelStyle: { color: '#E7F0EA', fontWeight: 600, marginBottom: '2px', fontFamily: 'JetBrains Mono, monospace' },
  itemStyle: { color: '#A4B8AC', fontSize: '11px' },
};

export default function TrafficChart({ pieData, activityData, selectedWindow, detectionsCount }) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {/* Chart 1: Attack Class Distribution */}
      <div className="ck-card p-4 border border-border bg-bg-card rounded-md flex flex-col">
        <div className="flex items-center justify-between mb-2">
          <div className="flex items-center gap-2">
            <span className="w-1.5 h-1.5 rounded-full bg-accent-emerald" />
            <h3 className="font-mono text-xs font-semibold text-text-primary uppercase tracking-wider">
              Attack Distribution by Class
            </h3>
          </div>
          <span className="font-mono text-[10px] text-text-muted bg-bg-secondary px-2 py-0.5 rounded border border-border">
            WINDOW: {selectedWindow}M
          </span>
        </div>

        {pieData.length === 0 ? (
          <div className="flex-1 flex flex-col items-center justify-center py-10 text-center">
            <Database size={24} className="text-text-muted/60 mb-2" />
            <div className="text-xs text-text-secondary font-medium">No Attack Distribution Data</div>
            <div className="text-2xs text-text-muted max-w-xs mt-0.5 font-sans">
              No non-benign live detections were recorded within the selected time window.
            </div>
          </div>
        ) : (
          <div className="h-52 w-full mt-2">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={pieData}
                  cx="50%"
                  cy="48%"
                  innerRadius="50%"
                  outerRadius="75%"
                  paddingAngle={4}
                  dataKey="value"
                  nameKey="name"
                >
                  {pieData.map((entry) => (
                    <Cell
                      key={`cell-${entry.name}`}
                      fill={CLASS_COLORS[entry.name] || '#718279'}
                      stroke="#0E1512"
                      strokeWidth={2}
                    />
                  ))}
                </Pie>
                <Tooltip {...CustomTooltipStyle} />
                <Legend
                  verticalAlign="bottom"
                  height={28}
                  formatter={(val) => (
                    <span className="font-mono text-2xs text-text-secondary mr-2">{val}</span>
                  )}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {/* Chart 2: Recent Activity Timeline */}
      <div className="ck-card p-4 border border-border bg-bg-card rounded-md flex flex-col">
        <div className="flex items-center justify-between mb-1">
          <div className="flex items-center gap-2">
            <span className="w-1.5 h-1.5 rounded-full bg-accent-cyan" />
            <h3 className="font-mono text-xs font-semibold text-text-primary uppercase tracking-wider">
              Telemetry Volume Timeline
            </h3>
          </div>
          <span className="font-mono text-[10px] text-text-muted bg-bg-secondary px-2 py-0.5 rounded border border-border">
            {detectionsCount} FLOWS LOADED
          </span>
        </div>
        <p className="text-[10px] text-text-muted mb-2 font-sans">
          Chronological 5-minute bucket aggregation calculated from records currently in dashboard scope.
        </p>

        {activityData.length === 0 ? (
          <div className="flex-1 flex flex-col items-center justify-center py-10 text-center">
            <Activity size={24} className="text-text-muted/60 mb-2" />
            <div className="text-xs text-text-secondary font-medium">No Loaded Activity Records</div>
            <div className="text-2xs text-text-muted max-w-xs mt-0.5 font-sans">
              No live detection records match the current filter and window.
            </div>
          </div>
        ) : (
          <div className="h-48 w-full mt-2">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={activityData} margin={{ top: 8, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="tacticalEmeraldGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#19E6A0" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#19E6A0" stopOpacity={0.0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#1E2E28" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="time"
                  tick={{ fill: '#718279', fontSize: 9, fontFamily: 'JetBrains Mono, monospace' }}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  tick={{ fill: '#718279', fontSize: 9, fontFamily: 'JetBrains Mono, monospace' }}
                  tickLine={false}
                  axisLine={false}
                  allowDecimals={false}
                />
                <Tooltip {...CustomTooltipStyle} />
                <Area
                  type="monotone"
                  dataKey="count"
                  name="Flow Count"
                  stroke="#19E6A0"
                  fill="url(#tacticalEmeraldGrad)"
                  strokeWidth={1.8}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </div>
  );
}
