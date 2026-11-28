import React from 'react';
import { Bell, AlertTriangle, Clock, AlertOctagon, CheckCircle, Check } from 'lucide-react';

export default function AlertStatistics({ stats }) {
  const statsTotal = stats?.total || 0;
  const statsNew = stats?.by_status?.find((s) => s.status === 'new')?.count || 0;
  const statsInvestigating = stats?.by_status?.find((s) => s.status === 'investigating')?.count || 0;
  const statsCriticalHigh =
    (stats?.by_severity?.find((s) => s.severity === 'critical')?.count || 0) +
    (stats?.by_severity?.find((s) => s.severity === 'high')?.count || 0);
  const statsResolved = stats?.by_status?.find((s) => s.status === 'resolved')?.count || 0;
  const statsFalsePositive = stats?.by_status?.find((s) => s.status === 'false_positive')?.count || 0;

  const cards = [
    {
      label: 'TOTAL ALERTS',
      value: statsTotal,
      sublabel: 'Persisted alert queue',
      icon: Bell,
      color: 'text-text-primary',
      badgeBg: 'bg-bg-secondary',
      badgeBorder: 'border-border',
    },
    {
      label: 'NEW / UNREVIEWED',
      value: statsNew,
      sublabel: 'Pending initial triage',
      icon: AlertTriangle,
      color: 'text-status-warning',
      badgeBg: 'bg-status-warning-dim/60',
      badgeBorder: 'border-status-warning/30',
    },
    {
      label: 'INVESTIGATING',
      value: statsInvestigating,
      sublabel: 'Active analyst inspection',
      icon: Clock,
      color: 'text-accent-cyan',
      badgeBg: 'bg-accent-cyan-dim/40',
      badgeBorder: 'border-accent-cyan/30',
    },
    {
      label: 'CRITICAL & HIGH',
      value: statsCriticalHigh,
      sublabel: 'Elevated threat severity',
      icon: AlertOctagon,
      color: 'text-status-critical',
      badgeBg: 'bg-status-critical-dim/60',
      badgeBorder: 'border-status-critical/30',
    },
    {
      label: 'RESOLVED ALERTS',
      value: statsResolved,
      sublabel: 'Remediated & closed',
      icon: CheckCircle,
      color: 'text-status-safe',
      badgeBg: 'bg-status-safe-dim/60',
      badgeBorder: 'border-status-safe/30',
    },
    {
      label: 'FALSE POSITIVES',
      value: statsFalsePositive,
      sublabel: 'Verified benign traffic',
      icon: Check,
      color: 'text-text-muted',
      badgeBg: 'bg-bg-secondary',
      badgeBorder: 'border-border',
    },
  ];

  return (
    <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5">
      {cards.map((c) => {
        const Icon = c.icon;
        return (
          <div
            key={c.label}
            className="ck-card p-3 border border-border bg-bg-card rounded-md flex flex-col justify-between hover:border-border-accent transition-colors"
          >
            <div className="flex items-center justify-between gap-1 text-text-muted">
              <span className="font-mono text-[10px] tracking-wider text-text-muted font-semibold truncate">
                {c.label}
              </span>
              <div className={`p-1 rounded ${c.badgeBg} border ${c.badgeBorder} flex items-center justify-center`}>
                <Icon size={12} className={c.color} />
              </div>
            </div>

            <div className="my-1.5 font-mono text-xl md:text-2xl font-bold text-text-primary tracking-tight">
              {c.value}
            </div>

            <div className="text-[10px] text-text-muted truncate font-sans">
              {c.sublabel}
            </div>
          </div>
        );
      })}
    </div>
  );
}
