import React from 'react';
import { ShieldAlert, Crosshair, Zap, BarChart3, Activity, Clock } from 'lucide-react';

export default function MonitoringStats({ stats }) {
  const cards = [
    {
      label: 'TOTAL DETECTIONS',
      value: stats?.total_detections ?? 0,
      sublabel: 'Non-benign classified flows',
      icon: ShieldAlert,
      color: 'text-accent-emerald',
      badgeBorder: 'border-accent-emerald/30',
      badgeBg: 'bg-accent-emerald-dim/40',
    },
    {
      label: 'BRUTE FORCE PROBES',
      value: stats?.class_distribution?.BruteForce ?? 0,
      sublabel: 'Credential stuffing & auth attacks',
      icon: Crosshair,
      color: 'text-status-critical',
      badgeBorder: 'border-status-critical/30',
      badgeBg: 'bg-status-critical-dim/60',
    },
    {
      label: 'DDOS VOLUMETRIC',
      value: stats?.class_distribution?.DDoS ?? 0,
      sublabel: 'Flooding & packet volume storms',
      icon: Zap,
      color: 'text-status-warning',
      badgeBorder: 'border-status-warning/30',
      badgeBg: 'bg-status-warning-dim/60',
    },
    {
      label: 'PORT RECONNAISSANCE',
      value: stats?.class_distribution?.PortScan ?? 0,
      sublabel: 'Host discovery & port sweeps',
      icon: BarChart3,
      color: 'text-accent-cyan',
      badgeBorder: 'border-accent-cyan/30',
      badgeBg: 'bg-accent-cyan-dim/40',
    },
    {
      label: 'MEAN CONFIDENCE',
      value: stats?.average_probability ? `${(stats.average_probability * 100).toFixed(1)}%` : '0.0%',
      sublabel: 'Model softmax output mean',
      icon: Activity,
      color: 'text-accent-emerald',
      badgeBorder: 'border-border',
      badgeBg: 'bg-bg-elevated/50',
    },
    {
      label: 'AVG INFERENCE LATENCY',
      value: stats?.average_latency_ms ? `${stats.average_latency_ms.toFixed(1)} ms` : '0.0 ms',
      sublabel: 'Inference runtime per flow',
      icon: Clock,
      color: 'text-text-primary',
      badgeBorder: 'border-border',
      badgeBg: 'bg-bg-elevated/50',
    },
  ];

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6 gap-3">
      {cards.map((c) => {
        const Icon = c.icon;
        return (
          <div
            key={c.label}
            className="ck-card p-3 border border-border bg-bg-card rounded-md flex flex-col justify-between hover:border-border-accent transition-colors min-w-0"
          >
            <div className="flex items-start justify-between gap-2 text-text-muted">
              <span className="font-mono text-[10px] tracking-wider text-text-muted font-semibold leading-snug">
                {c.label}
              </span>
              <div className={`p-1 rounded ${c.badgeBg} border ${c.badgeBorder} flex items-center justify-center shrink-0`}>
                <Icon size={12} className={c.color} />
              </div>
            </div>

            <div className="my-1.5 font-mono text-xl md:text-2xl font-bold text-text-primary tracking-tight">
              {c.value}
            </div>

            <div className="text-[10px] text-text-muted leading-snug font-sans">
              {c.sublabel}
            </div>
          </div>
        );
      })}
    </div>
  );
}
