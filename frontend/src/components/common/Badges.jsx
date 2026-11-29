import React from 'react';

const SEVERITY_MAP = {
  critical: { label: 'Critical', cls: 'ck-badge-critical' },
  high:     { label: 'High',     cls: 'ck-badge-critical' },
  medium:   { label: 'Medium',   cls: 'ck-badge-warning' },
  warning:  { label: 'Warning',  cls: 'ck-badge-warning' },
  low:      { label: 'Low',      cls: 'ck-badge-safe' },
  benign:   { label: 'Benign',   cls: 'ck-badge-safe' },
  info:     { label: 'Info',     cls: 'ck-badge-unknown' },
  unknown:  { label: 'Unknown',  cls: 'ck-badge-unknown' },
};

export function SeverityBadge({ level, severity, label }) {
  const sev = level || severity || 'unknown';
  const { label: defaultLabel, cls } = SEVERITY_MAP[sev?.toLowerCase()] || SEVERITY_MAP.unknown;
  return <span className={cls}>{label || defaultLabel}</span>;
}

export function StatusBadge({ status }) {
  const map = {
    new: { label: 'New', cls: 'bg-[#35C7B8]/10 text-[#35C7B8] border-[#35C7B8]/30' },
    investigating: { label: 'Investigating', cls: 'bg-[#F5B942]/10 text-[#F5B942] border-[#F5B942]/30' },
    resolved: { label: 'Resolved', cls: 'bg-[#19E6A0]/10 text-[#19E6A0] border-[#19E6A0]/30' },
    false_positive: { label: 'False Positive', cls: 'bg-[#718279]/10 text-[#A4B8AC] border-[#718279]/30' },
    dismissed: { label: 'Dismissed', cls: 'bg-[#4E665C]/10 text-[#718279] border-[#4E665C]/30' },
    open: { label: 'Open', cls: 'bg-[#35C7B8]/10 text-[#35C7B8] border-[#35C7B8]/30' },
    closed: { label: 'Closed', cls: 'bg-[#19E6A0]/10 text-[#19E6A0] border-[#19E6A0]/30' },
  };
  const item = map[status?.toLowerCase()] || { label: status || 'Unknown', cls: 'bg-[#1E2E28] text-[#718279] border-[#1E2E28]' };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-mono font-medium border ${item.cls}`}>
      {item.label}
    </span>
  );
}

export function StatusDot({ status = 'unknown', size = 'sm' }) {
  const colors = {
    critical: 'bg-status-critical',
    high: 'bg-status-critical',
    warning: 'bg-status-warning',
    medium: 'bg-status-warning',
    safe: 'bg-status-safe',
    operational: 'bg-status-safe',
    benign: 'bg-status-safe',
    unknown: 'bg-text-muted',
    info: 'bg-accent-cyan',
  };
  const sizes = { xs: 'w-1.5 h-1.5', sm: 'w-2 h-2', md: 'w-2.5 h-2.5' };
  return (
    <span className={`inline-block rounded-full flex-shrink-0 ${sizes[size]} ${colors[status?.toLowerCase()] || colors.unknown}`} />
  );
}

export function PredictionBadge({ prediction }) {
  const lower = (prediction || '').toLowerCase();
  if (lower === 'benign' || lower === 'normal') return <span className="ck-badge-safe">{prediction}</span>;
  if (lower === 'unknown') return <span className="ck-badge-unknown">{prediction}</span>;
  return <span className="ck-badge-critical">{prediction}</span>;
}
