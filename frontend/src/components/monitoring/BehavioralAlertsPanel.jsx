import React from 'react';
import { Radar, ShieldAlert } from 'lucide-react';

export default function BehavioralAlertsPanel({ alerts = [], totalCount = 0, selectedWindow = 60 }) {
  return (
    <section className="rounded-lg border border-border bg-bg-secondary/40">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
        <div className="flex items-center gap-2.5 flex-wrap">
          <Radar size={16} className="text-status-warning" />
          <h2 className="text-sm font-semibold text-text-primary">
            Behavioral PortScan Heuristic Alerts
          </h2>
          <span className="rounded border border-status-warning/40 bg-status-warning-dim/40 px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-status-warning">
            SYN Port-Scan Heuristic (Non-ML)
          </span>
        </div>
        <div className="font-mono text-2xs text-text-muted">
          {totalCount} alert(s) in last {selectedWindow}m · Independent of Random Forest v2 ML totals
        </div>
      </div>

      {alerts.length === 0 ? (
        <div className="px-4 py-6 text-center text-xs text-text-muted">
          No behavioral TCP SYN port-scan heuristic alerts recorded in the selected time window.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-border bg-bg-secondary/60 text-[11px] uppercase tracking-wider text-text-muted">
                <th className="px-4 py-2">Category</th>
                <th className="px-4 py-2">Source IP</th>
                <th className="px-4 py-2">Target IP</th>
                <th className="px-4 py-2">Distinct Ports</th>
                <th className="px-4 py-2">Rule / Window</th>
                <th className="px-4 py-2">Provenance</th>
                <th className="px-4 py-2">Detected At</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {alerts.map((alert) => (
                <tr key={alert.event_uuid} className="hover:bg-bg-secondary/40">
                  <td className="px-4 py-2.5">
                    <span className="inline-flex items-center gap-1 rounded border border-status-warning/40 bg-status-warning-dim/30 px-2 py-0.5 font-mono text-[11px] text-status-warning">
                      <ShieldAlert size={11} />
                      {alert.category}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-text-primary">{alert.source_ip}</td>
                  <td className="px-4 py-2.5 font-mono text-text-primary">{alert.destination_ip}</td>
                  <td className="px-4 py-2.5 font-mono text-text-primary">
                    <span className="font-semibold text-status-warning">{alert.distinct_port_count}</span>
                    {Array.isArray(alert.destination_ports) && alert.destination_ports.length > 0 && (
                      <span className="ml-1.5 text-[10px] text-text-muted">
                        ({alert.destination_ports.slice(0, 8).join(', ')}
                        {alert.destination_ports.length > 8 ? '…' : ''})
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-text-muted">
                    &ge; {alert.threshold} ports / {alert.window_seconds}s
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-text-muted">
                    {alert.provenance}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-text-muted">
                    {alert.detected_at ? new Date(alert.detected_at).toLocaleString() : 'Unknown'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
