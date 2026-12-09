import React from 'react';
import { Globe, AlertCircle } from 'lucide-react';
import { PUNE_COORDS } from './globeUtils';

export default function GlobeFallback({ reason = 'WebGL acceleration is not available in this environment.' }) {
  return (
    <div className="w-full h-full min-h-[360px] flex flex-col items-center justify-center p-6 bg-bg-secondary text-text-primary rounded-lg border border-border text-center">
      <div className="w-16 h-16 rounded-full bg-bg-elevated border border-border flex items-center justify-center mb-3 text-accent-emerald shadow-glow-sm">
        <Globe size={32} />
      </div>

      <h3 className="text-sm font-semibold text-text-primary mb-1">
        Cyber Earth — Tactical Projection
      </h3>

      <div className="flex items-center gap-1.5 text-xs text-status-warning mb-4">
        <AlertCircle size={14} />
        <span>{reason}</span>
      </div>

      <div className="max-w-md p-3 rounded bg-bg-card border border-border/70 text-left font-mono text-[10px] space-y-1.5 text-text-secondary">
        <div className="flex justify-between border-b border-border/50 pb-1">
          <span className="text-accent-emerald">PRIMARY ANCHOR</span>
          <span>{PUNE_COORDS.name}, MAHARASHTRA</span>
        </div>
        <div className="flex justify-between">
          <span>COORDINATES</span>
          <span>{PUNE_COORDS.lat}° N, {PUNE_COORDS.lon}° E</span>
        </div>
        <div className="flex justify-between">
          <span>STATUS</span>
          <span className="text-status-safe">SURFACE MONITOR ACTIVE</span>
        </div>
        <div className="flex justify-between">
          <span>MODE</span>
          <span>TACTICAL FALLBACK DATA GRID</span>
        </div>
      </div>
    </div>
  );
}
