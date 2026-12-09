import React from 'react';
import { Globe } from 'lucide-react';
import { PUNE_COORDS } from './globeUtils';

export default function GlobeHUD({ webglStatus, autoSpin }) {
  return (
    <div className="absolute inset-0 pointer-events-none p-3.5 flex flex-col justify-between select-none">
      {/* Top row */}
      <div className="flex items-start justify-between gap-3">
        <div className="flex flex-col gap-0.5">
          <div className="flex items-center gap-1.5">
            <Globe size={13} className="text-accent-emerald" />
            <span className="font-mono text-[10px] font-bold text-accent-emerald tracking-wider uppercase">
              GLOBAL THREAT SURFACE
            </span>
          </div>
          <span className="text-[11px] font-semibold text-text-primary">
            CYBER EARTH · TACTICAL PROJECTION
          </span>
          <span className="font-mono text-[8px] text-text-muted">
            CK-GEO-ORBIT · ID: IND-PN-01
          </span>
        </div>

        <div className="flex flex-col items-end gap-1">
          <div className="flex items-center gap-1.5 px-2 py-0.5 rounded border border-border/80 bg-bg-card/70 font-mono text-[9px] text-text-secondary">
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                webglStatus === 'ACTIVE'
                  ? 'bg-status-safe status-dot-live'
                  : 'bg-status-warning'
              }`}
            />
            <span>WEBGL: {webglStatus}</span>
          </div>
          <span className="font-mono text-[8px] text-text-muted">
            ROTATION: {autoSpin ? 'CONTINUOUS (0.12 r/s)' : 'PAUSED'}
          </span>
        </div>
      </div>

      {/* Middle notice - Illustrative tag */}
      <div className="flex justify-center">
        <div className="px-2 py-0.5 rounded bg-bg-primary/80 border border-border/60 text-[9px] font-mono text-text-muted tracking-wider">
          ILLUSTRATIVE NETWORK VISUALIZATION
        </div>
      </div>

      {/* Bottom row */}
      <div className="flex items-end justify-between gap-2">
        <div className="flex flex-col font-mono text-[9px] text-text-secondary bg-bg-card/60 px-2 py-1 rounded border border-border/50">
          <span className="text-accent-emerald font-semibold">GEOGRAPHIC ANCHOR</span>
          <span>{PUNE_COORDS.name} · {PUNE_COORDS.region}</span>
          <span className="text-text-muted">
            LAT: {PUNE_COORDS.lat}° N · LON: {PUNE_COORDS.lon}° E
          </span>
        </div>

        <div className="font-mono text-[9px] text-text-muted bg-bg-card/60 px-2 py-1 rounded border border-border/50 text-right">
          DRAG TO ROTATE · SCROLL TO ZOOM
        </div>
      </div>
    </div>
  );
}
