import React from 'react';
import { Play, Pause, RotateCcw, Crosshair } from 'lucide-react';

export default function GlobeControls({
  autoSpin,
  onToggleAutoSpin,
  onResetView,
  onCenterPune,
}) {
  return (
    <div className="flex flex-wrap items-center gap-1.5 bg-bg-card/80 border border-border/70 rounded-md p-1 backdrop-blur-xs">
      <button
        type="button"
        onClick={onToggleAutoSpin}
        aria-label={autoSpin ? 'Pause auto-rotation' : 'Start auto-rotation'}
        title={autoSpin ? 'Pause auto-spin' : 'Enable auto-spin'}
        className={`ck-btn px-2 py-1 text-[10px] font-mono flex items-center gap-1 ${
          autoSpin ? 'text-accent-emerald border-accent-emerald/40' : 'text-text-secondary'
        }`}
      >
        {autoSpin ? (
          <>
            <Pause size={11} /> PAUSE
          </>
        ) : (
          <>
            <Play size={11} /> AUTO-SPIN
          </>
        )}
      </button>

      <button
        type="button"
        onClick={onResetView}
        aria-label="Reset globe camera view"
        title="Reset View"
        className="ck-btn px-2 py-1 text-[10px] font-mono flex items-center gap-1 text-text-secondary hover:text-text-primary"
      >
        <RotateCcw size={11} /> RESET VIEW
      </button>

      <button
        type="button"
        onClick={onCenterPune}
        aria-label="Center globe on Pune geographic coordinate"
        title="Center Pune (18.52° N, 73.86° E)"
        className="ck-btn px-2 py-1 text-[10px] font-mono flex items-center gap-1 text-accent-emerald border-accent-emerald/30 hover:border-accent-emerald"
      >
        <Crosshair size={11} /> CENTER PUNE
      </button>
    </div>
  );
}
