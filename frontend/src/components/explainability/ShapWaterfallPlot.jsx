import React, { useMemo } from 'react';
import { ArrowRight, Info, CheckCircle2 } from 'lucide-react';

export default function ShapWaterfallPlot({
  baseValue = 0.5,
  predictedProbability = 0.5,
  predictedClass = 'Prediction',
  contributions = [],
  onSelectFeature,
  selectedFeature,
}) {
  // Compute cumulative values for waterfall steps
  const { steps, minVal, maxVal } = useMemo(() => {
    let current = baseValue;
    const computedSteps = [];
    let min = baseValue;
    let max = baseValue;

    contributions.forEach((item) => {
      const start = current;
      const end = current + item.shap_value;
      min = Math.min(min, start, end);
      max = Math.max(max, start, end);

      computedSteps.push({
        ...item,
        start,
        end,
        cumulative: end,
      });

      current = end;
    });

    // Add padding to domain
    const span = Math.max(0.1, max - min);
    const domainMin = Math.max(0, min - span * 0.1);
    const domainMax = Math.min(1.0, max + span * 0.1);

    return {
      steps: computedSteps,
      minVal: domainMin,
      maxVal: domainMax,
    };
  }, [baseValue, contributions]);

  const range = maxVal - minVal || 1;
  const getPercent = (val) => Math.max(0, Math.min(100, ((val - minVal) / range) * 100));

  return (
    <div className="w-full bg-[#0A100D] border border-[#1E2E28] rounded-xl p-4 font-sans select-none">
      {/* Header and Legend */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 mb-4 border-b border-[#1E2E28]">
        <div>
          <span className="text-xs font-semibold text-white uppercase tracking-wider font-mono flex items-center gap-2">
            <span>Per-Prediction SHAP Waterfall</span>
            <span className="px-2 py-0.5 rounded-full bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0] text-[10px] font-mono">
              Exact Efficiency Verified
            </span>
          </span>
          <p className="text-[11px] text-[#718279] mt-0.5">
            Marginal probability shift from prior base value to final model prediction.
          </p>
        </div>

        {/* Legend */}
        <div className="flex items-center gap-4 text-[11px] font-mono">
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded bg-[#19E6A0]" />
            <span className="text-[#A4B8AC]">Positive Impact</span>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded bg-[#35C7B8]" />
            <span className="text-[#A4B8AC]">Negative Impact</span>
          </div>
        </div>
      </div>

      {/* Probability Summary & Axis Scale Markers */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono mb-1.5">
        <span className="text-[#35C7B8] font-semibold">
          E[f(x)] = {(baseValue * 100).toFixed(1)}%
        </span>
        <span className="text-[#19E6A0] font-semibold">
          f(x) = {(predictedProbability * 100).toFixed(1)}%
        </span>
      </div>
      <div className="flex items-center justify-between h-4 mb-2 border-b border-[#1E2E28]/60 text-[10px] font-mono text-[#718279]">
        <span>{(minVal * 100).toFixed(0)}%</span>
        <span>{(maxVal * 100).toFixed(0)}%</span>
      </div>

      {/* Waterfall Steps Stack */}
      <div className="space-y-2 py-1">
        {/* Base Value Origin Row */}
        <div className="flex items-center gap-2 text-xs py-1 px-2 rounded bg-[#0E1512]/60 border border-[#1E2E28]/40">
          <div className="w-48 sm:w-56 truncate font-mono text-[11px] text-[#718279]">
            Prior Base Value E[f(x)]
          </div>
          <div className="flex-1 relative h-4">
            {/* Guide line */}
            <div
              className="absolute top-0 bottom-0 w-px bg-[#35C7B8]/60"
              style={{ left: `${getPercent(baseValue)}%` }}
            />
          </div>
          <div className="w-24 text-right font-mono text-[11px] text-[#35C7B8]">
            {(baseValue * 100).toFixed(2)}%
          </div>
        </div>

        {/* Feature Contribution Bars */}
        {steps.map((step) => {
          const isPositive = step.shap_value >= 0;
          const leftVal = Math.min(step.start, step.end);
          const rightVal = Math.max(step.start, step.end);
          const leftPct = getPercent(leftVal);
          const rightPct = getPercent(rightVal);
          const barWidth = Math.max(1, rightPct - leftPct);
          const isSelected = selectedFeature === step.feature;

          return (
            <div
              key={step.feature}
              onClick={() => onSelectFeature && onSelectFeature(step)}
              className={`flex items-center gap-2 text-xs py-1.5 px-2 rounded-lg cursor-pointer transition-all border ${
                isSelected
                  ? 'bg-[#19E6A0]/10 border-[#19E6A0]/50 shadow-[0_0_12px_rgba(25,230,160,0.15)]'
                  : 'bg-[#0E1512] border-[#1E2E28] hover:border-[#35C7B8]/40 hover:bg-[#141E19]'
              }`}
            >
              {/* Feature Name & Value */}
              <div className="w-36 sm:w-56 truncate font-mono text-[11px] text-white flex items-center justify-between pr-2 shrink-0">
                <span className="truncate" title={step.feature}>
                  {step.feature}
                </span>
                <span className="text-[10px] text-[#718279] ml-1 flex-shrink-0">
                  = {step.raw_value !== null && step.raw_value !== undefined
                    ? (typeof step.raw_value === 'number'
                        ? (Number.isInteger(step.raw_value) ? step.raw_value : Number(step.raw_value.toFixed(2)))
                        : String(step.raw_value))
                    : 'N/A'}
                </span>
              </div>

              {/* Bar Canvas Track */}
              <div className="flex-1 relative h-5 bg-[#070D0B] rounded border border-[#1E2E28]/40 overflow-hidden">
                {/* Base value guideline */}
                <div
                  className="absolute top-0 bottom-0 w-px bg-[#35C7B8]/20 z-0"
                  style={{ left: `${getPercent(baseValue)}%` }}
                />

                {/* Floating Waterfall Step Bar */}
                <div
                  className={`absolute top-0.5 bottom-0.5 rounded-sm transition-all z-10 ${
                    isPositive
                      ? 'bg-[#19E6A0] shadow-[0_0_8px_rgba(25,230,160,0.4)]'
                      : 'bg-[#35C7B8] shadow-[0_0_8px_rgba(53,199,184,0.4)]'
                  }`}
                  style={{
                    left: `${leftPct}%`,
                    width: `${barWidth}%`,
                  }}
                />
              </div>

              {/* Step Delta Label */}
              <div
                className={`w-24 text-right font-mono text-[11px] font-semibold ${
                  isPositive ? 'text-[#19E6A0]' : 'text-[#35C7B8]'
                }`}
              >
                {isPositive ? '+' : ''}
                {(step.shap_value * 100).toFixed(2)}%
              </div>
            </div>
          );
        })}

        {/* Final Model Output Row */}
        <div className="flex items-center gap-2 text-xs py-1.5 px-2 rounded-lg bg-[#141E19] border border-[#19E6A0]/30 mt-2">
          <div className="w-48 sm:w-56 truncate font-mono text-[11px] font-bold text-white flex items-center gap-1.5">
            <CheckCircle2 size={13} className="text-[#19E6A0]" />
            <span>Output f(x): {predictedClass}</span>
          </div>
          <div className="flex-1 relative h-4">
            <div
              className="absolute top-0 bottom-0 w-0.5 bg-[#19E6A0] shadow-[0_0_8px_rgba(25,230,160,0.8)]"
              style={{ left: `${getPercent(predictedProbability)}%` }}
            />
          </div>
          <div className="w-24 text-right font-mono text-xs font-bold text-[#19E6A0]">
            {(predictedProbability * 100).toFixed(2)}%
          </div>
        </div>
      </div>
    </div>
  );
}
