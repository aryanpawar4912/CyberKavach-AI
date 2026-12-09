import React, { useEffect, useMemo, useState } from 'react';
import {
  Info,
  ShieldAlert,
  Cpu,
  BarChart2,
  CheckCircle2,
  AlertTriangle,
  Layers,
  ArrowRight,
  TrendingUp,
  TrendingDown,
  Database,
  Clock,
  ExternalLink,
} from 'lucide-react';
import { ThreatBarChart } from '../components/charts/Charts';
import { PredictionBadge } from '../components/common/Badges';
import { EmptyState, ErrorState, LoadingState } from '../components/common/States';
import { detectionService } from '../services/detectionService';
import { modelService, explainabilityService } from '../services/otherServices';
import ShapWaterfallPlot from '../components/explainability/ShapWaterfallPlot';

export default function Explainability() {
  const [records, setRecords] = useState([]);
  const [models, setModels] = useState([]);
  const [selectedRecord, setSelectedRecord] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  // Mode: 'local' (Real SHAP) vs 'global' (Dataset Model Feature Importance)
  const [activeMode, setActiveMode] = useState('local');

  // SHAP Explanation State
  const [explanation, setExplanation] = useState(null);
  const [shapLoading, setShapLoading] = useState(false);
  const [shapError, setShapError] = useState(null);
  const [selectedFeatureObj, setSelectedFeatureObj] = useState(null);

  // Initial load: Fetch recent detection records and model metadata
  useEffect(() => {
    const controller = new AbortController();
    Promise.all([
      detectionService.history({ page_size: 50 }, { signal: controller.signal }),
      modelService.metrics({ signal: controller.signal }),
    ])
      .then(([detectionResponse, modelResponse]) => {
        const savedRecords = detectionResponse.results || detectionResponse || [];
        setRecords(savedRecords);
        setModels(modelResponse.results || modelResponse || []);
        if (savedRecords.length > 0) {
          setSelectedRecord(savedRecords[0]);
        }
      })
      .catch((requestError) => {
        if (requestError.code !== 'ERR_CANCELED') {
          setError(requestError.response?.data?.error || 'Detection and model data could not be loaded.');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });

    return () => controller.abort();
  }, []);

  // Fetch real SHAP explanation whenever selectedRecord changes
  useEffect(() => {
    if (!selectedRecord) {
      setExplanation(null);
      return;
    }

    let isMounted = true;
    setShapLoading(true);
    setShapError(null);
    setSelectedFeatureObj(null);

    explainabilityService
      .getDetectionExplanation(selectedRecord.id)
      .then((data) => {
        if (isMounted) {
          setExplanation(data);
          if (data?.feature_contributions?.length > 0) {
            setSelectedFeatureObj(data.feature_contributions[0]);
          }
        }
      })
      .catch((err) => {
        if (isMounted) {
          const errData = err.response?.data;
          setShapError({
            status: errData?.status || 'unavailable',
            error: errData?.error || 'explanation_unavailable',
            message:
              errData?.message ||
              errData?.detail ||
              'Real SHAP explanation cannot be calculated for this record.',
          });
          setExplanation(null);
        }
      })
      .finally(() => {
        if (isMounted) setShapLoading(false);
      });

    return () => {
      isMounted = false;
    };
  }, [selectedRecord?.id]);

  const matchingModel = useMemo(() => {
    return models.find(
      (model) =>
        String(model.dataset) === String(selectedRecord?.dataset) &&
        (model.model_name_display === selectedRecord?.model_name ||
          model.model_name === selectedRecord?.model_name)
    );
  }, [models, selectedRecord]);

  const rawStoredFeatures = useMemo(() => {
    return Object.entries(selectedRecord?.features_json || {}).map(([feature, value]) => ({
      feature,
      value: String(value),
    }));
  }, [selectedRecord]);

  const globalImportance = useMemo(() => {
    return (matchingModel?.feature_importance || []).map((item) => ({
      category: item.feature,
      count: Number((item.importance * 100).toFixed(2)),
    }));
  }, [matchingModel]);

  return (
    <div className="flex h-full flex-col overflow-hidden bg-[#070D0B] text-[#E7F0EA]">
      {/* Top Header */}
      <header className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 border-b border-[#1E2E28] px-4 sm:px-5 py-3 flex-shrink-0 bg-[#0A100D]">
        <div className="min-w-0">
          <h1 className="text-lg font-bold text-white tracking-tight flex flex-wrap items-center gap-2">
            <span>Explainability &amp; SHAP Engine</span>
            <span className="px-2 py-0.5 rounded-full bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0] text-xs font-mono font-medium whitespace-nowrap">
              TreeExplainer v0.54
            </span>
          </h1>
          <p className="text-xs text-[#718279] mt-0.5">
            Per-prediction mathematical SHAP feature attribution and global model importance.
          </p>
        </div>

        {/* Mode Switcher */}
        <div className="flex flex-wrap items-center p-1 rounded-lg bg-[#0E1512] border border-[#1E2E28] self-start lg:self-auto max-w-full">
          <button
            type="button"
            onClick={() => setActiveMode('local')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap transition-all cursor-pointer ${
              activeMode === 'local'
                ? 'bg-[#19E6A0]/15 text-[#19E6A0] border border-[#19E6A0]/30 font-semibold shadow-[0_0_10px_rgba(25,230,160,0.15)]'
                : 'text-[#718279] hover:text-white border border-transparent'
            }`}
          >
            <Cpu size={13} />
            <span>Per-Prediction SHAP</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveMode('global')}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium whitespace-nowrap transition-all cursor-pointer ${
              activeMode === 'global'
                ? 'bg-[#35C7B8]/15 text-[#35C7B8] border border-[#35C7B8]/30 font-semibold shadow-[0_0_10px_rgba(53,199,184,0.15)]'
                : 'text-[#718279] hover:text-white border border-transparent'
            }`}
          >
            <BarChart2 size={13} />
            <span>Global Importance</span>
          </button>
        </div>
      </header>

      {/* Main Container */}
      {error && <ErrorState message={error} onRetry={() => window.location.reload()} />}
      {loading && <LoadingState message="Loading saved detection records and explainers…" />}

      {!loading && !error && records.length === 0 && (
        <EmptyState
          title="No detection records available"
          description="Execute a threat detection scan or upload a dataset to generate explainable inferences."
        />
      )}

      {!loading && !error && records.length > 0 && (
        <div className="flex flex-col lg:flex-row min-h-0 flex-1 overflow-y-auto lg:overflow-hidden">
          {/* Section A: Detection Selector Sidebar */}
          <aside className="w-full lg:w-80 xl:w-96 max-h-64 lg:max-h-none overflow-y-auto border-b lg:border-b-0 lg:border-r border-[#1E2E28] bg-[#0A100D]/70 flex-shrink-0">
            <div className="border-b border-[#1E2E28] px-4 py-2.5 text-[11px] font-mono font-semibold uppercase tracking-wider text-[#718279] flex items-center justify-between">
              <span>Detection Records</span>
              <span className="text-[#19E6A0]">{records.length} Verified</span>
            </div>

            <div className="divide-y divide-[#1E2E28]/40">
              {records.map((record) => {
                const isSelected = selectedRecord?.id === record.id;
                return (
                  <button
                    type="button"
                    key={record.id}
                    onClick={() => setSelectedRecord(record)}
                    className={`block w-full p-3.5 text-left transition-all cursor-pointer ${
                      isSelected
                        ? 'bg-[#0E1512] border-l-2 border-l-[#19E6A0] shadow-[inset_0_0_15px_rgba(25,230,160,0.06)]'
                        : 'hover:bg-[#141E19]/60 border-l-2 border-l-transparent'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <PredictionBadge prediction={record.prediction} />
                      <span className="font-mono text-xs text-[#19E6A0] font-semibold">
                        #{record.id}
                      </span>
                    </div>

                    <div className="mt-2 flex items-center justify-between text-xs text-[#A4B8AC]">
                      <span className="font-mono text-[11px] truncate max-w-40">
                        {record.source_ip || 'Source N/A'}
                      </span>
                      <span className="font-mono text-[11px] text-white font-medium">
                        {record.confidence == null
                          ? '—'
                          : `${(record.confidence * 100).toFixed(1)}%`}
                      </span>
                    </div>

                    <div className="mt-1 flex items-center justify-between text-[10px] text-[#718279]">
                      <span className="truncate">{record.model_name || 'Random Forest'}</span>
                      <span className="font-mono">
                        {record.timestamp ? new Date(record.timestamp).toLocaleTimeString() : '—'}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </aside>

          {/* Main Inspection Viewport */}
          <div className="flex-1 min-w-0 lg:overflow-y-auto p-4 sm:p-5 space-y-5 bg-[#070D0B]">
            {selectedRecord && activeMode === 'local' && (
              <>
                {/* Section B: Prediction Summary Card */}
                <div className="p-4 rounded-xl bg-[#0A100D] border border-[#1E2E28]">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 mb-3 border-b border-[#1E2E28]">
                    <div className="flex items-center gap-2.5">
                      <PredictionBadge prediction={selectedRecord.prediction} />
                      <span className="text-sm font-bold text-white tracking-tight">
                        Detection Record #{selectedRecord.id}
                      </span>
                    </div>
                    {explanation?.model_artifact_fingerprint && (
                      <div className="flex items-center gap-1.5 text-[11px] font-mono text-[#718279]">
                        <span>Artifact SHA:</span>
                        <span className="text-[#35C7B8] truncate max-w-36">
                          {explanation.model_artifact_fingerprint.slice(0, 16)}…
                        </span>
                      </div>
                    )}
                  </div>

                  <dl className="grid grid-cols-2 gap-3 text-xs md:grid-cols-4">
                    <div>
                      <dt className="text-[11px] font-mono text-[#718279]">Model Class</dt>
                      <dd className="mt-1 font-semibold text-white">
                        {explanation?.predicted_class || selectedRecord.prediction}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] font-mono text-[#718279]">Model Probability f(x)</dt>
                      <dd className="mt-1 font-mono font-bold text-[#19E6A0]">
                        {explanation?.prediction_probability !== undefined
                          ? `${(explanation.prediction_probability * 100).toFixed(2)}%`
                          : selectedRecord.confidence != null
                          ? `${(selectedRecord.confidence * 100).toFixed(1)}%`
                          : 'N/A'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] font-mono text-[#718279]">Prior Base Value E[f(x)]</dt>
                      <dd className="mt-1 font-mono font-bold text-[#35C7B8]">
                        {explanation?.base_value !== undefined
                          ? `${(explanation.base_value * 100).toFixed(2)}%`
                          : '—'}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[11px] font-mono text-[#718279]">Model Architecture</dt>
                      <dd className="mt-1 text-[#A4B8AC]">
                        {explanation?.model_name || selectedRecord.model_name || 'Random Forest'} (
                        {explanation?.model_version || 'v2'})
                      </dd>
                    </div>
                  </dl>
                </div>

                {/* Loading / Error States for SHAP */}
                {shapLoading && (
                  <div className="p-12 rounded-xl bg-[#0A100D] border border-[#1E2E28] text-center text-xs text-[#718279] space-y-2">
                    <div className="inline-block w-6 h-6 border-2 border-[#19E6A0] border-t-transparent rounded-full animate-spin" />
                    <div className="font-mono text-white">
                      Computing exact TreeExplainer SHAP values…
                    </div>
                    <div>Evaluating per-feature decision tree splits and probability shifts.</div>
                  </div>
                )}

                {shapError && (
                  <div className="p-5 rounded-xl bg-[#0A100D] border border-[#F5B942]/30 space-y-2">
                    <div className="flex items-center gap-2 text-sm font-semibold text-[#F5B942]">
                      <AlertTriangle size={16} />
                      <span>Explanation Unavailable for this Record</span>
                    </div>
                    <p className="text-xs text-[#A4B8AC]">{shapError.message}</p>
                    <div className="text-[11px] font-mono text-[#718279]">
                      Status code: {shapError.status} · Error identifier: {shapError.error}
                    </div>
                  </div>
                )}

                {/* Section C: Real SHAP Waterfall Plot */}
                {explanation && !shapLoading && (
                  <ShapWaterfallPlot
                    baseValue={explanation.base_value}
                    predictedProbability={explanation.prediction_probability}
                    predictedClass={explanation.explained_class || explanation.predicted_class}
                    contributions={explanation.feature_contributions}
                    onSelectFeature={(feat) => setSelectedFeatureObj(feat)}
                    selectedFeature={selectedFeatureObj?.feature}
                  />
                )}

                {/* Section D & E: Feature Contribution Ranking & Feature Details */}
                {explanation && !shapLoading && (
                  <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                    {/* Feature Contribution Ranking Table */}
                    <div className="lg:col-span-2 p-4 rounded-xl bg-[#0A100D] border border-[#1E2E28]">
                      <div className="flex items-center justify-between pb-3 mb-3 border-b border-[#1E2E28]">
                        <span className="text-xs font-semibold text-white uppercase tracking-wider font-mono">
                          Influential Feature Ranking
                        </span>
                        <span className="text-[10px] font-mono text-[#718279]">
                          SORTED BY ABSOLUTE IMPACT
                        </span>
                      </div>

                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead>
                            <tr className="border-b border-[#1E2E28] text-[11px] font-mono text-[#718279] uppercase">
                              <th className="pb-2 font-normal">Feature</th>
                              <th className="pb-2 font-normal">Input Value</th>
                              <th className="pb-2 font-normal">SHAP Contribution</th>
                              <th className="pb-2 font-normal">Direction</th>
                              <th className="pb-2 font-normal text-right">Details</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#141E19]">
                            {explanation.feature_contributions.map((item) => {
                              const isPositive = item.shap_value >= 0;
                              const isSelected = selectedFeatureObj?.feature === item.feature;
                              return (
                                <tr
                                  key={item.feature}
                                  onClick={() => setSelectedFeatureObj(item)}
                                  className={`cursor-pointer transition-colors ${
                                    isSelected
                                      ? 'bg-[#19E6A0]/10'
                                      : 'hover:bg-[#141E19]/60'
                                  }`}
                                >
                                  <td className="py-2.5 font-medium text-white">
                                    {item.feature}
                                  </td>
                                  <td className="py-2.5 font-mono text-[#A4B8AC]">
                                    {item.raw_value !== null ? String(item.raw_value) : '—'}
                                  </td>
                                  <td
                                    className={`py-2.5 font-mono font-semibold ${
                                      isPositive ? 'text-[#19E6A0]' : 'text-[#35C7B8]'
                                    }`}
                                  >
                                    {isPositive ? '+' : ''}
                                    {(item.shap_value * 100).toFixed(2)}%
                                  </td>
                                  <td className="py-2.5">
                                    <span
                                      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-medium ${
                                        isPositive
                                          ? 'bg-[#19E6A0]/15 text-[#19E6A0]'
                                          : 'bg-[#35C7B8]/15 text-[#35C7B8]'
                                      }`}
                                    >
                                      {isPositive ? (
                                        <TrendingUp size={11} />
                                      ) : (
                                        <TrendingDown size={11} />
                                      )}
                                      <span className="capitalize">{item.direction}</span>
                                    </span>
                                  </td>
                                  <td className="py-2.5 text-right font-mono text-[10px] text-[#718279]">
                                    {isSelected ? 'Selected' : 'Inspect'}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </div>

                    {/* Section E: Interactive Feature Detail Drawer */}
                    <div className="p-4 rounded-xl bg-[#0A100D] border border-[#1E2E28] flex flex-col justify-between">
                      <div>
                        <div className="pb-3 mb-3 border-b border-[#1E2E28]">
                          <span className="text-xs font-semibold text-white uppercase tracking-wider font-mono">
                            Feature Attribution Detail
                          </span>
                        </div>

                        {selectedFeatureObj ? (
                          <div className="space-y-3.5">
                            <div>
                              <div className="text-[11px] font-mono text-[#718279]">Feature Name</div>
                              <div className="text-sm font-bold text-white mt-0.5">
                                {selectedFeatureObj.feature}
                              </div>
                            </div>

                            <div className="grid grid-cols-2 gap-2">
                              <div className="p-2.5 rounded-lg bg-[#0E1512] border border-[#1E2E28]">
                                <div className="text-[10px] font-mono text-[#718279]">Input Value</div>
                                <div className="text-sm font-mono font-bold text-[#A4B8AC] mt-0.5 truncate">
                                  {selectedFeatureObj.raw_value !== null
                                    ? String(selectedFeatureObj.raw_value)
                                    : 'N/A'}
                                </div>
                              </div>
                              <div className="p-2.5 rounded-lg bg-[#0E1512] border border-[#1E2E28]">
                                <div className="text-[10px] font-mono text-[#718279]">SHAP Impact</div>
                                <div
                                  className={`text-sm font-mono font-bold mt-0.5 ${
                                    selectedFeatureObj.shap_value >= 0
                                      ? 'text-[#19E6A0]'
                                      : 'text-[#35C7B8]'
                                  }`}
                                >
                                  {selectedFeatureObj.shap_value >= 0 ? '+' : ''}
                                  {(selectedFeatureObj.shap_value * 100).toFixed(2)}%
                                </div>
                              </div>
                            </div>

                            <div className="p-3 rounded-lg bg-[#141E19]/80 border border-[#1E2E28] space-y-1">
                              <div className="text-[11px] font-mono text-[#35C7B8] font-semibold">
                                Influence Effect
                              </div>
                              <p className="text-xs text-[#A4B8AC]">
                                {selectedFeatureObj.effect_description}
                              </p>
                            </div>
                          </div>
                        ) : (
                          <div className="py-8 text-center text-xs text-[#718279]">
                            Select any feature from the ranking table or waterfall plot to inspect
                            attribution dynamics.
                          </div>
                        )}
                      </div>

                      <div className="pt-3 mt-3 border-t border-[#1E2E28] text-[10px] font-mono text-[#718279]">
                        Class: {explanation.explained_class}
                      </div>
                    </div>
                  </div>
                )}

                {/* Section F: Explanation Limitations Banner */}
                <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28] flex items-start gap-3 text-xs text-[#718279]">
                  <Info size={16} className="text-[#35C7B8] flex-shrink-0 mt-0.5" />
                  <div className="space-y-1">
                    <span className="font-semibold text-white">
                      SHAP Explainability Scope & Limitations
                    </span>
                    <p className="leading-relaxed">
                      SHAP (Shapley Additive Explanations) values represent exact mathematical attribution
                      of the trained Random Forest model, reflecting how individual features shifted the
                      predicted probability away from the base rate for this network vector. SHAP scores
                      explain model decision-making behavior; they do not assert physical real-world
                      causality or packet payload validity.
                    </p>
                  </div>
                </div>
              </>
            )}

            {/* Global Feature Importance Tab (Section 7) */}
            {selectedRecord && activeMode === 'global' && (
              <div className="space-y-5">
                <div className="p-4 rounded-xl bg-[#0A100D] border border-[#1E2E28]">
                  <div className="flex items-center justify-between pb-3 mb-3 border-b border-[#1E2E28]">
                    <div className="flex items-center gap-2">
                      <BarChart2 size={16} className="text-[#35C7B8]" />
                      <span className="text-xs font-semibold text-white uppercase tracking-wider font-mono">
                        Global Model Feature Importance
                      </span>
                    </div>
                    <span className="text-[10px] font-mono text-[#718279]">
                      EVALUATION METRIC
                    </span>
                  </div>

                  <p className="text-xs text-[#A4B8AC] mb-4">
                    {matchingModel
                      ? `${matchingModel.model_name_display || matchingModel.model_name} · Evaluation Dataset: ${
                          matchingModel.dataset_name || 'CICIDS2017 Benchmark'
                        } · Evaluated: ${
                          matchingModel.trained_at
                            ? new Date(matchingModel.trained_at).toLocaleString()
                            : 'N/A'
                        }`
                      : 'Showing global feature weight distribution for baseline Random Forest architecture.'}
                  </p>

                  {globalImportance.length > 0 ? (
                    <ThreatBarChart data={globalImportance} height={240} />
                  ) : (
                    <div className="py-8 text-center text-xs text-[#718279]">
                      No global feature importance is recorded for this model configuration.
                    </div>
                  )}
                </div>

                {/* Stored Input Features Reference */}
                <div className="p-4 rounded-xl bg-[#0A100D] border border-[#1E2E28]">
                  <div className="flex items-center justify-between pb-3 mb-3 border-b border-[#1E2E28]">
                    <span className="text-xs font-semibold text-white uppercase tracking-wider font-mono">
                      Stored Raw Detection Vector
                    </span>
                    <span className="text-[10px] font-mono text-[#718279]">
                      INFERENCE PAYLOAD
                    </span>
                  </div>

                  {rawStoredFeatures.length > 0 ? (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-[#1E2E28] text-[11px] font-mono text-[#718279] uppercase">
                            <th className="pb-2 font-normal">Feature Parameter</th>
                            <th className="pb-2 font-normal font-mono">Stored Value</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#141E19]">
                          {rawStoredFeatures.map(({ feature, value }) => (
                            <tr key={feature} className="hover:bg-[#141E19]/40">
                              <td className="py-2 text-[#A4B8AC]">{feature}</td>
                              <td className="py-2 font-mono text-white font-medium">{value}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div className="py-8 text-center text-xs text-[#718279]">
                      No raw feature dictionary stored for this record.
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
