import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  FlaskConical,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { anomalyService } from '../../services/otherServices';
import { datasetService } from '../../services/datasetService';
import { useAuth } from '../../context/AuthContext';
import { EmptyState, ErrorState, LoadingState } from '../../components/common/States';

const ALGO_CARDS = [
  {
    key: 'isolation_forest',
    label: 'Isolation Forest',
    desc: 'Tree-based isolation depth scoring fit exclusively on benign flows',
  },
  {
    key: 'one_class_svm',
    label: 'One-Class SVM',
    desc: 'RBF boundary novelty detector fit on scaled benign flows',
  },
];

export default function AnomalyLab() {
  const { isAdmin } = useAuth();
  const [models, setModels] = useState([]);
  const [datasets, setDatasets] = useState([]);
  const [selectedDatasetId, setSelectedDatasetId] = useState('');
  const [experimentalBanner, setExperimentalBanner] = useState(
    'EXPERIMENTAL — NOT ACTIVE FOR LIVE PRODUCTION DETECTION'
  );
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [trainingAlgo, setTrainingAlgo] = useState(null);
  const [scoringModelId, setScoringModelId] = useState(null);
  const [thresholdLevel, setThresholdLevel] = useState('5pct');
  const [scoreResult, setScoreResult] = useState(null);

  const loadData = async () => {
    setLoading(true);
    setError('');
    try {
      const [anomRes, dsRes] = await Promise.all([
        anomalyService.listModels(),
        datasetService.list().catch(() => []),
      ]);
      setExperimentalBanner(
        anomRes?.experimental_status || 'EXPERIMENTAL — NOT ACTIVE FOR LIVE PRODUCTION DETECTION'
      );
      setModels(anomRes?.models || []);
      const ready = (dsRes?.results || dsRes || []).filter((d) => d.status === 'ready');
      setDatasets(ready);
      if (!selectedDatasetId && ready.length > 0) {
        setSelectedDatasetId(String(ready[0].id));
      }
    } catch (err) {
      setError(err.response?.data?.error || 'Failed to load experimental anomaly detection models.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleTrain = async (algorithm) => {
    if (!selectedDatasetId) {
      setError('Select a ready dataset before running benign-only anomaly training.');
      return;
    }
    setTrainingAlgo(algorithm);
    setError('');
    try {
      await anomalyService.train({
        dataset_id: Number(selectedDatasetId),
        algorithm,
      });
      await loadData();
    } catch (err) {
      setError(err.response?.data?.error || `Failed to train ${algorithm}.`);
    } finally {
      setTrainingAlgo(null);
    }
  };

  const handleScore = async (modelId) => {
    if (!selectedDatasetId) return;
    setScoringModelId(modelId);
    setError('');
    try {
      const res = await anomalyService.predict({
        model_id: modelId,
        dataset_id: Number(selectedDatasetId),
        threshold_level: thresholdLevel,
      });
      setScoreResult(res);
    } catch (err) {
      setError(err.response?.data?.error || 'Failed to run experimental anomaly scoring.');
    } finally {
      setScoringModelId(null);
    }
  };

  const fmtPct = (v) => (typeof v === 'number' ? `${(v * 100).toFixed(2)}%` : '—');
  const fmtNum = (v) => (typeof v === 'number' ? v.toFixed(4) : '—');

  const handleExportResults = () => {
    const payload = {
      exported_at: new Date().toISOString(),
      experimental_status: experimentalBanner,
      threshold_level: thresholdLevel,
      selected_dataset_id: selectedDatasetId || null,
      models,
      score_result: scoreResult,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cyberkavach-anomaly-experiment-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="p-5 space-y-5 bg-bg-primary text-text-primary min-h-full">
      {/* Experimental Warning Banner */}
      <div className="p-3.5 rounded-xl bg-[#F5B942]/10 border border-[#F5B942]/40 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <FlaskConical size={18} className="text-[#F5B942] flex-shrink-0" />
          <div>
            <div className="text-xs font-mono font-bold text-[#F5B942] uppercase tracking-wider">
              {experimentalBanner}
            </div>
            <p className="text-[11px] text-text-muted mt-0.5">
              Benign-only novelty research lab. Anomaly scores are not attack probabilities and do not trigger live blocking.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleExportResults}
            disabled={models.length === 0 && !scoreResult}
            className="ck-btn text-xs font-mono disabled:opacity-40"
          >
            Export JSON
          </button>
          <button
            type="button"
            onClick={loadData}
            className="ck-btn text-xs font-mono"
          >
            <RefreshCw size={13} className={loading ? 'animate-spin text-accent-emerald' : ''} />
            Refresh
          </button>
        </div>
      </div>

      {/* Controls */}
      <div className="ck-card p-4 border-[#1E2E28] flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-4">
          <div className="flex flex-wrap sm:flex-nowrap items-center gap-2 min-w-0">
            <label className="text-xs font-mono text-text-muted whitespace-nowrap">Dataset:</label>
            <select
              value={selectedDatasetId}
              onChange={(e) => setSelectedDatasetId(e.target.value)}
              className="ck-input py-1.5 text-xs font-mono w-full sm:w-auto max-w-xs"
            >
              {datasets.length === 0 && <option value="">No ready datasets</option>}
              {datasets
                .filter((d, idx, arr) => arr.findIndex((x) => x.id === d.id) === idx)
                .map((d) => {
                  const origin = d.is_demo
                    ? 'Demo'
                    : d.uploaded_by_username
                      ? `@${d.uploaded_by_username}`
                      : 'Local';
                  const dateLabel = d.uploaded_at
                    ? new Date(d.uploaded_at).toLocaleDateString()
                    : '';
                  return (
                    <option key={d.id} value={d.id}>
                      #{d.id} · {d.name} [{d.schema_type}] ({d.rows ?? 0} rows · {origin}
                      {dateLabel ? ` · ${dateLabel}` : ''})
                    </option>
                  );
                })}
            </select>
          </div>

          <div className="flex flex-wrap sm:flex-nowrap items-center gap-2 min-w-0">
            <label className="text-xs font-mono text-text-muted whitespace-nowrap">Calibration Threshold:</label>
            <select
              value={thresholdLevel}
              onChange={(e) => setThresholdLevel(e.target.value)}
              className="ck-input py-1.5 text-xs font-mono w-full sm:w-auto"
            >
              <option value="1pct">1% Target Val FPR</option>
              <option value="5pct">5% Target Val FPR</option>
            </select>
          </div>
        </div>

        {isAdmin && (
          <div className="flex items-center gap-2">
            {ALGO_CARDS.map((a) => (
              <button
                key={a.key}
                disabled={Boolean(trainingAlgo) || !selectedDatasetId}
                onClick={() => handleTrain(a.key)}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#19E6A0]/15 border border-[#19E6A0]/40 hover:bg-[#19E6A0]/25 text-xs font-mono text-[#19E6A0] disabled:opacity-40 cursor-pointer"
              >
                <Play size={12} />
                {trainingAlgo === a.key ? `Training ${a.label}…` : `Train ${a.label}`}
              </button>
            ))}
          </div>
        )}
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-status-critical-dim border border-status-critical/40 text-xs text-status-critical flex items-center gap-2">
          <AlertTriangle size={14} />
          <span>{error}</span>
        </div>
      )}

      {/* Scoring Result Summary */}
      {scoreResult && (
        <div className="ck-card p-4 border-[#35C7B8]/40 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-mono font-bold text-[#35C7B8]">
              Experimental Scoring Result — {scoreResult.algorithm} ({scoreResult.threshold_level})
            </span>
            <span className="text-[11px] font-mono text-text-muted">
              Threshold: {fmtNum(scoreResult.threshold_value)} · {scoreResult.total_rows} rows scored
            </span>
          </div>
          <div className="flex gap-4 text-xs font-mono">
            <span className="text-[#19E6A0] flex items-center gap-1">
              <ShieldCheck size={14} /> Normal: {scoreResult.normal_count}
            </span>
            <span className="text-[#F5B942] flex items-center gap-1">
              <ShieldAlert size={14} /> Anomalous: {scoreResult.anomalous_count}
            </span>
          </div>
        </div>
      )}

      {/* Models List */}
      {loading ? (
        <div className="ck-card p-6 border-[#1E2E28]">
          <LoadingState message="Loading experimental anomaly artifacts…" size="sm" />
        </div>
      ) : models.length === 0 ? (
        <div className="ck-card p-6 border-[#1E2E28]">
          <EmptyState
            icon={FlaskConical}
            title="No experimental anomaly models trained yet"
            description="An Administrator can train Isolation Forest or One-Class SVM exclusively on benign samples from a ready dataset. Full-dataset official benchmark evaluation is NOT RUN until official datasets are loaded."
          />
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {models.map((m) => {
            const t1 = m.thresholds?.['1pct'];
            const t5 = m.thresholds?.['5pct'];
            const evalAtSel = m.evaluation_results?.[thresholdLevel];
            const families = evalAtSel?.attack_families ? Object.values(evalAtSel.attack_families) : [];
            const prov = m.provenance || {};

            return (
              <div key={m.id} className="ck-card p-4 border-[#1E2E28] space-y-3">
                <div className="flex items-start justify-between gap-2 border-b border-[#1E2E28] pb-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-bold text-white">{m.algorithm_display}</span>
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#F5B942]/15 text-[#F5B942] border border-[#F5B942]/30">
                        EXPERIMENTAL · NOT ACTIVE
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-text-muted mt-1">
                      {m.model_version} · Schema: {m.dataset_schema_version || '—'} · Benign: {m.benign_label}
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                      m.artifact_verified
                        ? 'bg-[#19E6A0]/10 text-[#19E6A0] border-[#19E6A0]/30'
                        : 'bg-[#FF5A5A]/10 text-[#FF5A5A] border-[#FF5A5A]/30'
                    }`}
                  >
                    {m.artifact_verified ? 'SHA-256 VERIFIED' : 'VERIFICATION FAILED'}
                  </span>
                </div>

                {/* Benign-only sample counts */}
                <div className="grid grid-cols-3 gap-2 text-center text-xs font-mono">
                  <div className="p-2 rounded bg-[#070D0B] border border-[#1E2E28]">
                    <span className="text-[10px] text-text-muted block">Train Benign</span>
                    <span className="text-white font-bold">{prov.train_benign_count ?? '—'}</span>
                  </div>
                  <div className="p-2 rounded bg-[#070D0B] border border-[#1E2E28]">
                    <span className="text-[10px] text-text-muted block">Val Benign</span>
                    <span className="text-white font-bold">{prov.val_benign_count ?? '—'}</span>
                  </div>
                  <div className="p-2 rounded bg-[#070D0B] border border-[#1E2E28]">
                    <span className="text-[10px] text-text-muted block">Test Benign</span>
                    <span className="text-white font-bold">{prov.test_benign_count ?? '—'}</span>
                  </div>
                </div>

                {/* Calibrated Thresholds */}
                <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                  <div className="p-2.5 rounded bg-[#070D0B] border border-[#1E2E28]">
                    <span className="text-[10px] text-text-muted block">1% Target Val FPR (Not a Guarantee)</span>
                    <span className="text-[#19E6A0] font-bold">Thr: {fmtNum(t1?.threshold)}</span>
                    <span className="text-[10px] text-text-muted block">
                      Val FPR: {fmtPct(t1?.measured_val_fpr)} · Res (1/n): {fmtPct(t1?.fpr_resolution)}
                    </span>
                    {t1?.statistical_confidence_estimated && typeof t1?.one_sided_95_upper_bound_iid === 'number' && (
                      <span className="text-[10px] text-text-muted block">
                        95% Upper (i.i.d.): {fmtPct(t1.one_sided_95_upper_bound_iid)}
                      </span>
                    )}
                    {t1 && t1.calibration_supported === false && (
                      <span className="text-[10px] text-[#F5B942] block mt-0.5">
                        INSUFFICIENT SAMPLES (n &lt; {t1.min_samples_required ?? 100})
                      </span>
                    )}
                  </div>
                  <div className="p-2.5 rounded bg-[#070D0B] border border-[#1E2E28]">
                    <span className="text-[10px] text-text-muted block">5% Target Val FPR (Not a Guarantee)</span>
                    <span className="text-[#35C7B8] font-bold">Thr: {fmtNum(t5?.threshold)}</span>
                    <span className="text-[10px] text-text-muted block">
                      Val FPR: {fmtPct(t5?.measured_val_fpr)} · Res (1/n): {fmtPct(t5?.fpr_resolution)}
                    </span>
                    {t5?.statistical_confidence_estimated && typeof t5?.one_sided_95_upper_bound_iid === 'number' && (
                      <span className="text-[10px] text-text-muted block">
                        95% Upper (i.i.d.): {fmtPct(t5.one_sided_95_upper_bound_iid)}
                      </span>
                    )}
                    {t5 && t5.calibration_supported === false && (
                      <span className="text-[10px] text-[#F5B942] block mt-0.5">
                        INSUFFICIENT SAMPLES (n &lt; {t5.min_samples_required ?? 20})
                      </span>
                    )}
                  </div>
                </div>

                {/* Held-out Attack Family Results */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-[11px] font-mono text-text-muted">
                    <span>Held-Out Attack-Family Detection ({thresholdLevel})</span>
                    <span>Test Benign FPR: {fmtPct(evalAtSel?.measured_test_benign_fpr)}</span>
                  </div>
                  {families.length === 0 ? (
                    <div className="text-[11px] font-mono text-text-muted p-2 rounded bg-[#070D0B] border border-[#1E2E28]">
                      Evaluation incomplete — no held-out attack families in dataset.
                    </div>
                  ) : (
                    <div className="space-y-1">
                      {families.map((f) => (
                        <div
                          key={f.attack_family}
                          className="flex items-center justify-between text-xs font-mono px-2.5 py-1.5 rounded bg-[#070D0B] border border-[#1E2E28]"
                        >
                          <span className="text-white">{f.attack_family} (n={f.attack_test_count})</span>
                          <span className="text-[#19E6A0]">
                            Recall: {fmtPct(f.attack_detection_rate)} · F1: {fmtPct(f.f1_score)}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="flex items-center justify-between pt-2 border-t border-[#1E2E28] text-[10px] font-mono text-text-muted">
                  <span>SHA: {m.artifact_sha256 ? `${m.artifact_sha256.slice(0, 14)}…` : '—'}</span>
                  <button
                    onClick={() => handleScore(m.id)}
                    disabled={!m.artifact_verified || !selectedDatasetId || scoringModelId === m.id}
                    className="px-2.5 py-1 rounded bg-[#19E6A0]/15 border border-[#19E6A0]/30 text-[#19E6A0] hover:bg-[#19E6A0]/25 disabled:opacity-40 cursor-pointer"
                  >
                    {scoringModelId === m.id ? 'Scoring…' : 'Score Selected Dataset'}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
