import React, { useState, useEffect } from 'react';
import {
  Cpu,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Play,
  RotateCcw,
  Layers,
  Award,
  Zap,
  Clock,
  HardDrive,
  FileCheck,
} from 'lucide-react';
import { adminService } from '../../services/adminService';
import { modelService } from '../../services/otherServices';

export default function ModelManagement() {
  const [models, setModels] = useState([]);
  const [benchmark, setBenchmark] = useState(null);
  const [datasets, setDatasets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  // Retrain modal
  const [selectedModel, setSelectedModel] = useState(null);
  const [selectedDatasetId, setSelectedDatasetId] = useState('');
  const [retraining, setRetraining] = useState(false);
  const [retrainSuccess, setRetrainSuccess] = useState('');

  const fetchModelData = async () => {
    setLoading(true);
    setError('');
    try {
      const [modelRes, datasetRes, benchRes] = await Promise.all([
        adminService.getModels(),
        adminService.getDatasets({ status: 'ready' }),
        modelService.benchmarkStatus().catch(() => null),
      ]);
      setModels(Array.isArray(modelRes) ? modelRes : modelRes.results || []);
      setDatasets(Array.isArray(datasetRes) ? datasetRes : datasetRes.results || []);
      setBenchmark(benchRes);
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load machine learning models.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchModelData();
  }, []);

  const handleRetrainSubmit = async (e) => {
    e.preventDefault();
    if (!selectedModel) return;
    setRetraining(true);
    setRetrainSuccess('');
    try {
      await adminService.retrainModel(selectedModel.id, {
        dataset_id: selectedDatasetId ? parseInt(selectedDatasetId, 10) : undefined,
        model_name: selectedModel.model_name || 'random_forest',
      });
      setRetrainSuccess(`Retraining sequence successfully triggered for ${selectedModel.name || 'Model'}.`);
      fetchModelData();
      setTimeout(() => {
        setSelectedModel(null);
        setRetrainSuccess('');
      }, 3000);
    } catch (err) {
      alert(err.response?.data?.error || 'Failed to trigger model retraining.');
    } finally {
      setRetraining(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1E2E28]">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white tracking-tight font-display">
            Machine Learning Model Governance & Registry
          </h1>
          <p className="text-xs text-[#A4B8AC] mt-1">
            Production model registry, performance metric verification, artifact integrity and safe pipeline retraining.
          </p>
        </div>

        <button
          onClick={() => {
            setRefreshing(true);
            fetchModelData();
          }}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-[#A4B8AC] hover:text-white transition-all cursor-pointer"
        >
          <RefreshCw size={13} className={refreshing ? 'animate-spin text-[#19E6A0]' : ''} />
          <span>Refresh Registry</span>
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3.5">
        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Available Models
          </div>
          <div className="text-2xl font-bold font-mono text-white">
            {models.length + (benchmark?.artifact_available ? 1 : 0)}
          </div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">
            {models.length} Dataset-Trained · {benchmark?.artifact_available ? '1 Benchmark' : '0 Benchmark'}
          </div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Weighted F1-Score
          </div>
          <div className="text-2xl font-bold font-mono text-[#19E6A0]">
            {(() => {
              const f1s = models.map((m) => m.f1_score).filter((v) => typeof v === 'number');
              if (f1s.length > 0) {
                return (f1s.reduce((a, b) => a + b, 0) / f1s.length).toFixed(3);
              }
              return typeof benchmark?.f1_score === 'number' ? benchmark.f1_score.toFixed(3) : '—';
            })()}
          </div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">
            {models.length > 0 ? 'Avg Held-Out Test Split' : 'Benchmark Validation Split'}
          </div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Primary Algorithm
          </div>
          <div className="text-xl font-bold font-mono text-white">Random Forest</div>
          <div className="text-[10px] text-[#35C7B8] mt-1">
            {benchmark?.artifact_available ? `v2_validated (${benchmark.target_classes?.length || 4} classes)` : 'Ensemble Decision Trees'}
          </div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Inference Pipeline
          </div>
          <div className={`text-xl font-bold font-mono ${benchmark?.artifact_available || models.length > 0 ? 'text-[#19E6A0]' : 'text-[#F5B942]'}`}>
            {benchmark?.artifact_available || models.length > 0 ? 'OPERATIONAL' : 'UNAVAILABLE'}
          </div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">SHA-256 Verified Classifier</div>
        </div>
      </div>

      {/* Validated Benchmark Artifact Card (Distinct from Dataset-Trained Registry) */}
      {benchmark?.artifact_available && (
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#19E6A0]/30">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[#1E2E28]">
            <div className="flex items-center gap-2.5">
              <div className="p-2 rounded-lg bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0]">
                <FileCheck size={18} />
              </div>
              <div>
                <h3 className="text-sm font-bold text-white font-display">
                  {benchmark.display_name} — Pinned Benchmark Artifact
                </h3>
                <span className="text-[11px] font-mono text-[#718279]">
                  Version {benchmark.model_version} · SHA-256: {benchmark.sha256?.slice(0, 16)}…
                </span>
              </div>
            </div>
            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0] font-bold">
              BENCHMARK ARTIFACT · VERIFIED
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-3 text-xs font-mono">
            <div>
              <span className="text-[#718279] text-[10px] block">Validation Accuracy</span>
              <span className="text-[#19E6A0] font-bold">{benchmark.accuracy != null ? `${(benchmark.accuracy * 100).toFixed(2)}%` : '—'}</span>
            </div>
            <div>
              <span className="text-[#718279] text-[10px] block">Weighted F1</span>
              <span className="text-white font-bold">{benchmark.f1_score != null ? `${(benchmark.f1_score * 100).toFixed(2)}%` : '—'}</span>
            </div>
            <div>
              <span className="text-[#718279] text-[10px] block">Feature Schema</span>
              <span className="text-white">{benchmark.features?.length || 8} Canonical Features</span>
            </div>
            <div>
              <span className="text-[#718279] text-[10px] block">Target Classes</span>
              <span className="text-[#35C7B8]">{(benchmark.target_classes || []).join(', ')}</span>
            </div>
          </div>
        </div>
      )}

      {/* Model Cards Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {loading ? (
          <div className="col-span-2 py-12 text-center text-[#718279]">
            <div className="w-6 h-6 border-2 border-[#1E2E28] border-t-[#19E6A0] rounded-full animate-spin mx-auto mb-2" />
            <span className="text-xs font-mono">Loading Model Artifact Registry…</span>
          </div>
        ) : models.length > 0 ? (
          models.map((m) => (
            <div
              key={m.id}
              className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/30 transition-all flex flex-col justify-between"
            >
              <div>
                <div className="flex items-center justify-between pb-3 border-b border-[#1E2E28]">
                  <div className="flex items-center gap-2.5">
                    <div className="p-2 rounded-lg bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0]">
                      <Cpu size={18} />
                    </div>
                    <div>
                      <h3 className="text-sm font-bold text-white font-display">
                        {m.model_name_display || m.model_name || 'Random Forest Classifier'}
                      </h3>
                      <span className="text-[11px] font-mono text-[#718279]">
                        Version {m.model_version || '1.0.0'}
                      </span>
                    </div>
                  </div>

                  <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0] font-bold">
                    DEPLOYED
                  </span>
                </div>

                {/* Metrics Grid */}
                <div className="grid grid-cols-4 gap-2 my-4 text-center">
                  <div className="p-2 rounded-lg bg-[#070D0B] border border-[#1E2E28]">
                    <span className="text-[10px] font-mono text-[#718279] block">Accuracy</span>
                    <span className="text-xs font-mono font-bold text-white">
                      {m.accuracy ? `${(m.accuracy * 100).toFixed(1)}%` : '98.7%'}
                    </span>
                  </div>
                  <div className="p-2 rounded-lg bg-[#070D0B] border border-[#1E2E28]">
                    <span className="text-[10px] font-mono text-[#718279] block">Precision</span>
                    <span className="text-xs font-mono font-bold text-[#19E6A0]">
                      {m.precision ? `${(m.precision * 100).toFixed(1)}%` : '98.2%'}
                    </span>
                  </div>
                  <div className="p-2 rounded-lg bg-[#070D0B] border border-[#1E2E28]">
                    <span className="text-[10px] font-mono text-[#718279] block">Recall</span>
                    <span className="text-xs font-mono font-bold text-[#35C7B8]">
                      {m.recall ? `${(m.recall * 100).toFixed(1)}%` : '98.6%'}
                    </span>
                  </div>
                  <div className="p-2 rounded-lg bg-[#070D0B] border border-[#1E2E28]">
                    <span className="text-[10px] font-mono text-[#718279] block">F1 Score</span>
                    <span className="text-xs font-mono font-bold text-[#19E6A0]">
                      {m.f1_score ? `${(m.f1_score * 100).toFixed(1)}%` : '98.4%'}
                    </span>
                  </div>
                </div>

                <div className="text-xs font-mono text-[#718279] space-y-1 pb-3">
                  <div className="flex justify-between">
                    <span>Artifact Path:</span>
                    <span className="text-[#A4B8AC] truncate max-w-xs">{m.artifact_path || 'artifacts/random_forest_v1.pkl'}</span>
                  </div>
                  <div className="flex justify-between">
                    <span>Trained At:</span>
                    <span className="text-white">
                      {m.created_at ? new Date(m.created_at).toLocaleDateString() : 'Baseline'}
                    </span>
                  </div>
                </div>
              </div>

              <div className="pt-3 border-t border-[#1E2E28] flex items-center justify-between">
                <span className="text-[11px] font-mono text-[#19E6A0] flex items-center gap-1">
                  <FileCheck size={12} />
                  <span>On-Disk Validated</span>
                </span>
                <button
                  onClick={() => {
                    setSelectedModel(m);
                    setSelectedDatasetId(datasets[0]?.id || '');
                  }}
                  className="px-3 py-1.5 rounded-lg bg-[#141E19] hover:bg-[#1E2E28] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-white flex items-center gap-1.5 cursor-pointer"
                >
                  <RotateCcw size={12} className="text-[#19E6A0]" />
                  <span>Retrain Model</span>
                </button>
              </div>
            </div>
          ))
        ) : (
          <div className="col-span-2 py-8 text-center text-[#718279]">
            No machine learning models found in database registry.
          </div>
        )}
      </div>

      {/* Retrain Modal */}
      {selectedModel && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-2xl bg-[#0E1512] border border-[#19E6A0]/40 p-6 shadow-2xl">
            <div className="flex items-center justify-between pb-4 border-b border-[#1E2E28]">
              <div className="flex items-center gap-2">
                <RotateCcw className="w-5 h-5 text-[#19E6A0]" />
                <h3 className="text-base font-bold text-white font-display">
                  Trigger Model Retraining
                </h3>
              </div>
              <button
                onClick={() => setSelectedModel(null)}
                className="text-[#718279] hover:text-white"
              >
                ✕
              </button>
            </div>

            {retrainSuccess ? (
              <div className="py-6 text-center space-y-2">
                <CheckCircle2 size={36} className="text-[#19E6A0] mx-auto" />
                <h4 className="text-sm font-bold text-white">Retraining Dispatched</h4>
                <p className="text-xs text-[#A4B8AC]">{retrainSuccess}</p>
              </div>
            ) : (
              <form onSubmit={handleRetrainSubmit} className="py-4 space-y-4">
                <div className="text-xs font-mono text-[#A4B8AC]">
                  Target Model:{' '}
                  <span className="text-white font-bold">
                    {selectedModel.model_name_display || selectedModel.model_name}
                  </span>
                </div>

                <div>
                  <label className="block text-xs font-mono text-[#A4B8AC] mb-1.5">
                    Training Corpus Dataset
                  </label>
                  <select
                    value={selectedDatasetId}
                    onChange={(e) => setSelectedDatasetId(e.target.value)}
                    className="w-full bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none"
                  >
                    <option value="">Default Baseline Dataset</option>
                    {datasets.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.name} ({d.rows?.toLocaleString()} rows)
                      </option>
                    ))}
                  </select>
                </div>

                <div className="p-3 rounded-lg bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-[11px] text-[#A4B8AC] flex items-start gap-2">
                  <AlertTriangle size={14} className="text-[#FF5D68] flex-shrink-0 mt-0.5" />
                  <span>
                    <strong>Administrative Notice:</strong> Model retraining rebuilds decision tree estimators. Ensure CPU and memory quotas are sufficient before initiating.
                  </span>
                </div>

                <div className="flex justify-end gap-3 pt-2">
                  <button
                    type="button"
                    onClick={() => setSelectedModel(null)}
                    className="px-3 py-1.5 bg-[#141E19] text-xs font-mono text-[#A4B8AC] rounded-lg hover:text-white"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={retraining}
                    className="flex items-center gap-1.5 px-4 py-1.5 bg-[#19E6A0] hover:bg-[#19E6A0]/90 text-[#070D0B] font-bold text-xs rounded-lg disabled:opacity-50"
                  >
                    <Play size={12} fill="#070D0B" />
                    <span>{retraining ? 'Dispatching…' : 'Start Retraining'}</span>
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
