import React, { useState, useEffect } from 'react';
import {
  Sliders,
  CheckCircle2,
  AlertTriangle,
  Save,
  RefreshCw,
  Lock,
  Clock,
  HardDrive,
  ShieldAlert,
  UserCheck,
  FileText,
  Database,
  Download,
  ShieldCheck,
  Archive,
  X,
  Copy,
  Check,
  Terminal,
} from 'lucide-react';
import { adminService } from '../../services/adminService';

export default function AdminSettings() {
  const [settings, setSettings] = useState([]);
  const [formValues, setFormValues] = useState({});
  const [loading, setLoading] = useState(true);
  const [savingKey, setSavingKey] = useState(null);
  const [error, setError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');

  // Backup & Restore Governance state
  const [backupData, setBackupData] = useState(null);
  const [backupsLoading, setBackupsLoading] = useState(true);
  const [creatingBackup, setCreatingBackup] = useState(false);
  const [includeArtifacts, setIncludeArtifacts] = useState(false);
  const [activeBackupOp, setActiveBackupOp] = useState('');
  const [restoreConfirmTarget, setRestoreConfirmTarget] = useState(null);
  const [selectedCliBackupId, setSelectedCliBackupId] = useState('');
  const [copiedCli, setCopiedCli] = useState('');

  // Backup Retention Pruning state
  const [retention, setRetention] = useState(null);
  const [keepCountInput, setKeepCountInput] = useState(5);
  const [minAgeHoursInput, setMinAgeHoursInput] = useState(24);
  const [retentionEnabledInput, setRetentionEnabledInput] = useState(false);
  const [retentionBusy, setRetentionBusy] = useState('');
  const [pruneConfirmOpen, setPruneConfirmOpen] = useState(false);

  const fetchSettings = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await adminService.getSettings();
      setSettings(res);
      const valMap = {};
      res.forEach((s) => {
        valMap[s.key] = s.value;
      });
      setFormValues(valMap);
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load platform settings.');
    } finally {
      setLoading(false);
    }
  };

  const fetchBackups = async () => {
    setBackupsLoading(true);
    try {
      const res = await adminService.listBackups();
      setBackupData(res);
      const list = res?.backups || [];
      if (list.length > 0) {
        const firstVerified = list.find((b) => b.integrity_status === 'verified') || list[0];
        setSelectedCliBackupId((prev) =>
          prev && list.some((b) => b.backup_id === prev) ? prev : firstVerified.backup_id
        );
      }
    } catch (err) {
      setError(err.response?.data?.error || 'Failed to load backup inventory.');
    } finally {
      setBackupsLoading(false);
    }
  };

  const fetchRetention = async () => {
    try {
      const res = await adminService.getBackupRetention();
      setRetention(res);
      if (res?.policy) {
        setRetentionEnabledInput(Boolean(res.policy.enabled));
        setKeepCountInput(res.policy.keep_count ?? 5);
        setMinAgeHoursInput(res.policy.min_age_hours ?? 24);
      }
    } catch {
      // non-blocking
    }
  };

  useEffect(() => {
    fetchSettings();
    fetchBackups();
    fetchRetention();
  }, []);

  const handleSaveRetention = async () => {
    setRetentionBusy('save');
    setError('');
    setSuccessMsg('');
    try {
      const res = await adminService.updateBackupRetention({
        enabled: retentionEnabledInput,
        keep_count: Number(keepCountInput),
        min_age_hours: Number(minAgeHoursInput),
      });
      setRetention(res);
      setSuccessMsg('Backup retention policy updated.');
    } catch (err) {
      setError(err.response?.data?.error || 'Failed to update backup retention policy.');
    } finally {
      setRetentionBusy('');
    }
  };

  const handleDryRunPrune = async () => {
    setRetentionBusy('dry_run');
    setError('');
    setSuccessMsg('');
    try {
      const res = await adminService.pruneBackups({ dryRun: true, confirmPrune: false });
      setSuccessMsg(res.message || 'Dry-run preview completed.');
      fetchRetention();
    } catch (err) {
      setError(err.response?.data?.error || 'Dry-run preview failed.');
    } finally {
      setRetentionBusy('');
    }
  };

  const handleConfirmPrune = async () => {
    setRetentionBusy('prune');
    setError('');
    setSuccessMsg('');
    try {
      const res = await adminService.pruneBackups({ dryRun: false, confirmPrune: true });
      setSuccessMsg(res.message || 'Verified backup pruning completed.');
      setPruneConfirmOpen(false);
      fetchBackups();
      fetchRetention();
    } catch (err) {
      setError(err.response?.data?.error || 'Backup pruning failed.');
    } finally {
      setRetentionBusy('');
    }
  };

  const handleCreateBackup = async () => {
    setCreatingBackup(true);
    setError('');
    setSuccessMsg('');
    try {
      const res = await adminService.createBackup(includeArtifacts);
      setSuccessMsg(res.message || `Backup '${res.backup?.backup_id}' created and verified.`);
      fetchBackups();
    } catch (err) {
      setError(err.response?.data?.error || 'Backup creation failed.');
    } finally {
      setCreatingBackup(false);
    }
  };

  const handleVerifyBackup = async (backupId) => {
    setActiveBackupOp(`verify:${backupId}`);
    setError('');
    setSuccessMsg('');
    try {
      const res = await adminService.verifyBackup(backupId);
      setSuccessMsg(`Backup '${backupId}' manifest SHA-256 verification: ${res.backup?.integrity_status?.toUpperCase()}.`);
      fetchBackups();
    } catch (err) {
      setError(err.response?.data?.error || `Verification failed for '${backupId}'.`);
    } finally {
      setActiveBackupOp('');
    }
  };

  const handleDownloadBackup = async (backupId) => {
    setActiveBackupOp(`download:${backupId}`);
    setError('');
    try {
      const blob = await adminService.downloadBackup(backupId);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${backupId}.zip`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.response?.data?.error || `Download failed for '${backupId}'.`);
    } finally {
      setActiveBackupOp('');
    }
  };

  const handleConfirmRestoreValidation = async () => {
    if (!restoreConfirmTarget) return;
    const backupId = restoreConfirmTarget.backup_id;
    setActiveBackupOp(`restore:${backupId}`);
    setError('');
    setSuccessMsg('');
    try {
      const res = await adminService.validateBackupRestore(backupId);
      setSuccessMsg(res.message || `Isolated recovery validation passed for '${backupId}'.`);
      setRestoreConfirmTarget(null);
      fetchBackups();
    } catch (err) {
      setError(err.response?.data?.error || `Restore validation failed for '${backupId}'.`);
    } finally {
      setActiveBackupOp('');
    }
  };

  const handleUpdate = async (key) => {
    setSavingKey(key);
    setError('');
    setSuccessMsg('');
    try {
      const res = await adminService.updateSetting(key, formValues[key]);
      setSuccessMsg(res.message || `Setting '${key}' updated successfully.`);
      fetchSettings();
      setTimeout(() => setSuccessMsg(''), 4000);
    } catch (err) {
      setError(err.response?.data?.error || `Failed to update '${key}'.`);
    } finally {
      setSavingKey(null);
    }
  };

  const handleChange = (key, val) => {
    setFormValues((prev) => ({ ...prev, [key]: val }));
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1E2E28]">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white tracking-tight font-display">
            Platform System Settings & Configuration
          </h1>
          <p className="text-xs text-[#A4B8AC] mt-1">
            Global administrative controls for session lifetimes, ingestion limits, threat classification thresholds and retention.
          </p>
        </div>

        <button
          onClick={fetchSettings}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0E1512] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-[#A4B8AC] hover:text-white transition-all cursor-pointer"
        >
          <RefreshCw size={13} />
          <span>Reload</span>
        </button>
      </div>

      {/* Banners */}
      {successMsg && (
        <div className="p-4 rounded-xl bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-white flex items-center gap-2.5 text-xs font-mono">
          <CheckCircle2 size={16} className="text-[#19E6A0] flex-shrink-0" />
          <span>{successMsg}</span>
        </div>
      )}

      {error && (
        <div className="p-4 rounded-xl bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-white flex items-center gap-2.5 text-xs font-mono">
          <AlertTriangle size={16} className="text-[#FF5D68] flex-shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Settings Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Session Timeout */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 pb-3 border-b border-[#1E2E28]">
              <Clock size={16} className="text-[#35C7B8]" />
              <h3 className="text-sm font-bold text-white font-display">
                Session Idle Timeout
              </h3>
            </div>
            <p className="text-xs text-[#718279] mt-2 mb-4">
              Duration in minutes before inactive JWT operator tokens expire and require re-authentication.
            </p>
            <div className="flex items-center gap-3">
              <input
                type="number"
                min="5"
                max="1440"
                value={formValues.session_timeout_minutes || ''}
                onChange={(e) => handleChange('session_timeout_minutes', e.target.value)}
                className="w-32 bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-[#19E6A0]"
              />
              <span className="text-xs font-mono text-[#A4B8AC]">Minutes</span>
            </div>
          </div>
          <div className="pt-4 border-t border-[#1E2E28] flex justify-end">
            <button
              onClick={() => handleUpdate('session_timeout_minutes')}
              disabled={savingKey === 'session_timeout_minutes'}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-[#141E19] hover:bg-[#1E2E28] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-white rounded-lg cursor-pointer disabled:opacity-50"
            >
              <Save size={13} className="text-[#19E6A0]" />
              <span>{savingKey === 'session_timeout_minutes' ? 'Saving…' : 'Save Change'}</span>
            </button>
          </div>
        </div>

        {/* Max Upload Size */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 pb-3 border-b border-[#1E2E28]">
              <HardDrive size={16} className="text-[#19E6A0]" />
              <h3 className="text-sm font-bold text-white font-display">
                Maximum Dataset CSV Upload Size
              </h3>
            </div>
            <p className="text-xs text-[#718279] mt-2 mb-4">
              Maximum allowable file size in megabytes for telemetry datasets uploaded by operators.
            </p>
            <div className="flex items-center gap-3">
              <input
                type="number"
                min="1"
                max="500"
                value={formValues.max_upload_size_mb || ''}
                onChange={(e) => handleChange('max_upload_size_mb', e.target.value)}
                className="w-32 bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-[#19E6A0]"
              />
              <span className="text-xs font-mono text-[#A4B8AC]">Megabytes (MB)</span>
            </div>
          </div>
          <div className="pt-4 border-t border-[#1E2E28] flex justify-end">
            <button
              onClick={() => handleUpdate('max_upload_size_mb')}
              disabled={savingKey === 'max_upload_size_mb'}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-[#141E19] hover:bg-[#1E2E28] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-white rounded-lg cursor-pointer disabled:opacity-50"
            >
              <Save size={13} className="text-[#19E6A0]" />
              <span>{savingKey === 'max_upload_size_mb' ? 'Saving…' : 'Save Change'}</span>
            </button>
          </div>
        </div>

        {/* Alert Severity Threshold */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 pb-3 border-b border-[#1E2E28]">
              <ShieldAlert size={16} className="text-[#F5B942]" />
              <h3 className="text-sm font-bold text-white font-display">
                Default Alert Severity Threshold
              </h3>
            </div>
            <p className="text-xs text-[#718279] mt-2 mb-4">
              Minimum threat classification severity required before an alert is dispatched to the active SOC triage queue.
            </p>
            <div className="flex items-center gap-3">
              <select
                value={formValues.default_alert_severity_threshold || 'medium'}
                onChange={(e) => handleChange('default_alert_severity_threshold', e.target.value)}
                className="bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none"
              >
                <option value="low">Low (Catch All Anomalies)</option>
                <option value="medium">Medium (Balanced Precision)</option>
                <option value="high">High (High-Confidence Threat)</option>
                <option value="critical">Critical (Critical Severity Only)</option>
              </select>
            </div>
          </div>
          <div className="pt-4 border-t border-[#1E2E28] flex justify-end">
            <button
              onClick={() => handleUpdate('default_alert_severity_threshold')}
              disabled={savingKey === 'default_alert_severity_threshold'}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-[#141E19] hover:bg-[#1E2E28] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-white rounded-lg cursor-pointer disabled:opacity-50"
            >
              <Save size={13} className="text-[#19E6A0]" />
              <span>{savingKey === 'default_alert_severity_threshold' ? 'Saving…' : 'Save Change'}</span>
            </button>
          </div>
        </div>

        {/* Public Registration Toggle */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 pb-3 border-b border-[#1E2E28]">
              <UserCheck size={16} className="text-[#19E6A0]" />
              <h3 className="text-sm font-bold text-white font-display">
                Public Standard User Registration
              </h3>
            </div>
            <p className="text-xs text-[#718279] mt-2 mb-4">
              Allow external operators to create Tier-1 Standard User accounts via the public Signup portal.
            </p>
            <div className="flex items-center gap-3">
              <select
                value={formValues.allow_public_registration || 'true'}
                onChange={(e) => handleChange('allow_public_registration', e.target.value)}
                className="w-full max-w-full bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none"
              >
                <option value="true">Enabled (Allow Standard Signup)</option>
                <option value="false">Disabled (Invite Only)</option>
              </select>
            </div>
          </div>
          <div className="pt-4 border-t border-[#1E2E28] flex justify-end">
            <button
              onClick={() => handleUpdate('allow_public_registration')}
              disabled={savingKey === 'allow_public_registration'}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-[#141E19] hover:bg-[#1E2E28] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-white rounded-lg cursor-pointer disabled:opacity-50"
            >
              <Save size={13} className="text-[#19E6A0]" />
              <span>{savingKey === 'allow_public_registration' ? 'Saving…' : 'Save Change'}</span>
            </button>
          </div>
        </div>

        {/* Audit Retention Days */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 pb-3 border-b border-[#1E2E28]">
              <FileText size={16} className="text-[#35C7B8]" />
              <h3 className="text-sm font-bold text-white font-display">
                Audit Retention Policy
              </h3>
            </div>
            <p className="text-xs text-[#718279] mt-2 mb-4">
              Operational lifetime in days for security telemetry and access logs before archival.
            </p>
            <div className="flex items-center gap-3">
              <input
                type="number"
                min="30"
                max="3650"
                value={formValues.audit_retention_days || ''}
                onChange={(e) => handleChange('audit_retention_days', e.target.value)}
                className="w-32 bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-[#19E6A0]"
              />
              <span className="text-xs font-mono text-[#A4B8AC]">Days</span>
            </div>
          </div>
          <div className="pt-4 border-t border-[#1E2E28] flex justify-end">
            <button
              onClick={() => handleUpdate('audit_retention_days')}
              disabled={savingKey === 'audit_retention_days'}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-[#141E19] hover:bg-[#1E2E28] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs font-mono text-white rounded-lg cursor-pointer disabled:opacity-50"
            >
              <Save size={13} className="text-[#19E6A0]" />
              <span>{savingKey === 'audit_retention_days' ? 'Saving…' : 'Save Change'}</span>
            </button>
          </div>
        </div>
      </div>

      {/* Backup & Recovery Governance */}
      <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-[#1E2E28]">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Archive size={16} className="text-[#19E6A0] shrink-0" />
              <h2 className="text-sm font-bold text-white font-display">
                Backup &amp; Recovery Governance
              </h2>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0] whitespace-nowrap">
                SHA-256 VERIFIED
              </span>
            </div>
            <p className="text-xs text-[#718279] mt-1">
              Create SHA-256 verified database snapshots, verify manifest integrity, download archives, and run isolated recovery validation without modifying the live database.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <label className="flex items-center gap-1.5 text-xs font-mono text-[#A4B8AC] cursor-pointer">
              <input
                type="checkbox"
                checked={includeArtifacts}
                onChange={(e) => setIncludeArtifacts(e.target.checked)}
                className="rounded border-[#1E2E28] bg-[#141E19]"
              />
              <span>Include Artifacts</span>
            </label>
            <button
              type="button"
              onClick={handleCreateBackup}
              disabled={creatingBackup}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#19E6A0] hover:bg-[#19E6A0]/90 text-[#070D0B] font-semibold text-xs cursor-pointer disabled:opacity-50 whitespace-nowrap"
            >
              <Database size={13} />
              <span>{creatingBackup ? 'Creating…' : 'Create Backup'}</span>
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-[#A4B8AC]">
          <span className="px-2.5 py-1 rounded bg-[#070D0B] border border-[#1E2E28]">
            Engine: <strong className="text-white uppercase">{backupData?.current_database_type || 'sqlite3'}</strong>
          </span>
          <span className="px-2.5 py-1 rounded bg-[#070D0B] border border-[#1E2E28]">
            Live DB Overwrite: <strong className="text-[#F5B942]">BLOCKED IN BROWSER (ISOLATED VALIDATION ONLY)</strong>
          </span>
        </div>

        {backupsLoading ? (
          <div className="py-6 text-center text-xs font-mono text-[#718279]">
            Loading verified backup inventory…
          </div>
        ) : !backupData?.backups?.length ? (
          <div className="py-6 text-center text-xs font-mono text-[#718279] border border-dashed border-[#1E2E28] rounded-lg">
            No backup archives found in the configured backup directory. Click &quot;Create Backup&quot; to generate a SHA-256 verified snapshot.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-[#1E2E28] text-[10px] text-[#718279] uppercase">
                  <th className="py-2 px-3">Backup ID</th>
                  <th className="py-2 px-3">Created</th>
                  <th className="py-2 px-3">Engine / Size</th>
                  <th className="py-2 px-3">Integrity</th>
                  <th className="py-2 px-3">Restore Eligibility</th>
                  <th className="py-2 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2E28]/60">
                {backupData.backups.map((b) => (
                  <tr key={b.backup_id} className="hover:bg-[#141E19]/40">
                    <td className="py-2.5 px-3 text-white font-semibold whitespace-nowrap">{b.backup_id}</td>
                    <td className="py-2.5 px-3 text-[#A4B8AC] whitespace-nowrap">
                      {b.created_at ? new Date(b.created_at).toLocaleString() : 'Unknown'}
                    </td>
                    <td className="py-2.5 px-3 text-[#A4B8AC] whitespace-nowrap">
                      {b.database_type} · {b.database_size_bytes ? `${(b.database_size_bytes / 1024).toFixed(1)} KB` : '—'}
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          b.integrity_status === 'verified'
                            ? 'bg-[#19E6A0]/15 text-[#19E6A0] border border-[#19E6A0]/30'
                            : 'bg-[#FF5D68]/15 text-[#FF5D68] border border-[#FF5D68]/30'
                        }`}
                      >
                        {b.integrity_status}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      {b.restore_eligible ? (
                        <span className="text-[#19E6A0]">Eligible (Isolated)</span>
                      ) : (
                        <span className="text-[#FF5D68]">Ineligible</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => handleVerifyBackup(b.backup_id)}
                          disabled={activeBackupOp === `verify:${b.backup_id}`}
                          className="px-2 py-1 rounded bg-[#141E19] border border-[#1E2E28] hover:border-[#35C7B8]/50 text-[11px] text-[#35C7B8] cursor-pointer"
                        >
                          Verify
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDownloadBackup(b.backup_id)}
                          disabled={activeBackupOp === `download:${b.backup_id}` || b.integrity_status !== 'verified'}
                          className="px-2 py-1 rounded bg-[#141E19] border border-[#1E2E28] hover:border-[#19E6A0]/50 text-[11px] text-[#A4B8AC] hover:text-white inline-flex items-center gap-1 cursor-pointer disabled:opacity-40"
                        >
                          <Download size={11} />
                          <span>Zip</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => setRestoreConfirmTarget(b)}
                          disabled={!b.restore_eligible}
                          className="px-2 py-1 rounded bg-[#F5B942]/15 border border-[#F5B942]/40 hover:bg-[#F5B942]/25 text-[11px] text-[#F5B942] cursor-pointer disabled:opacity-40"
                        >
                          Validate Restore
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Offline Recovery Command Sub-panel */}
        {backupData?.backups?.length > 0 && (
          <div className="mt-2 p-4 rounded-lg bg-[#070D0B] border border-[#1E2E28] space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal size={14} className="text-[#35C7B8]" />
                <span className="text-xs font-bold text-white font-display">
                  Offline Recovery Command
                </span>
              </div>
              <select
                aria-label="Select backup for offline recovery command"
                value={selectedCliBackupId}
                onChange={(e) => setSelectedCliBackupId(e.target.value)}
                className="bg-[#141E19] border border-[#1E2E28] rounded px-2.5 py-1 text-[11px] font-mono text-white focus:outline-none max-w-full"
              >
                {backupData.backups.map((b) => (
                  <option key={b.backup_id} value={b.backup_id}>
                    {b.backup_id} ({b.integrity_status})
                  </option>
                ))}
              </select>
            </div>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-2.5 rounded bg-[#0E1512] border border-[#1E2E28]">
              <code className="text-[11px] font-mono text-[#19E6A0] break-all">
                {`python manage.py verify_backup_restore ${selectedCliBackupId}`}
              </code>
              <button
                type="button"
                onClick={async () => {
                  const cmd = `python manage.py verify_backup_restore ${selectedCliBackupId}`;
                  try {
                    await navigator.clipboard.writeText(cmd);
                    setCopiedCli('copied');
                  } catch {
                    setCopiedCli('failed');
                  } finally {
                    setTimeout(() => setCopiedCli(''), 2500);
                  }
                }}
                className="flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#141E19] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-[11px] font-mono text-[#A4B8AC] hover:text-white cursor-pointer whitespace-nowrap shrink-0 self-start sm:self-auto"
              >
                {copiedCli === 'copied' ? (
                  <>
                    <Check size={12} className="text-[#19E6A0]" />
                    <span className="text-[#19E6A0]">Copied</span>
                  </>
                ) : copiedCli === 'failed' ? (
                  <span className="text-[#FF5D68]">Copy failed</span>
                ) : (
                  <>
                    <Copy size={12} />
                    <span>Copy command</span>
                  </>
                )}
              </button>
            </div>
            <p className="text-[11px] text-[#718279] leading-relaxed">
              Run from the <code className="text-[#A4B8AC]">backend/</code> directory to verify the backup manifest and perform an isolated recovery test without modifying the active database. Full database replacement is an offline maintenance operation performed while the web server is stopped.
            </p>
          </div>
        )}

        {/* Verified Backup Retention Pruning Policy */}
        <div className="mt-2 p-4 rounded-lg bg-[#070D0B] border border-[#1E2E28] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2E28] pb-2">
            <div>
              <span className="text-xs font-bold text-white font-display">
                Verified Backup Retention Policy
              </span>
              <p className="text-[11px] text-[#718279] mt-0.5">
                Only SHA-256 verified backups older than the minimum age are eligible. Unverified, active, or newest N verified backups are never deleted.
              </p>
            </div>
            <label className="flex items-center gap-2 text-xs font-mono text-[#A4B8AC] cursor-pointer">
              <input
                type="checkbox"
                checked={retentionEnabledInput}
                onChange={(e) => setRetentionEnabledInput(e.target.checked)}
              />
              <span>Enable Policy</span>
            </label>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs font-mono">
            <label className="flex items-center gap-2 text-[#A4B8AC]">
              <span>Keep Verified:</span>
              <input
                type="number"
                min="1"
                max="100"
                value={keepCountInput}
                onChange={(e) => setKeepCountInput(e.target.value)}
                className="w-20 bg-[#141E19] border border-[#1E2E28] rounded px-2 py-1 text-xs text-white"
              />
            </label>
            <label className="flex items-center gap-2 text-[#A4B8AC]">
              <span>Min Age (hrs):</span>
              <input
                type="number"
                min="0"
                max="8760"
                value={minAgeHoursInput}
                onChange={(e) => setMinAgeHoursInput(e.target.value)}
                className="w-20 bg-[#141E19] border border-[#1E2E28] rounded px-2 py-1 text-xs text-white"
              />
            </label>
            <button
              type="button"
              onClick={handleSaveRetention}
              disabled={Boolean(retentionBusy)}
              className="px-3 py-1 rounded bg-[#141E19] border border-[#1E2E28] hover:border-[#19E6A0]/40 text-xs text-white cursor-pointer"
            >
              {retentionBusy === 'save' ? 'Saving…' : 'Save Policy'}
            </button>
            <button
              type="button"
              onClick={handleDryRunPrune}
              disabled={Boolean(retentionBusy)}
              className="px-3 py-1 rounded bg-[#141E19] border border-[#1E2E28] hover:border-[#35C7B8]/40 text-xs text-[#35C7B8] cursor-pointer"
            >
              {retentionBusy === 'dry_run' ? 'Previewing…' : 'Preview Dry-Run'}
            </button>
            <button
              type="button"
              onClick={() => setPruneConfirmOpen(true)}
              disabled={Boolean(retentionBusy) || !(retention?.predicted_deletions?.length > 0)}
              className="px-3 py-1 rounded bg-[#FF5D68]/15 border border-[#FF5D68]/40 text-xs text-[#FF5D68] cursor-pointer disabled:opacity-40"
            >
              Prune Eligible ({retention?.predicted_deletions?.length ?? 0})
            </button>
          </div>

          {retention && (
            <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-[#A4B8AC]">
              <span>Verified Backups: <strong className="text-[#19E6A0]">{retention.verified_count}</strong></span>
              <span>·</span>
              <span>Unverified Preserved: <strong className="text-white">{retention.unverified_count}</strong></span>
              <span>·</span>
              <span>Predicted Deletions: <strong className="text-[#F5B942]">{retention.predicted_deletions?.length ?? 0}</strong></span>
              {retention.policy?.last_pruned_at && (
                <>
                  <span>·</span>
                  <span>Last Pruned: <strong className="text-white">{new Date(retention.policy.last_pruned_at).toLocaleString()}</strong></span>
                </>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Prune Confirmation Modal */}
      {pruneConfirmOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-md rounded-xl bg-[#0E1512] border border-[#FF5D68]/40 p-5 space-y-4 shadow-panel">
            <div className="flex items-center justify-between border-b border-[#1E2E28] pb-3">
              <div className="flex items-center gap-2 text-[#FF5D68]">
                <AlertTriangle size={18} />
                <h3 className="text-sm font-bold text-white font-display">Confirm Verified Backup Pruning</h3>
              </div>
              <button
                type="button"
                onClick={() => setPruneConfirmOpen(false)}
                className="text-[#718279] hover:text-white p-1"
              >
                <X size={15} />
              </button>
            </div>
            <div className="text-xs text-[#A4B8AC] space-y-2">
              <p>
                This will permanently delete <strong className="text-white">{retention?.predicted_deletions?.length ?? 0}</strong> older verified backup archive(s) while preserving the newest <strong className="text-[#19E6A0]">{retention?.policy?.keep_count ?? keepCountInput}</strong> verified backups and all unverified backups.
              </p>
              <ul className="list-disc pl-5 font-mono text-[11px] text-[#F5B942]">
                {(retention?.predicted_deletions || []).map((d) => (
                  <li key={d.backup_id}>{d.backup_id}</li>
                ))}
              </ul>
            </div>
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#1E2E28]">
              <button
                type="button"
                onClick={() => setPruneConfirmOpen(false)}
                className="px-3 py-1.5 rounded-lg bg-[#141E19] border border-[#1E2E28] text-xs text-[#A4B8AC] hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmPrune}
                disabled={retentionBusy === 'prune'}
                className="px-3 py-1.5 rounded-lg bg-[#FF5D68] text-white font-semibold text-xs cursor-pointer disabled:opacity-50"
              >
                {retentionBusy === 'prune' ? 'Pruning…' : 'Confirm Prune'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Restore Validation Confirmation Modal */}
      {restoreConfirmTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-md rounded-xl bg-[#0E1512] border border-[#F5B942]/40 p-5 space-y-4 shadow-panel">
            <div className="flex items-center justify-between border-b border-[#1E2E28] pb-3">
              <div className="flex items-center gap-2 text-[#F5B942]">
                <ShieldCheck size={18} />
                <h3 className="text-sm font-bold text-white font-display">Confirm Isolated Restore Validation</h3>
              </div>
              <button
                type="button"
                onClick={() => setRestoreConfirmTarget(null)}
                className="text-[#718279] hover:text-white p-1"
              >
                <X size={15} />
              </button>
            </div>
            <div className="text-xs text-[#A4B8AC] space-y-2 leading-relaxed">
              <p>
                Backup ID: <strong className="text-white font-mono">{restoreConfirmTarget.backup_id}</strong>
              </p>
              <p className="p-2.5 rounded bg-[#F5B942]/10 border border-[#F5B942]/30 text-[#F5B942]">
                Safety Notice: This action verifies SHA-256 manifest checksums and performs an isolated temporary recovery test (<code>PRAGMA integrity_check</code>). Your active production database will <strong>not</strong> be overwritten.
              </p>
            </div>
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#1E2E28]">
              <button
                type="button"
                onClick={() => setRestoreConfirmTarget(null)}
                className="px-3 py-1.5 rounded-lg bg-[#141E19] border border-[#1E2E28] text-xs text-[#A4B8AC] hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmRestoreValidation}
                disabled={activeBackupOp === `restore:${restoreConfirmTarget.backup_id}`}
                className="px-3 py-1.5 rounded-lg bg-[#F5B942] text-[#070D0B] font-semibold text-xs cursor-pointer disabled:opacity-50"
              >
                {activeBackupOp ? 'Validating…' : 'Run Isolated Validation'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
