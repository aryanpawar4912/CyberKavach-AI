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
} from 'lucide-react';
import { adminService } from '../../services/adminService';

export default function AdminSettings() {
  const [settings, setSettings] = useState([]);
  const [formValues, setFormValues] = useState({});
  const [loading, setLoading] = useState(true);
  const [savingKey, setSavingKey] = useState(null);
  const [error, setError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');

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

  useEffect(() => {
    fetchSettings();
  }, []);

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
                className="bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none"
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
    </div>
  );
}
