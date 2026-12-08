import React from 'react';
import {
  ShieldAlert,
  Users,
  ShieldCheck,
  Shield,
  Check,
  X,
  Eye,
  Lock,
  AlertCircle,
  HelpCircle,
  Sliders,
} from 'lucide-react';

const CAPABILITIES = [
  { domain: 'Public Self-Registration', standard: true, investigator: false, admin: false, notes: 'Self-registers with standard_user role only' },
  { domain: 'Personal Dataset Upload & Detection', standard: true, investigator: true, admin: true, notes: 'Scoped strictly to dataset ownership' },
  { domain: 'Global Dataset Repository Inspection', standard: false, investigator: true, admin: true, notes: 'Full platform dataset visibility' },
  { domain: 'Security Alerts (Read / Inspect)', standard: false, investigator: true, admin: 'read_only', notes: 'Admins have read-only inspection clearance' },
  { domain: 'Security Alerts (Triage / Escalate)', standard: false, investigator: true, admin: false, notes: 'Operational SOC duty restricted to Investigators' },
  { domain: 'Incident Investigations (Read)', standard: false, investigator: true, admin: 'read_only', notes: 'Audit visibility without mutation rights' },
  { domain: 'Incident Lifecycle (Create / Status Update)', standard: false, investigator: true, admin: false, notes: 'Admins are strictly denied incident mutations' },
  { domain: 'Live Telemetry & Flows (Read)', standard: false, investigator: true, admin: 'read_only', notes: 'Admins observe live network traffic counters' },
  { domain: 'Packet Sniffer / Interface Control (Start/Stop)', standard: false, investigator: true, admin: false, notes: 'Requires active SOC Operator clearance' },
  { domain: 'Global User Directory & Search', standard: false, investigator: false, admin: true, notes: 'Governance restricted to Administrators' },
  { domain: 'User Activation / Deactivation', standard: false, investigator: false, admin: true, notes: 'Superuser-controlled status toggling' },
  { domain: 'Investigator Invitations (Issue / Revoke)', standard: false, investigator: false, admin: true, notes: 'Single-use cryptographic invitations' },
  { domain: 'Administrator Promotion in UI', standard: false, investigator: false, admin: false, notes: 'FORBIDDEN in UI: Django Superuser command only' },
  { domain: 'Platform System Health Diagnostics', standard: false, investigator: false, admin: true, notes: 'Database, storage, and ML model diagnostics' },
  { domain: 'Immutable Security Audit Logs', standard: false, investigator: false, admin: true, notes: 'Append-only tamper-evident compliance logs' },
  { domain: 'Platform Configuration Settings', standard: false, investigator: false, admin: true, notes: 'Session timeouts, upload limits, thresholds' },
];

export default function AccessControlGovernance() {
  const renderStatus = (val) => {
    if (val === true) {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0] text-[10px] font-bold">
          <Check size={11} />
          <span>ALLOWED</span>
        </span>
      );
    }
    if (val === 'read_only') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#35C7B8]/10 border border-[#35C7B8]/30 text-[#35C7B8] text-[10px] font-bold">
          <Eye size={11} />
          <span>READ-ONLY</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-[#FF5D68] text-[10px] font-bold">
        <X size={11} />
        <span>DENIED</span>
      </span>
    );
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1E2E28]">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white tracking-tight font-display">
            Role Governance & Access Control Matrix
          </h1>
          <p className="text-xs text-[#A4B8AC] mt-1">
            Authoritative Role-Based Access Control (RBAC) policy and domain enforcement boundaries across CyberKavach AI.
          </p>
        </div>

        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#0E1512] border border-[#1E2E28] text-xs font-mono text-[#A4B8AC] whitespace-nowrap shrink-0 self-start lg:self-auto">
          <Lock size={13} className="text-[#19E6A0] shrink-0" />
          <span>RBAC POLICY: STRICT ENFORCEMENT</span>
        </div>
      </div>

      {/* 3 Role Definition Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Standard User */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#1E2E28] flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <span className="text-[10px] font-mono text-[#718279] uppercase tracking-wider">Tier 1</span>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#35C7B8]/10 text-[#35C7B8] border border-[#35C7B8]/30 font-bold">
                standard_user
              </span>
            </div>
            <h3 className="text-base font-bold text-white font-display mb-1">Standard User</h3>
            <p className="text-xs text-[#A4B8AC] leading-relaxed mb-4">
              Self-registered external operator or business stakeholder. Authorized for personal threat telemetry, personal dataset evaluation and individual detection reports.
            </p>
          </div>
          <div className="pt-3 border-t border-[#1E2E28] text-[11px] font-mono text-[#718279]">
            ✓ Zero SOC triage privileges<br />
            ✓ Isolated dataset ownership<br />
            ✓ Public registration enabled
          </div>
        </div>

        {/* Investigator */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#19E6A0]/30 shadow-[0_0_20px_rgba(25,230,160,0.06)] flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <span className="text-[10px] font-mono text-[#718279] uppercase tracking-wider">Tier 2</span>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#19E6A0]/10 text-[#19E6A0] border border-[#19E6A0]/30 font-bold">
                investigator
              </span>
            </div>
            <h3 className="text-base font-bold text-white font-display mb-1">Security Investigator</h3>
            <p className="text-xs text-[#A4B8AC] leading-relaxed mb-4">
              Tactical SOC analyst provisioned via administrator invitation. Authorized to triage incoming security alerts, escalate and update incident lifecycles, and control packet monitoring.
            </p>
          </div>
          <div className="pt-3 border-t border-[#1E2E28] text-[11px] font-mono text-[#718279]">
            ✓ Full SOC operational clearance<br />
            ✓ Incident creation & status mutation<br />
            ✗ No user or admin governance
          </div>
        </div>

        {/* Administrator */}
        <div className="p-5 rounded-xl bg-[#0E1512] border border-[#FF5D68]/30 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-3">
              <span className="text-[10px] font-mono text-[#718279] uppercase tracking-wider">Tier 3</span>
              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-[#FF5D68]/10 text-[#FF5D68] border border-[#FF5D68]/30 font-bold">
                administrator
              </span>
            </div>
            <h3 className="text-base font-bold text-white font-display mb-1">Platform Administrator</h3>
            <p className="text-xs text-[#A4B8AC] leading-relaxed mb-4">
              Superuser-controlled governance officer. Authorized for user directory management, investigator invitation issuance, platform configuration, system diagnostics, and compliance audit inspection.
            </p>
          </div>
          <div className="pt-3 border-t border-[#1E2E28] text-[11px] font-mono text-[#718279]">
            ✓ Full platform governance<br />
            ✓ Read-only alert/incident auditing<br />
            ✗ No incident operational mutation
          </div>
        </div>
      </div>

      {/* Security Architectural Notice Banner */}
      <div className="p-4 rounded-xl bg-[#0A100D] border border-[#1E2E28] flex items-start gap-3">
        <AlertCircle className="w-5 h-5 text-[#F5B942] flex-shrink-0 mt-0.5" />
        <div className="text-xs text-[#A4B8AC] leading-relaxed">
          <strong className="text-white">Strict Separation of Duties (SOD) Compliance:</strong>{' '}
          In accordance with enterprise cybersecurity guidelines, Administrators are granted comprehensive audit inspection rights, but are strictly prohibited from mutating or closing SOC incidents. Conversely, Investigators cannot manage user credentials or platform settings. Promotion to Administrator is restricted exclusively to command-line Django Superuser provisioning to prevent privilege escalation attacks.
        </div>
      </div>

      {/* 16-Domain Matrix Table */}
      <div className="rounded-xl bg-[#0E1512] border border-[#1E2E28] overflow-hidden">
        <div className="p-4 border-b border-[#1E2E28] bg-[#0A100D] flex items-center justify-between">
          <h3 className="text-xs font-mono font-bold text-white uppercase tracking-wider">
            Domain Permission Matrix (16 Functional Domains)
          </h3>
          <span className="text-[11px] font-mono text-[#718279]">
            ENFORCED VIA DJANGO PERMISSIONS & SIMPLEJWT
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-[#1E2E28] text-[#718279] bg-[#070D0B]/50">
                <th className="py-3 px-4">FUNCTIONAL DOMAIN</th>
                <th className="py-3 px-4 text-center">STANDARD USER</th>
                <th className="py-3 px-4 text-center">INVESTIGATOR</th>
                <th className="py-3 px-4 text-center">ADMINISTRATOR</th>
                <th className="py-3 px-4">ENFORCEMENT POLICY / NOTES</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2E28]/60">
              {CAPABILITIES.map((cap, idx) => (
                <tr key={idx} className="hover:bg-[#141E19]/30 transition-colors">
                  <td className="py-3 px-4 font-semibold text-white">
                    {cap.domain}
                  </td>
                  <td className="py-3 px-4 text-center">
                    {renderStatus(cap.standard)}
                  </td>
                  <td className="py-3 px-4 text-center">
                    {renderStatus(cap.investigator)}
                  </td>
                  <td className="py-3 px-4 text-center">
                    {renderStatus(cap.admin)}
                  </td>
                  <td className="py-3 px-4 text-[11px] text-[#A4B8AC]">
                    {cap.notes}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
