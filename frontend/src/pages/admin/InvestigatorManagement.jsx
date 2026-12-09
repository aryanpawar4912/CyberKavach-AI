import React, { useState, useEffect } from 'react';
import {
  UserCheck,
  UserPlus,
  Mail,
  Shield,
  Clock,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  RotateCcw,
  Search,
  Filter,
  RefreshCw,
  Copy,
  Check,
  Send,
} from 'lucide-react';
import { adminService } from '../../services/adminService';

export default function InvestigatorManagement() {
  const [invitations, setInvitations] = useState([]);
  const [userStats, setUserStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  // Filter & Search
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');

  // Modal State
  const [showInviteModal, setShowInviteModal] = useState(false);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteName, setInviteName] = useState('');
  const [expiresInDays, setExpiresInDays] = useState(7);
  const [submitting, setSubmitting] = useState(false);
  const [inviteResult, setInviteResult] = useState(null);
  const [copiedToken, setCopiedToken] = useState(false);

  const fetchInvitations = async () => {
    setLoading(true);
    setError('');
    try {
      const params = {};
      if (statusFilter !== 'all') params.status = statusFilter;
      if (searchTerm) params.search = searchTerm;
      const [res, statsRes] = await Promise.all([
        adminService.getInvitations(params),
        adminService.getUserStats(),
      ]);
      // res may be paginated ({ results: [...] }) or array
      setInvitations(Array.isArray(res) ? res : res.results || []);
      setUserStats(statsRes || null);
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load investigator invitations.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchInvitations();
  }, [statusFilter]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    fetchInvitations();
  };

  const handleRevoke = async (id, email) => {
    if (!window.confirm(`Are you sure you want to revoke the invitation for ${email}?`)) {
      return;
    }
    try {
      await adminService.revokeInvitation(id);
      fetchInvitations();
    } catch (err) {
      alert(err.response?.data?.error || 'Failed to revoke invitation.');
    }
  };

  const handleCreateInvite = async (e) => {
    e.preventDefault();
    if (!inviteEmail) return;
    setSubmitting(true);
    try {
      const res = await adminService.createInvitation({
        email: inviteEmail.trim(),
        full_name: inviteName.trim(),
        expires_in_days: parseInt(expiresInDays, 10),
      });
      setInviteResult(res);
      fetchInvitations();
    } catch (err) {
      alert(err.response?.data?.error || err.response?.data?.email?.[0] || 'Invitation failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopyLink = (token) => {
    const inviteUrl = `${window.location.origin}/invitation/accept?token=${token}`;
    navigator.clipboard.writeText(inviteUrl);
    setCopiedToken(true);
    setTimeout(() => setCopiedToken(false), 2500);
  };

  const totalInvites = invitations.length;
  const pendingCount = userStats?.pending_invitations ?? invitations.filter((i) => (i.effective_status || i.status) === 'pending').length;
  const acceptedCount = userStats?.accepted_invitations ?? invitations.filter((i) => (i.effective_status || i.status) === 'accepted').length;
  const activeInvestigatorsCount = userStats?.investigators ?? acceptedCount;
  const revokedCount = (userStats ? (userStats.revoked_invitations ?? 0) + (userStats.expired_invitations ?? 0) : invitations.filter((i) => ['revoked', 'expired'].includes(i.effective_status || i.status)).length);

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-[#1E2E28]">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-white tracking-tight font-display">
            Investigator Provisioning & Access Invitations
          </h1>
          <p className="text-xs text-[#A4B8AC] mt-1">
            Administratively provision Security Analysts and Investigators via cryptographically signed single-use invitations.
          </p>
        </div>

        <button
          onClick={() => {
            setInviteResult(null);
            setInviteEmail('');
            setInviteName('');
            setShowInviteModal(true);
          }}
          className="flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#19E6A0] hover:bg-[#19E6A0]/90 text-[#070D0B] font-semibold text-xs transition-all shadow-[0_0_15px_rgba(25,230,160,0.3)] cursor-pointer"
        >
          <UserPlus size={15} />
          <span>New Investigator Invitation</span>
        </button>
      </div>

      {/* Summary KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5">
        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Total Issued
          </div>
          <div className="text-2xl font-bold font-mono text-white">{totalInvites}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">Invitation Records</div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Pending Acceptance
          </div>
          <div className="text-2xl font-bold font-mono text-[#F5B942]">{pendingCount}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">Awaiting Registration</div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Active Investigators
          </div>
          <div className="text-2xl font-bold font-mono text-[#19E6A0]">{activeInvestigatorsCount}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">{acceptedCount} Accepted Invitations</div>
        </div>

        <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <div className="text-[11px] font-mono text-[#718279] uppercase tracking-wider mb-1">
            Revoked / Expired
          </div>
          <div className="text-2xl font-bold font-mono text-[#FF5D68]">{revokedCount}</div>
          <div className="text-[10px] text-[#A4B8AC] mt-1">Nullified Tokens</div>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="p-4 rounded-xl bg-[#0E1512] border border-[#1E2E28] flex flex-col md:flex-row items-center justify-between gap-3">
        <form onSubmit={handleSearchSubmit} className="flex items-center gap-2 w-full md:w-80">
          <div className="relative flex-1">
            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#718279]" />
            <input
              type="text"
              placeholder="Search by email..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full bg-[#141E19] border border-[#1E2E28] rounded-lg pl-9 pr-3 py-1.5 text-xs font-mono text-white placeholder-[#718279] focus:outline-none focus:border-[#19E6A0]/50"
            />
          </div>
          <button
            type="submit"
            className="px-3 py-1.5 bg-[#141E19] border border-[#1E2E28] text-xs font-mono text-[#A4B8AC] hover:text-white rounded-lg"
          >
            Filter
          </button>
        </form>

        <div className="flex items-center gap-3 w-full md:w-auto justify-end">
          <div className="flex items-center gap-2 text-xs font-mono">
            <span className="text-[#718279]">Status:</span>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="bg-[#141E19] border border-[#1E2E28] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none whitespace-nowrap min-w-[130px]"
            >
              <option value="all">All Statuses</option>
              <option value="pending">Pending</option>
              <option value="accepted">Accepted</option>
              <option value="revoked">Revoked</option>
              <option value="expired">Expired</option>
            </select>
          </div>

          <button
            onClick={() => {
              setRefreshing(true);
              fetchInvitations();
            }}
            className="p-1.5 rounded-lg bg-[#141E19] border border-[#1E2E28] text-[#A4B8AC] hover:text-white"
            title="Refresh Table"
          >
            <RefreshCw size={14} className={refreshing ? 'animate-spin text-[#19E6A0]' : ''} />
          </button>
        </div>
      </div>

      {/* Invitations Table */}
      <div className="rounded-xl bg-[#0E1512] border border-[#1E2E28] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead>
              <tr className="border-b border-[#1E2E28] bg-[#0A100D] text-[#718279]">
                <th className="py-3 px-4">RECIPIENT</th>
                <th className="py-3 px-4">STATUS</th>
                <th className="py-3 px-4">ROLE ASSIGNED</th>
                <th className="py-3 px-4">INVITED BY</th>
                <th className="py-3 px-4">EXPIRES AT</th>
                <th className="py-3 px-4 text-right">ACTIONS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2E28]/60">
              {loading ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-[#718279]">
                    <div className="flex flex-col items-center gap-2">
                      <div className="w-6 h-6 border-2 border-[#1E2E28] border-t-[#19E6A0] rounded-full animate-spin" />
                      <span>Loading Invitations…</span>
                    </div>
                  </td>
                </tr>
              ) : invitations.length > 0 ? (
                invitations.map((inv) => (
                  <tr key={inv.id} className="hover:bg-[#141E19]/30 transition-colors">
                    <td className="py-3 px-4">
                      <div className="flex items-center gap-2">
                        <div className="w-7 h-7 rounded-full bg-[#19E6A0]/10 border border-[#19E6A0]/30 flex items-center justify-center text-[#19E6A0]">
                          <Mail size={13} />
                        </div>
                        <div>
                          <div className="text-white font-semibold">{inv.email}</div>
                          {inv.full_name && (
                            <div className="text-[11px] text-[#718279]">{inv.full_name}</div>
                          )}
                        </div>
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      {(() => {
                        const effStatus = inv.effective_status || inv.status;
                        return (
                      <span
                        className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-bold tracking-wide uppercase ${
                          effStatus === 'pending'
                            ? 'bg-[#F5B942]/10 border border-[#F5B942]/30 text-[#F5B942]'
                            : effStatus === 'accepted'
                            ? 'bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-[#19E6A0]'
                            : 'bg-[#FF5D68]/10 border border-[#FF5D68]/30 text-[#FF5D68]'
                        }`}
                      >
                        {effStatus === 'pending' && <Clock size={10} />}
                        {effStatus === 'accepted' && <CheckCircle2 size={10} />}
                        {(effStatus === 'revoked' || effStatus === 'expired') && <XCircle size={10} />}
                        <span>{effStatus}</span>
                      </span>
                        );
                      })()}
                    </td>
                    <td className="py-3 px-4">
                      <span className="text-[#19E6A0] bg-[#19E6A0]/10 border border-[#19E6A0]/25 px-2 py-0.5 rounded text-[10px] uppercase font-bold">
                        {inv.role || inv.role_assigned || 'INVESTIGATOR'}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-[#A4B8AC]">
                      {inv.invited_by_username || 'SOC Administrator'}
                    </td>
                    <td className="py-3 px-4 text-[#718279]">
                      {new Date(inv.expires_at).toLocaleDateString()}
                    </td>
                    <td className="py-3 px-4 text-right">
                      {(inv.effective_status || inv.status) === 'pending' ? (
                        <div className="flex items-center justify-end gap-2">
                          {inv.token && (
                            <button
                              onClick={() => handleCopyLink(inv.token)}
                              className="px-2 py-1 rounded bg-[#141E19] hover:bg-[#1E2E28] border border-[#1E2E28] text-[11px] text-[#35C7B8] flex items-center gap-1 cursor-pointer"
                              title="Copy Direct Invitation Link"
                            >
                              <Copy size={11} />
                              <span>Link</span>
                            </button>
                          )}
                          <button
                            onClick={() => handleRevoke(inv.id, inv.email)}
                            className="px-2 py-1 rounded bg-[#FF5D68]/10 hover:bg-[#FF5D68]/20 border border-[#FF5D68]/30 text-[11px] text-[#FF5D68] cursor-pointer"
                          >
                            Revoke
                          </button>
                        </div>
                      ) : (
                        <span className="text-[#718279] text-[11px]">—</span>
                      )}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-[#718279]">
                    No investigator invitations matching current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Invite Modal */}
      {showInviteModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-2xl bg-[#0E1512] border border-[#19E6A0]/40 p-6 shadow-[0_0_50px_rgba(0,0,0,0.9)]">
            <div className="flex items-center justify-between pb-4 border-b border-[#1E2E28]">
              <div className="flex items-center gap-2">
                <Shield className="w-5 h-5 text-[#19E6A0]" />
                <h3 className="text-base font-bold text-white font-display">
                  Invite Security Investigator
                </h3>
              </div>
              <button
                onClick={() => setShowInviteModal(false)}
                className="text-[#718279] hover:text-white"
              >
                ✕
              </button>
            </div>

            {inviteResult ? (
              <div className="py-4 space-y-4">
                <div className="p-3 rounded-xl bg-[#19E6A0]/10 border border-[#19E6A0]/30 text-center">
                  <CheckCircle2 className="w-8 h-8 text-[#19E6A0] mx-auto mb-2" />
                  <h4 className="text-sm font-bold text-white">Invitation Dispatched</h4>
                  <p className="text-xs text-[#A4B8AC] mt-1">
                    An activation token was generated for{' '}
                    <span className="text-white font-mono">{inviteResult.invitation?.email}</span>.
                  </p>
                </div>

                <div className="p-3 rounded-lg bg-[#070D0B] border border-[#1E2E28] space-y-1.5">
                  <span className="text-[10px] font-mono text-[#718279] uppercase block">
                    Direct Activation Link:
                  </span>
                  <div className="flex items-center justify-between gap-2">
                    <input
                      type="text"
                      readOnly
                      value={`${window.location.origin}/invitation/accept?token=${inviteResult.invitation?.token}`}
                      className="bg-transparent text-xs font-mono text-[#19E6A0] w-full truncate focus:outline-none"
                    />
                    <button
                      onClick={() => handleCopyLink(inviteResult.invitation?.token)}
                      className="p-1.5 rounded bg-[#141E19] hover:bg-[#1E2E28] text-white flex-shrink-0 cursor-pointer"
                    >
                      {copiedToken ? <Check size={14} className="text-[#19E6A0]" /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>

                <div className="flex justify-end pt-2">
                  <button
                    onClick={() => {
                      setShowInviteModal(false);
                      setInviteResult(null);
                    }}
                    className="px-4 py-2 bg-[#19E6A0] text-[#070D0B] font-bold text-xs rounded-lg hover:bg-[#19E6A0]/90"
                  >
                    Done
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleCreateInvite} className="py-4 space-y-4">
                <div>
                  <label className="block text-xs font-mono text-[#A4B8AC] mb-1.5">
                    Investigator Email Address *
                  </label>
                  <input
                    type="email"
                    required
                    placeholder="analyst@enterprise-soc.local"
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                    className="w-full bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white placeholder-[#718279] focus:outline-none focus:border-[#19E6A0]"
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-[#A4B8AC] mb-1.5">
                    Operator Full Name (Optional)
                  </label>
                  <input
                    type="text"
                    placeholder="Sarah Chen, Lead Threat Analyst"
                    value={inviteName}
                    onChange={(e) => setInviteName(e.target.value)}
                    className="w-full bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white placeholder-[#718279] focus:outline-none focus:border-[#19E6A0]"
                  />
                </div>

                <div>
                  <label className="block text-xs font-mono text-[#A4B8AC] mb-1.5">
                    Token Lifetime
                  </label>
                  <select
                    value={expiresInDays}
                    onChange={(e) => setExpiresInDays(e.target.value)}
                    className="w-full bg-[#141E19] border border-[#1E2E28] rounded-lg px-3 py-2 text-xs font-mono text-white focus:outline-none"
                  >
                    <option value={1}>24 Hours (High Security Emergency)</option>
                    <option value={3}>3 Days</option>
                    <option value={7}>7 Days (Recommended Standard)</option>
                    <option value={14}>14 Days</option>
                  </select>
                </div>

                <div className="p-3 rounded-lg bg-[#070D0B] border border-[#1E2E28] text-[11px] text-[#718279] leading-relaxed">
                  <span className="text-[#19E6A0] font-semibold">Security Note:</span> The invitee will receive clearance to access Security Alerts, Network Packet Telemetry, Live SOC Monitoring, and Incident Investigations. Application Administrator privileges cannot be assigned via invitation.
                </div>

                <div className="flex items-center justify-end gap-3 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowInviteModal(false)}
                    className="px-3 py-2 bg-[#141E19] text-xs font-mono text-[#A4B8AC] rounded-lg hover:text-white"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={submitting}
                    className="flex items-center gap-1.5 px-4 py-2 bg-[#19E6A0] hover:bg-[#19E6A0]/90 text-[#070D0B] font-bold text-xs rounded-lg shadow-[0_0_15px_rgba(25,230,160,0.3)] disabled:opacity-50"
                  >
                    <Send size={13} />
                    <span>{submitting ? 'Issuing…' : 'Generate Invitation'}</span>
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
