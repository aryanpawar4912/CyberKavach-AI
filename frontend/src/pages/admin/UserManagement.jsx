import React, { useState, useEffect, useCallback } from 'react';
import {
  Users, UserPlus, Shield, Search, CheckCircle2,
  AlertTriangle, RefreshCw, Copy, Check, X,
  Mail, KeyRound, Ban, UserCheck
} from 'lucide-react';
import { adminService } from '../../services/adminService';
import { useAuth } from '../../context/AuthContext';

export default function UserManagement() {
  const { user: currentUser } = useAuth();

  const [activeTab, setActiveTab] = useState('users'); // 'users' | 'invitations'
  const [users, setUsers] = useState([]);
  const [invitations, setInvitations] = useState([]);
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [actionSuccess, setActionSuccess] = useState('');

  // Filters
  const [searchQuery, setSearchQuery] = useState('');
  const [roleFilter, setRoleFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  // Modals
  const [showInviteModal, setShowInviteModal] = useState(false);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteDays, setInviteDays] = useState(7);
  const [inviteSubmitting, setInviteSubmitting] = useState(false);
  const [inviteError, setInviteError] = useState('');
  const [generatedInvite, setGeneratedInvite] = useState(null);
  const [copiedLink, setCopiedLink] = useState(false);

  // Status toggle confirmation
  const [toggleConfirmUser, setToggleConfirmUser] = useState(null);
  const [toggleSubmitting, setToggleSubmitting] = useState(false);
  const [toggleError, setToggleError] = useState('');

  // Load Data
  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [statsData, usersData, invitesData] = await Promise.all([
        adminService.getUserStats().catch(() => null),
        adminService.getUsers({
          search: searchQuery || undefined,
          role: roleFilter || undefined,
          status: statusFilter || undefined,
        }),
        adminService.getInvitations(),
      ]);

      if (statsData) setStats(statsData);
      setUsers(Array.isArray(usersData) ? usersData : (usersData?.results || []));
      setInvitations(Array.isArray(invitesData) ? invitesData : (invitesData?.results || []));
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load user administration records.');
    } finally {
      setLoading(false);
    }
  }, [searchQuery, roleFilter, statusFilter]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  // Handle Invite Creation
  const handleCreateInvite = async (e) => {
    e.preventDefault();
    if (!inviteEmail.trim()) {
      setInviteError('Please specify recipient analyst email.');
      return;
    }
    setInviteSubmitting(true);
    setInviteError('');
    try {
      const res = await adminService.createInvitation({
        email: inviteEmail.trim(),
        expires_in_days: Number(inviteDays) || 7,
      });
      setGeneratedInvite(res);
      setActionSuccess(`Invitation created for ${res.email}`);
      loadData();
    } catch (err) {
      setInviteError(
        err.response?.data?.email?.[0] ||
        err.response?.data?.detail ||
        'Failed to generate investigator invitation.'
      );
    } finally {
      setInviteSubmitting(false);
    }
  };

  // Copy Link
  const handleCopyLink = () => {
    if (!generatedInvite?.invitation_link) return;
    navigator.clipboard.writeText(generatedInvite.invitation_link);
    setCopiedLink(true);
    setTimeout(() => setCopiedLink(false), 2500);
  };

  // Handle Status Toggle Confirm
  const handleToggleStatus = async () => {
    if (!toggleConfirmUser) return;
    setToggleSubmitting(true);
    setToggleError('');
    try {
      const newStatus = !toggleConfirmUser.is_active;
      await adminService.toggleUserStatus(toggleConfirmUser.id, newStatus);
      setActionSuccess(
        `Operator ${toggleConfirmUser.username} ${newStatus ? 'activated' : 'deactivated'} successfully.`
      );
      setToggleConfirmUser(null);
      loadData();
    } catch (err) {
      setToggleError(
        err.response?.data?.error ||
        err.response?.data?.detail ||
        'Unable to modify operator status.'
      );
    } finally {
      setToggleSubmitting(false);
    }
  };

  // Handle Revoke Invite
  const handleRevokeInvite = async (inviteId) => {
    try {
      await adminService.revokeInvitation(inviteId);
      setActionSuccess('Invitation revoked successfully.');
      loadData();
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to revoke invitation.');
    }
  };

  const roleBadge = (role) => {
    switch (role) {
      case 'administrator':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-medium bg-[#19E6A0]/15 text-[#19E6A0] border border-[#19E6A0]/30">
            <Shield size={10} /> Administrator
          </span>
        );
      case 'investigator':
      case 'security_analyst':
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-medium bg-[#35C7B8]/15 text-[#35C7B8] border border-[#35C7B8]/30">
            <KeyRound size={10} /> Security Analyst
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-medium bg-[#4E665C]/20 text-[#8FA39A] border border-[#4E665C]/30">
            <Users size={10} /> Standard User
          </span>
        );
    }
  };

  const statusBadge = (isActive) => {
    if (isActive) {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-medium bg-[#19E6A0]/10 text-[#19E6A0] border border-[#19E6A0]/25">
          <span className="w-1.5 h-1.5 rounded-full bg-[#19E6A0] animate-pulse" /> Active
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-medium bg-[#FF4D4D]/10 text-[#FF4D4D] border border-[#FF4D4D]/25">
        <span className="w-1.5 h-1.5 rounded-full bg-[#FF4D4D]" /> Deactivated
      </span>
    );
  };

  return (
    <div className="space-y-6">
      {/* Header Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-4 border-b border-[#1E2E28]">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <span className="px-2 py-0.5 rounded bg-[#19E6A0]/10 text-[#19E6A0] text-[10px] font-mono border border-[#19E6A0]/25 uppercase tracking-wider">
              ADMINISTRATION CLEARANCE
            </span>
            <span className="text-xs text-[#6B857B] font-mono">// RBAC GATEWAY</span>
          </div>
          <h1 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            <Users className="text-[#19E6A0]" size={22} />
            User Management & Access Control
          </h1>
          <p className="text-xs text-[#8FA39A] mt-0.5">
            Manage operator identities, toggle clearance status, and dispatch cryptographically signed investigator invitations.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => {
              setInviteEmail('');
              setGeneratedInvite(null);
              setInviteError('');
              setShowInviteModal(true);
            }}
            className="px-3.5 py-2 rounded-lg bg-[#19E6A0] hover:bg-[#16CF90] text-[#070D0B] font-semibold text-xs tracking-wide flex items-center gap-2 shadow-[0_0_15px_rgba(25,230,160,0.2)] hover:shadow-[0_0_20px_rgba(25,230,160,0.35)] transition-all cursor-pointer"
          >
            <UserPlus size={15} />
            <span>Invite Security Analyst</span>
          </button>

          <button
            onClick={loadData}
            title="Refresh Directory"
            className="p-2 rounded-lg bg-[#111A16] hover:bg-[#16231E] border border-[#1E2E28] text-[#8FA39A] hover:text-white transition-all cursor-pointer"
          >
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
          </button>
        </div>
      </div>

      {/* Notifications */}
      {actionSuccess && (
        <div className="p-3 rounded-xl bg-[#19E6A0]/10 border border-[#19E6A0]/30 flex items-center justify-between text-xs text-[#19E6A0]">
          <div className="flex items-center gap-2">
            <CheckCircle2 size={16} />
            <span>{actionSuccess}</span>
          </div>
          <button onClick={() => setActionSuccess('')} className="text-[#6B857B] hover:text-white">
            <X size={14} />
          </button>
        </div>
      )}

      {error && (
        <div className="p-3 rounded-xl bg-[#FF4D4D]/10 border border-[#FF4D4D]/30 flex items-center justify-between text-xs text-[#FF4D4D]">
          <div className="flex items-center gap-2">
            <AlertTriangle size={16} />
            <span>{error}</span>
          </div>
          <button onClick={() => setError('')} className="text-[#FF4D4D]/70 hover:text-[#FF4D4D]">
            <X size={14} />
          </button>
        </div>
      )}

      {/* Stats Cards Banner */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <div className="p-3.5 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <span className="text-[10px] font-mono text-[#6B857B] uppercase block mb-1">Total Operators</span>
          <span className="text-xl font-bold text-white font-mono">{stats?.total_users ?? '—'}</span>
        </div>
        <div className="p-3.5 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <span className="text-[10px] font-mono text-[#6B857B] uppercase block mb-1">Standard Users</span>
          <span className="text-xl font-bold text-[#8FA39A] font-mono">{stats?.standard_users ?? '—'}</span>
        </div>
        <div className="p-3.5 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <span className="text-[10px] font-mono text-[#35C7B8] uppercase block mb-1">Security Analysts</span>
          <span className="text-xl font-bold text-[#35C7B8] font-mono">{stats?.security_analysts ?? '—'}</span>
        </div>
        <div className="p-3.5 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <span className="text-[10px] font-mono text-[#19E6A0] uppercase block mb-1">Administrators</span>
          <span className="text-xl font-bold text-[#19E6A0] font-mono">{stats?.administrators ?? '—'}</span>
        </div>
        <div className="p-3.5 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <span className="text-[10px] font-mono text-[#6B857B] uppercase block mb-1">Active Accounts</span>
          <span className="text-xl font-bold text-white font-mono">{stats?.active_users ?? '—'}</span>
        </div>
        <div className="p-3.5 rounded-xl bg-[#0E1512] border border-[#1E2E28]">
          <span className="text-[10px] font-mono text-[#FFB703] uppercase block mb-1">Pending Invites</span>
          <span className="text-xl font-bold text-[#FFB703] font-mono">{stats?.pending_invitations ?? '—'}</span>
        </div>
      </div>

      {/* Navigation Tabs & Filter Bar */}
      <div className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          {/* Tabs */}
          <div className="flex items-center gap-1 p-1 rounded-lg bg-[#111A16] border border-[#1E2E28] w-fit">
            <button
              onClick={() => setActiveTab('users')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-all ${
                activeTab === 'users'
                  ? 'bg-[#19E6A0]/15 text-[#19E6A0] border border-[#19E6A0]/30 shadow-sm'
                  : 'text-[#8FA39A] hover:text-white'
              }`}
            >
              Operator Directory ({users.length})
            </button>
            <button
              onClick={() => setActiveTab('invitations')}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-all ${
                activeTab === 'invitations'
                  ? 'bg-[#19E6A0]/15 text-[#19E6A0] border border-[#19E6A0]/30 shadow-sm'
                  : 'text-[#8FA39A] hover:text-white'
              }`}
            >
              Investigator Invitations ({invitations.length})
            </button>
          </div>

          {/* Search & Filters */}
          {activeTab === 'users' && (
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-[200px]">
                <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#6B857B]" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search operators..."
                  className="w-full h-8 pl-8 pr-3 rounded-lg bg-[#111A16] border border-[#1E2E28] text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0]"
                />
              </div>

              <select
                value={roleFilter}
                onChange={(e) => setRoleFilter(e.target.value)}
                className="h-8 px-2.5 rounded-lg bg-[#111A16] border border-[#1E2E28] text-xs text-white focus:outline-none focus:border-[#19E6A0]"
              >
                <option value="">All Roles</option>
                <option value="administrator">Administrator</option>
                <option value="security_analyst">Security Analyst</option>
                <option value="standard_user">Standard User</option>
              </select>

              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="h-8 px-2.5 rounded-lg bg-[#111A16] border border-[#1E2E28] text-xs text-white focus:outline-none focus:border-[#19E6A0]"
              >
                <option value="">All Statuses</option>
                <option value="active">Active</option>
                <option value="inactive">Deactivated</option>
              </select>
            </div>
          )}
        </div>

        {/* Tab 1: Users Directory */}
        {activeTab === 'users' && (
          <div className="rounded-xl border border-[#1E2E28] bg-[#0E1512] overflow-hidden shadow-xl">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1E2E28] bg-[#111A16] text-[#8FA39A] font-mono uppercase text-[10px]">
                    <th className="py-3 px-4">Operator</th>
                    <th className="py-3 px-4">Email</th>
                    <th className="py-3 px-4">Role Clearance</th>
                    <th className="py-3 px-4">Status</th>
                    <th className="py-3 px-4">Last Authentication</th>
                    <th className="py-3 px-4">Date Commissioned</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E2E28]/60">
                  {users.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-8 text-center text-[#6B857B]">
                        {loading ? 'Querying SOC operator directory…' : 'No operator accounts found matching criteria.'}
                      </td>
                    </tr>
                  ) : (
                    users.map((u) => {
                      const isCurrent = u.id === currentUser?.id;
                      return (
                        <tr key={u.id} className="hover:bg-[#131E19]/50 transition-colors">
                          <td className="py-3 px-4">
                            <div className="flex items-center gap-2.5">
                              <div className="w-7 h-7 rounded-lg bg-[#16231E] border border-[#1E2E28] flex items-center justify-center font-mono font-bold text-[11px] text-[#19E6A0]">
                                {u.username.substring(0, 2).toUpperCase()}
                              </div>
                              <div>
                                <span className="font-medium text-white block">
                                  {u.username}
                                  {isCurrent && (
                                    <span className="ml-1.5 text-[9px] px-1.5 py-0.2 rounded bg-[#19E6A0]/15 text-[#19E6A0] font-mono">
                                      YOU
                                    </span>
                                  )}
                                </span>
                                {(u.first_name || u.last_name) && (
                                  <span className="text-[11px] text-[#6B857B]">
                                    {[u.first_name, u.last_name].filter(Boolean).join(' ')}
                                  </span>
                                )}
                              </div>
                            </div>
                          </td>

                          <td className="py-3 px-4 text-[#D8E2DC] font-mono">{u.email || '—'}</td>

                          <td className="py-3 px-4">{roleBadge(u.role)}</td>

                          <td className="py-3 px-4">{statusBadge(u.is_active)}</td>

                          <td className="py-3 px-4 text-[#8FA39A] font-mono text-[11px]">
                            {u.last_login ? new Date(u.last_login).toLocaleString() : 'Never'}
                          </td>

                          <td className="py-3 px-4 text-[#8FA39A] font-mono text-[11px]">
                            {u.date_joined ? new Date(u.date_joined).toLocaleDateString() : '—'}
                          </td>

                          <td className="py-3 px-4 text-right">
                            <button
                              disabled={isCurrent}
                              onClick={() => {
                                setToggleError('');
                                setToggleConfirmUser(u);
                              }}
                              className={`px-2.5 py-1 rounded text-[11px] font-medium transition-all ${
                                isCurrent
                                  ? 'text-[#4E665C] cursor-not-allowed'
                                  : u.is_active
                                  ? 'bg-[#FF4D4D]/10 hover:bg-[#FF4D4D]/20 text-[#FF4D4D] border border-[#FF4D4D]/30 cursor-pointer'
                                  : 'bg-[#19E6A0]/10 hover:bg-[#19E6A0]/20 text-[#19E6A0] border border-[#19E6A0]/30 cursor-pointer'
                              }`}
                              title={isCurrent ? 'Self-deactivation protected' : (u.is_active ? 'Deactivate Operator' : 'Reactivate Operator')}
                            >
                              {u.is_active ? 'Deactivate' : 'Activate'}
                            </button>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Tab 2: Investigator Invitations */}
        {activeTab === 'invitations' && (
          <div className="rounded-xl border border-[#1E2E28] bg-[#0E1512] overflow-hidden shadow-xl">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1E2E28] bg-[#111A16] text-[#8FA39A] font-mono uppercase text-[10px]">
                    <th className="py-3 px-4">Recipient Email</th>
                    <th className="py-3 px-4">Clearance Role</th>
                    <th className="py-3 px-4">Invited By</th>
                    <th className="py-3 px-4">Dispatched At</th>
                    <th className="py-3 px-4">Expiration</th>
                    <th className="py-3 px-4">Invitation Status</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E2E28]/60">
                  {invitations.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-8 text-center text-[#6B857B]">
                        No investigator invitations recorded. Click &quot;Invite Security Analyst&quot; to issue an invitation.
                      </td>
                    </tr>
                  ) : (
                    invitations.map((inv) => {
                      const effStatus = inv.effective_status || inv.status;
                      return (
                      <tr key={inv.id} className="hover:bg-[#131E19]/50 transition-colors">
                        <td className="py-3 px-4 font-medium text-white">{inv.email}</td>

                        <td className="py-3 px-4">{roleBadge(inv.role || 'investigator')}</td>

                        <td className="py-3 px-4 text-[#8FA39A] font-mono text-[11px]">{inv.invited_by_username || inv.invited_by || 'Admin'}</td>

                        <td className="py-3 px-4 text-[#8FA39A] font-mono text-[11px]">
                          {new Date(inv.created_at).toLocaleString()}
                        </td>

                        <td className="py-3 px-4 text-[#8FA39A] font-mono text-[11px]">
                          {new Date(inv.expires_at).toLocaleString()}
                        </td>

                        <td className="py-3 px-4">
                          <span
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-mono font-medium ${
                              effStatus === 'pending'
                                ? 'bg-[#FFB703]/15 text-[#FFB703] border border-[#FFB703]/30'
                                : effStatus === 'accepted'
                                ? 'bg-[#19E6A0]/15 text-[#19E6A0] border border-[#19E6A0]/30'
                                : 'bg-[#FF4D4D]/15 text-[#FF4D4D] border border-[#FF4D4D]/30'
                            }`}
                          >
                            {effStatus.toUpperCase()}
                          </span>
                        </td>

                        <td className="py-3 px-4 text-right">
                          {effStatus === 'pending' && (
                            <button
                              onClick={() => handleRevokeInvite(inv.id)}
                              className="px-2.5 py-1 rounded bg-[#FF4D4D]/10 hover:bg-[#FF4D4D]/20 text-[#FF4D4D] border border-[#FF4D4D]/30 text-[11px] font-medium transition-all cursor-pointer"
                            >
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>

      {/* MODAL 1: Invite Security Analyst Modal */}
      {showInviteModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm">
          <div className="w-full max-w-md rounded-2xl bg-[#0E1512] border border-[#1E2E28] p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-[#1E2E28]">
              <div className="flex items-center gap-2">
                <div className="p-1.5 rounded-lg bg-[#35C7B8]/15 text-[#35C7B8]">
                  <KeyRound size={16} />
                </div>
                <h3 className="text-sm font-bold text-white">Invite Security Analyst</h3>
              </div>
              <button
                onClick={() => setShowInviteModal(false)}
                className="text-[#6B857B] hover:text-white"
              >
                <X size={16} />
              </button>
            </div>

            {generatedInvite ? (
              <div className="space-y-4">
                <div className="p-3.5 rounded-xl bg-[#19E6A0]/10 border border-[#19E6A0]/30 space-y-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-[#19E6A0]">
                    <CheckCircle2 size={16} />
                    <span>Cryptographic Invitation Dispatched</span>
                  </div>
                  <p className="text-[11px] text-[#8FA39A]">
                    An onboarding link has been generated for{' '}
                    <span className="text-white font-mono">{generatedInvite.email}</span>.
                  </p>
                </div>

                <div>
                  <label className="block text-[11px] font-mono text-[#8FA39A] mb-1.5">
                    Secure Activation Link:
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      readOnly
                      value={generatedInvite.invitation_link || ''}
                      className="flex-1 h-9 px-3 rounded-lg bg-[#111A16] border border-[#1E2E28] text-xs font-mono text-[#19E6A0] focus:outline-none"
                    />
                    <button
                      onClick={handleCopyLink}
                      className="h-9 px-3 rounded-lg bg-[#16231E] hover:bg-[#1E2E28] border border-[#1E2E28] text-white text-xs font-medium flex items-center gap-1.5 transition-all cursor-pointer"
                    >
                      {copiedLink ? <Check size={14} className="text-[#19E6A0]" /> : <Copy size={14} />}
                      <span>{copiedLink ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                </div>

                <div className="pt-2 flex justify-end">
                  <button
                    onClick={() => setShowInviteModal(false)}
                    className="px-4 py-2 rounded-lg bg-[#19E6A0] text-[#070D0B] font-semibold text-xs tracking-wide cursor-pointer"
                  >
                    Done
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleCreateInvite} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-[#D8E2DC] mb-1.5">
                    Analyst Email Address
                  </label>
                  <div className="relative">
                    <Mail size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#6B857B]" />
                    <input
                      type="email"
                      required
                      value={inviteEmail}
                      onChange={(e) => setInviteEmail(e.target.value)}
                      placeholder="analyst@organization.com"
                      className="w-full h-9 pl-9 pr-3 rounded-lg bg-[#111A16] border border-[#1E2E28] text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0]"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#D8E2DC] mb-1.5">
                    Token Validity Period
                  </label>
                  <select
                    value={inviteDays}
                    onChange={(e) => setInviteDays(e.target.value)}
                    className="w-full h-9 px-3 rounded-lg bg-[#111A16] border border-[#1E2E28] text-xs text-white focus:outline-none focus:border-[#19E6A0]"
                  >
                    <option value={1}>1 Day (Urgent Clearance)</option>
                    <option value={3}>3 Days</option>
                    <option value={7}>7 Days (Standard)</option>
                    <option value={14}>14 Days</option>
                  </select>
                </div>

                <div className="p-3 rounded-lg bg-[#131E19] border border-[#1E2E28] text-[11px] text-[#8FA39A]">
                  <p>
                    <strong className="text-white">Security Policy:</strong> The recipient will receive single-use clearance to create their investigator username and password. The token becomes invalid immediately upon acceptance.
                  </p>
                </div>

                {inviteError && (
                  <div className="p-2.5 rounded-lg bg-[#FF4D4D]/10 border border-[#FF4D4D]/30 text-xs text-[#FF4D4D] flex items-center gap-2">
                    <AlertTriangle size={14} className="flex-shrink-0" />
                    <span>{inviteError}</span>
                  </div>
                )}

                <div className="pt-2 flex items-center justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setShowInviteModal(false)}
                    className="px-3.5 py-2 rounded-lg bg-[#111A16] hover:bg-[#16231E] border border-[#1E2E28] text-xs text-[#8FA39A] hover:text-white transition-all cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={inviteSubmitting}
                    className="px-4 py-2 rounded-lg bg-[#19E6A0] hover:bg-[#16CF90] text-[#070D0B] font-semibold text-xs tracking-wide flex items-center gap-1.5 disabled:opacity-50 transition-all cursor-pointer"
                  >
                    {inviteSubmitting ? (
                      <RefreshCw size={13} className="animate-spin" />
                    ) : (
                      <KeyRound size={13} />
                    )}
                    <span>Dispatch Invitation</span>
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* MODAL 2: Operator Status Toggle Confirmation */}
      {toggleConfirmUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm">
          <div className="w-full max-w-sm rounded-2xl bg-[#0E1512] border border-[#1E2E28] p-5 shadow-2xl space-y-4">
            <div className="flex items-center gap-3">
              <div
                className={`p-2 rounded-xl ${
                  toggleConfirmUser.is_active
                    ? 'bg-[#FF4D4D]/15 text-[#FF4D4D]'
                    : 'bg-[#19E6A0]/15 text-[#19E6A0]'
                }`}
              >
                {toggleConfirmUser.is_active ? <Ban size={20} /> : <UserCheck size={20} />}
              </div>
              <div>
                <h3 className="text-sm font-bold text-white">
                  {toggleConfirmUser.is_active ? 'Deactivate Operator' : 'Reactivate Operator'}
                </h3>
                <span className="text-xs text-[#8FA39A] font-mono">@{toggleConfirmUser.username}</span>
              </div>
            </div>

            <p className="text-xs text-[#8FA39A] leading-relaxed">
              {toggleConfirmUser.is_active
                ? 'Deactivating this operator will immediately terminate all active JWT sessions and block further authentication.'
                : 'Reactivating this operator will restore standard platform authentication and assigned role clearance.'}
            </p>

            {toggleError && (
              <div className="p-2.5 rounded-lg bg-[#FF4D4D]/10 border border-[#FF4D4D]/30 text-xs text-[#FF4D4D] flex items-center gap-2">
                <AlertTriangle size={14} className="flex-shrink-0" />
                <span>{toggleError}</span>
              </div>
            )}

            <div className="pt-2 flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setToggleConfirmUser(null)}
                className="px-3.5 py-1.5 rounded-lg bg-[#111A16] hover:bg-[#16231E] border border-[#1E2E28] text-xs text-[#8FA39A] hover:text-white transition-all cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={toggleSubmitting}
                onClick={handleToggleStatus}
                className={`px-4 py-1.5 rounded-lg font-semibold text-xs tracking-wide flex items-center gap-1.5 disabled:opacity-50 transition-all cursor-pointer ${
                  toggleConfirmUser.is_active
                    ? 'bg-[#FF4D4D] hover:bg-[#E63939] text-white shadow-[0_0_15px_rgba(255,77,77,0.3)]'
                    : 'bg-[#19E6A0] hover:bg-[#16CF90] text-[#070D0B] shadow-[0_0_15px_rgba(25,230,160,0.3)]'
                }`}
              >
                {toggleSubmitting && <RefreshCw size={12} className="animate-spin" />}
                <span>{toggleConfirmUser.is_active ? 'Confirm Deactivation' : 'Confirm Activation'}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
