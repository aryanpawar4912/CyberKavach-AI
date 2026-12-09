import React, { useState, useRef, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Shield,
  Search,
  Bell,
  RefreshCw,
  ChevronDown,
  LogOut,
  User,
  Settings,
  Menu,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { useApp } from '../../context/AppContext';

export default function Topbar({ onRefresh }) {
  const { user, logout } = useAuth();
  const { notifications, systemStatus, setMobileNavOpen } = useApp();
  const [showProfile, setShowProfile] = useState(false);
  const [showNotifs, setShowNotifs] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [searchVal, setSearchVal] = useState('');
  const profileRef = useRef(null);
  const notifRef = useRef(null);
  const navigate = useNavigate();

  useEffect(() => {
    const handler = (e) => {
      if (profileRef.current && !profileRef.current.contains(e.target)) setShowProfile(false);
      if (notifRef.current && !notifRef.current.contains(e.target)) setShowNotifs(false);
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  const handleRefresh = async () => {
    setRefreshing(true);
    if (onRefresh) await onRefresh();
    setTimeout(() => setRefreshing(false), 800);
  };

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const handleSearch = (event) => {
    event.preventDefault();
    const query = searchVal.trim();
    if (query) navigate(`/detection-history?search=${encodeURIComponent(query)}`);
  };

  const statusMeta = {
    checking: {
      text: 'text-text-muted',
      badge: 'border-border bg-bg-primary/70 text-text-muted',
    },
    operational: {
      text: 'text-status-safe',
      badge: 'border-status-safe/30 bg-status-safe-dim/60 text-status-safe',
    },
    degraded: {
      text: 'text-status-warning',
      badge: 'border-status-warning/30 bg-status-warning-dim/60 text-status-warning',
    },
    offline: {
      text: 'text-status-critical',
      badge: 'border-status-critical/30 bg-status-critical-dim/60 text-status-critical',
    },
  };

  const activeStatus = statusMeta[systemStatus] || statusMeta.checking;
  const unreadCount = notifications.filter((n) => !n.read).length;

  return (
    <header className="app-topbar soc-topbar h-topbar flex items-center justify-between gap-3 px-4 bg-bg-secondary border-b border-border flex-shrink-0 z-30">
      {/* Left: Mobile Menu, Identity, Environment & Search */}
      <div className="flex items-center gap-2.5 sm:gap-3 min-w-0">
        <button
          type="button"
          onClick={() => setMobileNavOpen(true)}
          className="md:hidden p-1.5 rounded-lg border border-border bg-bg-card text-text-secondary hover:text-text-primary"
          aria-label="Open navigation menu"
        >
          <Menu size={16} />
        </button>
        <div className="flex items-center gap-2 min-w-0">
          <Shield size={17} className="text-accent-emerald flex-shrink-0" strokeWidth={1.75} />
          <span className="text-sm font-semibold text-text-primary tracking-tight truncate">
            CyberKavach <span className="text-accent-emerald">AI</span>
          </span>
          <span className="soc-env-badge hidden sm:inline-flex items-center text-[10px] font-medium text-accent-cyan bg-accent-cyan-dim/40 border border-accent-cyan/25 px-1.5 py-0.5 rounded">
            {import.meta.env.DEV ? 'DEV' : 'PROD'}
          </span>
        </div>

        {/* Detection-history search */}
        <form
          onSubmit={handleSearch}
          className="hidden lg:flex items-center gap-2 bg-bg-primary border border-border rounded-md px-2.5 py-1.5 w-48 xl:w-64 focus-within:border-accent-emerald/60 transition-colors"
        >
          <Search size={12} className="text-text-muted flex-shrink-0" />
          <input
            value={searchVal}
            onChange={(e) => setSearchVal(e.target.value)}
            placeholder="Search detections…"
            aria-label="Search detections"
            className="bg-transparent text-xs text-text-primary placeholder-text-muted outline-none w-full"
          />
          <button type="submit" className="sr-only">
            Search detections
          </button>
        </form>
      </div>

      {/* Right: Telemetry status, Refresh, Notifications, Profile */}
      <div className="flex items-center gap-1.5 sm:gap-2 flex-shrink-0">
        {/* Backend system status */}
        <div
          className={`hidden sm:flex items-center gap-1.5 px-2 py-1 rounded border text-[11px] font-mono ${activeStatus.badge}`}
          title={`Backend status: ${systemStatus}`}
        >
          <span
            className={`inline-block w-1.5 h-1.5 rounded-full bg-current ${
              systemStatus === 'operational' ? 'status-dot-live' : ''
            }`}
          />
          <span className="uppercase tracking-wider">{systemStatus}</span>
        </div>

        <div className="hidden sm:block w-px h-4 bg-border mx-0.5" aria-hidden="true" />

        {/* Refresh */}
        <button
          type="button"
          onClick={handleRefresh}
          className="p-1.5 rounded-md text-text-muted hover:text-accent-emerald hover:bg-bg-elevated transition-colors"
          title="Refresh data"
          aria-label="Refresh data"
        >
          <RefreshCw size={14} className={refreshing ? 'animate-spin text-accent-emerald' : ''} />
        </button>

        {/* Notifications */}
        <div className="relative" ref={notifRef}>
          <button
            type="button"
            onClick={() => setShowNotifs(!showNotifs)}
            className="relative p-1.5 rounded-md text-text-muted hover:text-text-primary hover:bg-bg-elevated transition-colors"
            title="Notifications"
            aria-label="Notifications"
            aria-expanded={showNotifs}
          >
            <Bell size={14} />
            {unreadCount > 0 && (
              <span className="absolute -top-0.5 -right-0.5 min-w-[14px] h-[14px] px-0.5 text-[9px] font-mono bg-status-critical text-white rounded-full flex items-center justify-center font-semibold">
                {unreadCount > 9 ? '9+' : unreadCount}
              </span>
            )}
          </button>

          {showNotifs && (
            <div className="soc-dropdown absolute right-0 top-9 w-72 sm:w-80 bg-bg-card border border-border rounded-md shadow-panel z-50 overflow-hidden">
              <div className="flex items-center justify-between px-3 py-2 border-b border-border bg-bg-secondary/60">
                <span className="text-xs font-semibold text-text-primary">Notifications</span>
                <span className="font-mono text-[10px] text-text-muted">{unreadCount} unread</span>
              </div>
              <div className="max-h-64 overflow-y-auto">
                {notifications.length === 0 ? (
                  <div className="px-3 py-6 text-center text-xs text-text-muted">
                    No notifications
                  </div>
                ) : (
                  notifications.slice(0, 10).map((n) => (
                    <div
                      key={n.id}
                      className="px-3 py-2.5 border-b border-border-subtle hover:bg-bg-elevated/70 transition-colors"
                    >
                      <div className="text-xs text-text-primary">{n.message}</div>
                      <div className="font-mono text-[10px] text-text-muted mt-0.5">{n.time}</div>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>

        {/* Profile */}
        <div className="relative" ref={profileRef}>
          <button
            type="button"
            onClick={() => setShowProfile(!showProfile)}
            className="flex items-center gap-1.5 px-2 py-1 rounded-md text-text-secondary hover:text-text-primary hover:bg-bg-elevated transition-colors"
            aria-label="User profile menu"
            aria-expanded={showProfile}
          >
            <div className="w-5 h-5 rounded-full bg-accent-emerald-dim border border-border-accent flex items-center justify-center flex-shrink-0">
              <User size={10} className="text-accent-emerald" />
            </div>
            <span className="hidden sm:block text-xs font-medium truncate max-w-28">
              {user?.username || 'No authenticated user'}
            </span>
            <ChevronDown size={11} className="text-text-muted" />
          </button>

          {showProfile && (
            <div className="soc-dropdown absolute right-0 top-9 w-52 bg-bg-card border border-border rounded-md shadow-panel z-50 overflow-hidden">
              <div className="px-3 py-2.5 border-b border-border bg-bg-secondary/60">
                <div className="text-xs font-semibold text-text-primary truncate">
                  {user?.username || 'No authenticated user'}
                </div>
                <div className="text-[11px] text-text-muted truncate">
                  {user?.email || 'No email on file'}
                </div>
              </div>
              {user?.role === 'administrator' && (
                <button
                  type="button"
                  onClick={() => {
                    setShowProfile(false);
                    navigate('/admin-panel/overview');
                  }}
                  className="w-full flex items-center gap-2 px-3 py-2 text-xs text-status-critical hover:text-white hover:bg-status-critical/10 transition-colors font-semibold"
                >
                  <Shield size={12} className="text-status-critical" /> Admin Panel
                </button>
              )}
              {(user?.role === 'investigator' || user?.role === 'security_analyst') && (
                <button
                  type="button"
                  onClick={() => {
                    setShowProfile(false);
                    navigate('/investigator/overview');
                  }}
                  className="w-full flex items-center gap-2 px-3 py-2 text-xs text-[#35C7B8] hover:text-white hover:bg-[#35C7B8]/10 transition-colors font-semibold"
                >
                  <Shield size={12} className="text-[#35C7B8]" /> Investigator SOC
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setShowProfile(false);
                  navigate('/profile');
                }}
                className="w-full flex items-center gap-2 px-3 py-2 text-xs text-text-secondary hover:text-text-primary hover:bg-bg-elevated transition-colors"
              >
                <User size={12} /> Operator Profile
              </button>
              <button
                type="button"
                onClick={() => {
                  setShowProfile(false);
                  navigate('/settings');
                }}
                className="w-full flex items-center gap-2 px-3 py-2 text-xs text-text-secondary hover:text-text-primary hover:bg-bg-elevated transition-colors"
              >
                <Settings size={12} /> Settings & Diagnostics
              </button>
              <button
                type="button"
                onClick={handleLogout}
                className="w-full flex items-center gap-2 px-3 py-2 text-xs text-status-critical hover:bg-status-critical-dim/50 transition-colors border-t border-border"
              >
                <LogOut size={12} /> Sign Out
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
