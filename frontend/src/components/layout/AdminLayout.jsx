import React, { useState, useEffect } from 'react';
import { Outlet, NavLink, useLocation, useNavigate, Link } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import {
  LayoutDashboard,
  Users,
  UserCheck,
  ShieldAlert,
  Database,
  Cpu,
  Activity,
  ScrollText,
  Sliders,
  ChevronLeft,
  ChevronRight,
  LogOut,
  Shield,
  ExternalLink,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { adminService } from '../../services/adminService';

const ADMIN_NAV = [
  { to: '/admin-panel/overview', label: 'Overview', icon: LayoutDashboard },
  { to: '/admin-panel/users', label: 'User Governance', icon: Users },
  { to: '/admin-panel/investigators', label: 'Investigators', icon: UserCheck },
  { to: '/admin-panel/access-control', label: 'Access Control', icon: ShieldAlert },
  { to: '/admin-panel/datasets', label: 'Dataset Registry', icon: Database },
  { to: '/admin-panel/models', label: 'Model Governance', icon: Cpu },
  { to: '/admin-panel/system-health', label: 'System Health', icon: Activity },
  { to: '/admin-panel/audit-logs', label: 'Audit Telemetry', icon: ScrollText },
  { to: '/admin-panel/settings', label: 'Platform Settings', icon: Sliders },
];

export default function AdminLayout() {
  const [collapsed, setCollapsed] = useState(false);
  const [healthStatus, setHealthStatus] = useState('healthy');
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();

  useEffect(() => {
    let isMounted = true;
    adminService
      .getSystemHealth()
      .then((res) => {
        if (isMounted && res?.status) {
          setHealthStatus(res.status);
        }
      })
      .catch(() => {
        if (isMounted) setHealthStatus('degraded');
      });
    return () => {
      isMounted = false;
    };
  }, []);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  // Find active nav item for breadcrumb
  const currentNav = ADMIN_NAV.find((item) => location.pathname.startsWith(item.to)) || {
    label: 'Platform Governance',
  };

  return (
    <div className="soc-shell flex h-screen w-screen overflow-hidden bg-bg-primary text-text-primary font-sans selection:bg-accent-emerald/20 selection:text-accent-emerald">
      {/* Admin Sidebar */}
      <motion.aside
        animate={{ width: collapsed ? 64 : 240 }}
        transition={{ duration: 0.2, ease: 'easeInOut' }}
        className="relative flex flex-col bg-bg-secondary border-r border-border flex-shrink-0 z-30 select-none"
      >
        {/* Brand Bar */}
        <div className="h-14 flex items-center px-3.5 border-b border-border gap-3">
          <div className="w-8 h-8 rounded-lg bg-[#0A130F] border border-accent-emerald/40 p-1 flex items-center justify-center shadow-glow-sm flex-shrink-0">
            <img src="/cyberkavach-logo.jpg" alt="Logo" className="w-full h-full object-contain" />
          </div>
          <AnimatePresence>
            {!collapsed && (
              <motion.div
                initial={{ opacity: 0, x: -6 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: -6 }}
                transition={{ duration: 0.15 }}
                className="flex flex-col min-w-0"
              >
                <div className="flex items-center gap-1 leading-none">
                  <span className="font-bold text-sm tracking-tight text-text-primary font-display">CyberKavach</span>
                  <span className="font-bold text-sm tracking-tight text-accent-emerald font-display">AI</span>
                </div>
                <span className="text-[10px] font-mono text-status-critical tracking-wider uppercase font-semibold mt-0.5">
                  ADMIN CONSOLE
                </span>
              </motion.div>
            )}
          </AnimatePresence>
        </div>

        {/* Navigation Items */}
        <nav className="flex-1 py-3 px-2 space-y-1 overflow-y-auto">
          {ADMIN_NAV.map((item) => {
            const Icon = item.icon;
            const isActive = location.pathname === item.to || (item.to !== '/admin-panel/overview' && location.pathname.startsWith(item.to));
            return (
              <NavLink
                key={item.to}
                to={item.to}
                title={collapsed ? item.label : undefined}
                className={`flex items-center gap-3 px-2.5 py-2 rounded-lg text-xs font-medium transition-all group no-underline ${
                  isActive
                    ? 'bg-accent-emerald/15 text-accent-emerald border border-accent-emerald/30 shadow-sm font-semibold'
                    : 'text-text-secondary hover:text-text-primary hover:bg-bg-card/70 border border-transparent'
                }`}
              >
                <Icon
                  size={16}
                  className={`flex-shrink-0 ${
                    isActive ? 'text-accent-emerald' : 'text-text-muted group-hover:text-text-primary transition-colors'
                  }`}
                />
                {!collapsed && <span className="truncate">{item.label}</span>}
              </NavLink>
            );
          })}
        </nav>

        {/* Bottom Section */}
        <div className="p-2 border-t border-border space-y-1">
          <Link
            to="/"
            title="Switch to Standard SOC Workspace"
            className="flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium text-text-muted hover:text-accent-cyan hover:bg-bg-card/70 transition-colors no-underline group"
          >
            <ExternalLink size={15} className="flex-shrink-0 text-text-muted group-hover:text-accent-cyan" />
            {!collapsed && <span className="truncate">SOC Workspace</span>}
          </Link>

          <button
            onClick={() => setCollapsed(!collapsed)}
            className="w-full flex items-center justify-center p-2 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-card/70 transition-colors"
            title={collapsed ? 'Expand Sidebar' : 'Collapse Sidebar'}
          >
            {collapsed ? <ChevronRight size={15} /> : <ChevronLeft size={15} />}
          </button>
        </div>
      </motion.aside>

      {/* Main Administrative Viewport */}
      <div className="flex flex-col flex-1 min-w-0 overflow-hidden bg-bg-primary">
        {/* Topbar */}
        <header className="h-14 bg-bg-secondary border-b border-border flex items-center justify-between px-4 sm:px-6 z-20 flex-shrink-0">
          {/* Breadcrumbs */}
          <div className="flex items-center gap-2 text-xs">
            <span className="text-text-muted font-mono uppercase tracking-wider text-2xs">ADMIN PANEL</span>
            <span className="text-border">/</span>
            <span className="text-text-primary font-semibold">{currentNav.label}</span>
          </div>

          {/* Right Action Cluster */}
          <div className="flex items-center gap-3">
            {/* System Health Badge */}
            <div
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[11px] font-mono ${
                healthStatus === 'healthy'
                  ? 'bg-status-safe-dim/60 border-status-safe/30 text-status-safe'
                  : 'bg-status-warning-dim/60 border-status-warning/30 text-status-warning'
              }`}
            >
              {healthStatus === 'healthy' ? (
                <CheckCircle2 size={12} className="text-status-safe" />
              ) : (
                <AlertTriangle size={12} className="text-status-warning" />
              )}
              <span className="uppercase">{healthStatus}</span>
            </div>

            {/* Admin Role Pill */}
            <div className="flex items-center gap-1 px-2.5 py-1 rounded-full bg-status-critical-dim border border-status-critical/30 text-status-critical text-[11px] font-mono font-semibold">
              <Shield size={11} />
              <span>SUPERUSER GOVERNANCE</span>
            </div>

            {/* User Info & Logout */}
            <div className="flex items-center gap-2 pl-2 border-l border-border">
              <span className="text-xs font-mono text-text-secondary hidden md:inline">
                {user?.username}
              </span>
              <button
                onClick={handleLogout}
                className="p-1.5 text-text-muted hover:text-status-critical hover:bg-bg-card/70 rounded-lg transition-colors cursor-pointer"
                title="Sign Out"
              >
                <LogOut size={15} />
              </button>
            </div>
          </div>
        </header>

        {/* Content Body */}
        <main className="soc-main-surface flex-1 overflow-y-auto overflow-x-hidden p-4 sm:p-6 bg-bg-primary text-text-primary">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
