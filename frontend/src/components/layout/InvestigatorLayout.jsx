import React, { useState, useEffect } from 'react';
import { Outlet, NavLink, useLocation, useNavigate, Link } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import {
  LayoutDashboard,
  Layers,
  ShieldAlert,
  Flame,
  Activity,
  Network,
  Cpu,
  FileText,
  User,
  ChevronLeft,
  ChevronRight,
  LogOut,
  Shield,
  ExternalLink,
  CheckCircle2,
  AlertTriangle,
  FlaskConical,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { healthService } from '../../services/otherServices';

const INVESTIGATOR_NAV = [
  { to: '/investigator/overview', label: 'Overview', icon: LayoutDashboard },
  { to: '/investigator/queue', label: 'Investigation Queue', icon: Layers },
  { to: '/investigator/alerts', label: 'Security Alerts', icon: ShieldAlert },
  { to: '/investigator/incidents', label: 'Incidents', icon: Flame },
  { to: '/investigator/live-monitoring', label: 'Live Monitoring', icon: Activity },
  { to: '/investigator/network', label: 'Network Monitor', icon: Network },
  { to: '/investigator/feature-importance', label: 'Feature Importance', icon: Cpu },
  { to: '/investigator/anomaly-lab', label: 'Anomaly Lab (Exp)', icon: FlaskConical },
  { to: '/investigator/reports', label: 'Investigation Reports', icon: FileText },
  { to: '/investigator/profile', label: 'My Profile', icon: User },
];

export default function InvestigatorLayout() {
  const [collapsed, setCollapsed] = useState(false);
  const [healthStatus, setHealthStatus] = useState('operational');
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();

  useEffect(() => {
    let isMounted = true;
    healthService
      .check()
      .then((res) => {
        if (isMounted && res?.status) {
          setHealthStatus(res.status === 'ok' ? 'operational' : res.status);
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
  const currentNav = INVESTIGATOR_NAV.find((item) => location.pathname.startsWith(item.to)) || {
    label: 'SOC Investigation Console',
  };

  const isPaddedRoute =
    location.pathname === '/investigator' ||
    location.pathname === '/investigator/overview' ||
    location.pathname === '/investigator/queue';

  return (
    <div className="soc-shell flex h-screen w-screen overflow-hidden bg-bg-primary text-text-primary font-sans selection:bg-accent-emerald/20 selection:text-accent-emerald">
      {/* Investigator Sidebar */}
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
                <span className="text-[10px] font-mono text-accent-cyan tracking-wider uppercase font-semibold mt-0.5">
                  INVESTIGATOR SOC
                </span>
              </motion.div>
            )}
          </AnimatePresence>
        </div>

        {/* Navigation Items */}
        <nav className="flex-1 py-3 px-2 space-y-1 overflow-y-auto">
          {INVESTIGATOR_NAV.map((item) => {
            const Icon = item.icon;
            const isActive =
              location.pathname === item.to ||
              (item.to !== '/investigator/overview' && location.pathname.startsWith(item.to));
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
            title="Switch to Standard Workspace"
            className="flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium text-text-muted hover:text-accent-cyan hover:bg-bg-card/70 transition-colors no-underline group"
          >
            <ExternalLink size={15} className="flex-shrink-0 text-text-muted group-hover:text-accent-cyan" />
            {!collapsed && <span className="truncate">Standard Workspace</span>}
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

      {/* Main Viewport */}
      <div className="flex flex-col flex-1 min-w-0 overflow-hidden bg-bg-primary">
        {/* Topbar */}
        <header className="h-14 bg-bg-secondary border-b border-border flex items-center justify-between px-4 sm:px-6 z-20 flex-shrink-0">
          {/* Breadcrumbs */}
          <div className="flex items-center gap-2 text-xs">
            <span className="text-text-muted font-mono uppercase tracking-wider text-2xs">INVESTIGATOR</span>
            <span className="text-border">/</span>
            <span className="text-text-primary font-semibold">{currentNav.label}</span>
          </div>

          {/* Right Action Cluster */}
          <div className="flex items-center gap-3">
            {/* System Health Badge */}
            <div
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[11px] font-mono ${
                healthStatus === 'operational'
                  ? 'bg-status-safe-dim/60 border-status-safe/30 text-status-safe'
                  : 'bg-status-warning-dim/60 border-status-warning/30 text-status-warning'
              }`}
            >
              {healthStatus === 'operational' ? (
                <CheckCircle2 size={12} className="text-status-safe" />
              ) : (
                <AlertTriangle size={12} className="text-status-warning" />
              )}
              <span className="uppercase">{healthStatus}</span>
            </div>

            {/* Investigator Clearance Pill */}
            <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-accent-cyan-dim/60 border border-accent-cyan/30 text-accent-cyan text-[11px] font-mono font-semibold">
              <Shield size={11} />
              <span>TIER 2 • INVESTIGATOR</span>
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
        <main
          className={`soc-main-surface flex-1 overflow-y-auto overflow-x-hidden bg-bg-primary text-text-primary ${
            isPaddedRoute ? 'p-4 sm:p-6' : 'flex flex-col'
          }`}
        >
          <Outlet />
        </main>
      </div>
    </div>
  );
}
