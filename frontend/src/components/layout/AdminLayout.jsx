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
  Menu,
  X,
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
  const [mobileOpen, setMobileOpen] = useState(false);
  const [healthStatus, setHealthStatus] = useState('healthy');
  const { user, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!mobileOpen) return undefined;
    const onKey = (e) => { if (e.key === 'Escape') setMobileOpen(false); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [mobileOpen]);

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

  const renderSidebarInner = (isMobile = false) => {
    const isCollapsed = isMobile ? false : collapsed;
    return (
      <>
        <div className="h-14 flex items-center justify-between px-3.5 border-b border-border gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-bg-primary border border-accent-emerald/40 p-1 flex items-center justify-center shadow-glow-sm flex-shrink-0">
              <img src="/cyberkavach-logo.jpg" alt="Logo" className="w-full h-full object-contain" />
            </div>
            <AnimatePresence>
              {!isCollapsed && (
                <motion.div
                  initial={{ opacity: 0, x: -6 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: -6 }}
                  transition={{ duration: 0.15 }}
                  className="flex flex-col min-w-0"
                >
                  <div className="flex items-center gap-1 leading-none">
                    <span className="font-bold text-sm tracking-tight text-text-primary">CyberKavach</span>
                    <span className="font-bold text-sm tracking-tight text-accent-cyan">AI</span>
                  </div>
                  <span className="text-[10px] font-mono text-status-critical tracking-wider uppercase font-semibold mt-0.5">
                    ADMIN CONSOLE
                  </span>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
          {isMobile && (
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="p-1.5 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-elevated"
              aria-label="Close admin menu"
            >
              <X size={16} />
            </button>
          )}
        </div>

        <nav className="flex-1 py-3 px-2 space-y-1 overflow-y-auto">
          {ADMIN_NAV.map((item) => {
            const Icon = item.icon;
            const isActive = location.pathname === item.to || (item.to !== '/admin-panel/overview' && location.pathname.startsWith(item.to));
            return (
              <NavLink
                key={item.to}
                to={item.to}
                title={isCollapsed ? item.label : undefined}
                className={`flex items-center gap-3 px-2.5 py-2.5 md:py-2 rounded-lg text-xs font-medium transition-all group no-underline ${
                  isActive
                    ? 'bg-accent-glow text-accent-cyan border border-accent-cyan/30 shadow-sm font-semibold'
                    : 'text-text-secondary hover:text-text-primary hover:bg-bg-card/70 border border-transparent'
                }`}
              >
                <Icon
                  size={16}
                  className={`flex-shrink-0 ${
                    isActive ? 'text-accent-cyan' : 'text-text-muted group-hover:text-text-primary transition-colors'
                  }`}
                />
                {!isCollapsed && <span className="truncate">{item.label}</span>}
              </NavLink>
            );
          })}
        </nav>

        <div className="p-2 border-t border-border space-y-1">
          <Link
            to="/"
            title="Switch to Standard SOC Workspace"
            className="flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium text-text-muted hover:text-accent-cyan hover:bg-bg-card/70 transition-colors no-underline group"
          >
            <ExternalLink size={15} className="flex-shrink-0 text-text-muted group-hover:text-accent-cyan" />
            {!isCollapsed && <span className="truncate">SOC Workspace</span>}
          </Link>

          {!isMobile && (
            <button
              type="button"
              onClick={() => setCollapsed(!collapsed)}
              className="w-full flex items-center justify-center p-2 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-card/70 transition-colors"
              title={collapsed ? 'Expand Sidebar' : 'Collapse Sidebar'}
              aria-label={collapsed ? 'Expand Sidebar' : 'Collapse Sidebar'}
            >
              {collapsed ? <ChevronRight size={15} /> : <ChevronLeft size={15} />}
            </button>
          )}
        </div>
      </>
    );
  };

  return (
    <div className="soc-shell flex h-screen w-screen overflow-hidden bg-bg-primary text-text-primary font-sans selection:bg-accent-cyan/20 selection:text-accent-cyan">
      {/* Desktop Admin Sidebar */}
      <motion.aside
        animate={{ width: collapsed ? 64 : 240 }}
        transition={{ duration: 0.2, ease: 'easeInOut' }}
        className="hidden md:flex relative flex-col bg-bg-secondary border-r border-border flex-shrink-0 z-30 select-none"
      >
        {renderSidebarInner(false)}
      </motion.aside>

      {/* Mobile Admin Drawer */}
      <AnimatePresence>
        {mobileOpen && (
          <div className="fixed inset-0 z-50 flex md:hidden" role="dialog" aria-modal="true" aria-label="Admin mobile navigation">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              className="fixed inset-0 bg-slate-950/75 backdrop-blur-xs"
              onClick={() => setMobileOpen(false)}
            />
            <motion.aside
              initial={{ x: -260 }}
              animate={{ x: 0 }}
              exit={{ x: -260 }}
              transition={{ duration: 0.22, ease: 'easeOut' }}
              className="relative z-10 flex w-64 max-w-[82vw] flex-col bg-bg-secondary border-r border-border shadow-panel"
            >
              {renderSidebarInner(true)}
            </motion.aside>
          </div>
        )}
      </AnimatePresence>

      {/* Main Administrative Viewport */}
      <div className="flex flex-col flex-1 min-w-0 overflow-hidden bg-bg-primary">
        <header className="h-14 bg-bg-secondary border-b border-border flex items-center justify-between gap-2 px-3 sm:px-6 z-20 flex-shrink-0">
          <div className="flex items-center gap-2 text-xs min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="md:hidden p-1.5 rounded-lg border border-border bg-bg-card text-text-secondary hover:text-text-primary"
              aria-label="Open admin navigation"
            >
              <Menu size={16} />
            </button>
            <span className="hidden sm:inline text-text-muted font-mono uppercase tracking-wider text-2xs">ADMIN PANEL</span>
            <span className="hidden sm:inline text-border">/</span>
            <span className="text-text-primary font-semibold truncate">{currentNav.label}</span>
          </div>

          <div className="flex items-center gap-2 sm:gap-3 flex-shrink-0">
            <div
              className={`flex items-center gap-1.5 px-2 sm:px-2.5 py-1 rounded-full border text-[11px] font-mono ${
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

            <div className="hidden sm:flex items-center gap-1 px-2.5 py-1 rounded-full bg-status-critical-dim/50 border border-status-critical/30 text-red-300 text-[11px] font-mono font-semibold">
              <Shield size={11} />
              <span>GOVERNANCE</span>
            </div>

            <div className="flex items-center gap-2 pl-2 border-l border-border">
              <span className="text-xs font-mono text-text-secondary hidden lg:inline">
                {user?.username}
              </span>
              <button
                type="button"
                onClick={handleLogout}
                className="p-1.5 text-text-muted hover:text-status-critical hover:bg-bg-card/70 rounded-lg transition-colors cursor-pointer"
                title="Sign Out"
                aria-label="Sign Out"
              >
                <LogOut size={15} />
              </button>
            </div>
          </div>
        </header>

        <main className="soc-main-surface flex-1 overflow-y-auto overflow-x-hidden p-4 sm:p-6 bg-bg-primary text-text-primary">
          <motion.div
            key={location.pathname}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.18, ease: 'easeOut' }}
          >
            <Outlet />
          </motion.div>
        </main>
      </div>
    </div>
  );
}
