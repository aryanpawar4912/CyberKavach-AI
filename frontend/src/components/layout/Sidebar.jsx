import React from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import {
  LayoutDashboard,
  Activity,
  Network,
  Shield,
  ShieldAlert,
  Bell,
  Microscope,
  Database,
  History,
  BarChart2,
  Cpu,
  FileText,
  ScrollText,
  Settings,
  ChevronLeft,
  ChevronRight,
  Users,
  User,
  X,
} from 'lucide-react';
import { useApp } from '../../context/AppContext';
import { useAuth } from '../../context/AuthContext';

const NAV_GROUPS = [
  {
    title: 'COMMAND CENTER',
    items: [
      { to: '/', label: 'Overview', icon: LayoutDashboard, exact: true },
      { to: '/live-monitoring', label: 'Live Monitoring', icon: Activity, roles: ['investigator', 'administrator'] },
    ],
  },
  {
    title: 'THREAT INTELLIGENCE',
    items: [
      { to: '/network', label: 'Network Monitor', icon: Network, roles: ['investigator', 'administrator'] },
      { to: '/threat-detection', label: 'Threat Detection', icon: ShieldAlert },
      { to: '/alerts', label: 'Security Alerts', icon: Bell, roles: ['investigator', 'administrator'] },
      { to: '/incidents', label: 'Incident Investigation', icon: Microscope, roles: ['investigator', 'administrator'] },
    ],
  },
  {
    title: 'ANALYTICS',
    items: [
      { to: '/datasets', label: 'Datasets', icon: Database },
      { to: '/detection-history', label: 'Detection History', icon: History },
      { to: '/ml-analytics', label: 'ML Analytics', icon: BarChart2 },
      { to: '/explainability', label: 'Explainability & SHAP', icon: Cpu },
    ],
  },
  {
    title: 'SYSTEM',
    items: [
      { to: '/reports', label: 'Reports', icon: FileText },
      { to: '/audit-logs', label: 'Audit Logs', icon: ScrollText, roles: ['administrator'] },
      { to: '/settings', label: 'Settings', icon: Settings },
      { to: '/profile', label: 'Profile', icon: User },
    ],
  },
];

const STATUS_DOT_CLASSES = {
  checking: 'bg-text-muted',
  operational: 'bg-status-safe status-dot-live',
  degraded: 'bg-status-warning',
  offline: 'bg-status-critical',
};

const STATUS_LABELS = {
  checking: 'SYNCING TELEMETRY',
  operational: 'TELEMETRY ACTIVE',
  degraded: 'LINK DEGRADED',
  offline: 'LINK OFFLINE',
};

export default function Sidebar() {
  const { sidebarCollapsed, setSidebarCollapsed, mobileNavOpen, setMobileNavOpen, systemStatus } = useApp();
  const { role, isAdmin } = useAuth();
  const location = useLocation();

  React.useEffect(() => {
    setMobileNavOpen(false);
  }, [location.pathname, setMobileNavOpen]);

  React.useEffect(() => {
    if (!mobileNavOpen) return undefined;
    const onKeyDown = (e) => {
      if (e.key === 'Escape') setMobileNavOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileNavOpen, setMobileNavOpen]);

  const normalizedRole = role === 'security_analyst' ? 'investigator' : (role || 'standard_user');

  const navGroups = React.useMemo(() => {
    return NAV_GROUPS.map((group) => {
      let items = group.items.filter((item) => {
        if (!item.roles) return true;
        return (
          item.roles.includes(normalizedRole) ||
          (normalizedRole === 'investigator' && item.roles.includes('security_analyst'))
        );
      });

      if (group.title === 'SYSTEM' && isAdmin) {
        const hasAdmin = items.some((it) => it.to.startsWith('/admin-panel'));
        if (!hasAdmin) {
          items = [
            ...items,
            { to: '/admin-panel/overview', label: 'Admin Panel', icon: Users, roles: ['administrator'] },
          ];
        }
      }

      if (group.title === 'COMMAND CENTER' && normalizedRole === 'investigator') {
        const hasInvestigator = items.some((it) => it.to.startsWith('/investigator'));
        if (!hasInvestigator) {
          items = [
            { to: '/investigator/overview', label: 'Investigator Workspace', icon: Shield, roles: ['investigator'] },
            ...items,
          ];
        }
      }

      return {
        ...group,
        items,
      };
    }).filter((group) => group.items.length > 0);
  }, [normalizedRole, isAdmin]);

  const statusDotClass = STATUS_DOT_CLASSES[systemStatus] || STATUS_DOT_CLASSES.checking;
  const statusLabel = STATUS_LABELS[systemStatus] || STATUS_LABELS.checking;

  const renderNavContent = (isMobileDrawer = false) => {
    const collapsed = isMobileDrawer ? false : sidebarCollapsed;
    return (
      <>
        {/* Brand area */}
        <div className="flex items-center justify-between gap-2.5 px-3 h-topbar border-b border-border flex-shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="flex-shrink-0 w-8 h-8 rounded-lg bg-bg-primary border border-accent-cyan/40 p-0.5 flex items-center justify-center shadow-glow-sm overflow-hidden">
              <img src="/cyberkavach-logo.jpg" alt="CyberKavach AI Logo" className="w-full h-full object-contain" />
            </div>
            <AnimatePresence>
              {!collapsed && (
                <motion.div
                  initial={{ opacity: 0, x: -8 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: -8 }}
                  transition={{ duration: 0.15 }}
                  className="sidebar-brand-copy min-w-0"
                >
                  <div className="text-sm font-semibold text-text-primary leading-tight tracking-tight truncate">
                    CyberKavach <span className="text-accent-cyan">AI</span>
                  </div>
                  <div className="font-mono text-[9px] tracking-[0.14em] text-text-muted uppercase leading-tight mt-0.5 truncate">
                    SECURITY OPERATIONS
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
          {isMobileDrawer && (
            <button
              type="button"
              onClick={() => setMobileNavOpen(false)}
              className="p-1.5 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-elevated"
              aria-label="Close navigation menu"
            >
              <X size={16} />
            </button>
          )}
        </div>

        {/* Navigation groups */}
        <nav className="flex-1 overflow-y-auto overflow-x-hidden py-3 space-y-4">
          {navGroups.map((group) => (
            <div key={group.title} className="space-y-0.5">
              {!collapsed ? (
                <div className="px-3.5 pb-1 font-mono text-[10px] font-semibold tracking-wider text-text-muted uppercase">
                  {group.title}
                </div>
              ) : (
                <div className="mx-3 my-1.5 border-t border-border-subtle" aria-hidden="true" />
              )}

              {group.items.map(({ to, label, icon: Icon, exact }) => {
                const isActive = exact
                  ? location.pathname === to
                  : location.pathname.startsWith(to);

                return (
                  <NavLink
                    key={to}
                    to={to}
                    title={collapsed ? label : undefined}
                    aria-label={label}
                    className={`
                      group flex items-center gap-3 px-3 py-2.5 md:py-2 mx-1.5 rounded-lg text-xs font-medium
                      cursor-pointer no-underline transition-colors duration-150
                      ${isActive
                        ? 'bg-accent-glow border border-accent-cyan/30 text-accent-cyan'
                        : 'text-text-secondary hover:text-text-primary hover:bg-bg-elevated/60'
                      }
                    `}
                  >
                    <Icon
                      size={15}
                      strokeWidth={isActive ? 2 : 1.6}
                      className={`flex-shrink-0 transition-colors ${
                        isActive
                          ? 'text-accent-cyan'
                          : 'text-text-muted group-hover:text-text-primary'
                      }`}
                    />
                    <AnimatePresence>
                      {!collapsed && (
                        <motion.span
                          initial={{ opacity: 0 }}
                          animate={{ opacity: 1 }}
                          exit={{ opacity: 0 }}
                          transition={{ duration: 0.1 }}
                          className="sidebar-nav-label truncate"
                        >
                          {label}
                        </motion.span>
                      )}
                    </AnimatePresence>
                  </NavLink>
                );
              })}
            </div>
          ))}
        </nav>

        {/* Bottom status area & collapse toggle */}
        <div className="border-t border-border bg-bg-secondary/90 p-2 flex-shrink-0 space-y-1.5">
          <div
            className={`flex items-center ${
              collapsed ? 'justify-center py-1' : 'justify-between px-2.5 py-1.5 rounded-lg bg-bg-primary/70 border border-border-subtle'
            }`}
            title={statusLabel}
          >
            <div className="flex items-center gap-2 min-w-0">
              <span className={`inline-block w-1.5 h-1.5 rounded-full flex-shrink-0 ${statusDotClass}`} />
              {!collapsed && (
                <span className="font-mono text-[10px] tracking-wider text-text-secondary truncate">
                  {statusLabel}
                </span>
              )}
            </div>
            {!collapsed && (
              <span className="font-mono text-[9px] text-text-muted">SOC</span>
            )}
          </div>

          {!isMobileDrawer && (
            <button
              type="button"
              onClick={() => setSidebarCollapsed(!sidebarCollapsed)}
              className="w-full flex items-center justify-center gap-1.5 p-1.5 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-elevated transition-colors"
              title={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {sidebarCollapsed ? <ChevronRight size={14} /> : <ChevronLeft size={14} />}
            </button>
          )}
        </div>
      </>
    );
  };

  return (
    <>
      {/* Desktop / Tablet Sidebar */}
      <motion.aside
        animate={{ width: sidebarCollapsed ? 60 : 232 }}
        transition={{ duration: 0.2, ease: 'easeInOut' }}
        className="app-sidebar soc-sidebar hidden md:flex relative flex-col bg-bg-secondary border-r border-border overflow-hidden flex-shrink-0"
        style={{ height: '100%' }}
        aria-label="Primary navigation"
      >
        {renderNavContent(false)}
      </motion.aside>

      {/* Mobile Navigation Drawer */}
      <AnimatePresence>
        {mobileNavOpen && (
          <div className="fixed inset-0 z-50 flex md:hidden" role="dialog" aria-modal="true" aria-label="Mobile navigation">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18 }}
              className="fixed inset-0 bg-slate-950/75 backdrop-blur-xs"
              onClick={() => setMobileNavOpen(false)}
            />
            <motion.aside
              initial={{ x: -260 }}
              animate={{ x: 0 }}
              exit={{ x: -260 }}
              transition={{ duration: 0.22, ease: 'easeOut' }}
              className="relative z-10 flex w-64 max-w-[82vw] flex-col bg-bg-secondary border-r border-border shadow-panel"
            >
              {renderNavContent(true)}
            </motion.aside>
          </div>
        )}
      </AnimatePresence>
    </>
  );
}
