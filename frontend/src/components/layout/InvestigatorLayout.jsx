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

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#070D0B] text-[#E7F0EA] font-sans selection:bg-[#19E6A0]/20 selection:text-[#19E6A0]">
      {/* Investigator Sidebar */}
      <motion.aside
        animate={{ width: collapsed ? 64 : 240 }}
        transition={{ duration: 0.2, ease: 'easeInOut' }}
        className="relative flex flex-col bg-[#0A100D] border-r border-[#1E2E28] flex-shrink-0 z-30 select-none"
      >
        {/* Brand Bar */}
        <div className="h-14 flex items-center px-3.5 border-b border-[#1E2E28] gap-3">
          <div className="w-8 h-8 rounded-lg bg-[#0E1512] border border-[#19E6A0]/40 p-1 flex items-center justify-center shadow-[0_0_10px_rgba(25,230,160,0.3)] flex-shrink-0">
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
                  <span className="font-bold text-sm tracking-tight text-white font-display">CyberKavach</span>
                  <span className="font-bold text-sm tracking-tight text-[#19E6A0] font-display">AI</span>
                </div>
                <span className="text-[10px] font-mono text-[#35C7B8] tracking-wider uppercase font-semibold mt-0.5">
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
                    ? 'bg-[#19E6A0]/10 text-[#19E6A0] border border-[#19E6A0]/30 shadow-[0_0_12px_rgba(25,230,160,0.15)] font-semibold'
                    : 'text-[#A4B8AC] hover:text-white hover:bg-[#141E19] border border-transparent'
                }`}
              >
                <Icon
                  size={16}
                  className={`flex-shrink-0 ${
                    isActive ? 'text-[#19E6A0]' : 'text-[#718279] group-hover:text-[#19E6A0] transition-colors'
                  }`}
                />
                {!collapsed && <span className="truncate">{item.label}</span>}
              </NavLink>
            );
          })}
        </nav>

        {/* Bottom Section */}
        <div className="p-2 border-t border-[#1E2E28] space-y-1">
          <Link
            to="/"
            title="Switch to Standard Workspace"
            className="flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium text-[#718279] hover:text-[#35C7B8] hover:bg-[#141E19] transition-colors no-underline group"
          >
            <ExternalLink size={15} className="flex-shrink-0 text-[#718279] group-hover:text-[#35C7B8]" />
            {!collapsed && <span className="truncate">Standard Workspace</span>}
          </Link>

          <button
            onClick={() => setCollapsed(!collapsed)}
            className="w-full flex items-center justify-center p-2 rounded-lg text-[#718279] hover:text-white hover:bg-[#141E19] transition-colors"
            title={collapsed ? 'Expand Sidebar' : 'Collapse Sidebar'}
          >
            {collapsed ? <ChevronRight size={15} /> : <ChevronLeft size={15} />}
          </button>
        </div>
      </motion.aside>

      {/* Main Viewport */}
      <div className="flex flex-col flex-1 min-w-0 overflow-hidden bg-[#070D0B]">
        {/* Topbar */}
        <header className="h-14 bg-[#0A100D] border-b border-[#1E2E28] flex items-center justify-between px-4 sm:px-6 z-20 flex-shrink-0">
          {/* Breadcrumbs */}
          <div className="flex items-center gap-2 text-xs">
            <span className="text-[#718279] font-mono uppercase tracking-wider">INVESTIGATOR</span>
            <span className="text-[#1E2E28]">/</span>
            <span className="text-white font-medium">{currentNav.label}</span>
          </div>

          {/* Right Action Cluster */}
          <div className="flex items-center gap-3">
            {/* System Health Badge */}
            <div
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-[11px] font-mono ${
                healthStatus === 'operational'
                  ? 'bg-[#19E6A0]/10 border-[#19E6A0]/30 text-[#19E6A0]'
                  : 'bg-[#F5B942]/10 border-[#F5B942]/30 text-[#F5B942]'
              }`}
            >
              {healthStatus === 'operational' ? (
                <CheckCircle2 size={12} className="text-[#19E6A0]" />
              ) : (
                <AlertTriangle size={12} className="text-[#F5B942]" />
              )}
              <span className="uppercase">{healthStatus}</span>
            </div>

            {/* Investigator Clearance Pill */}
            <div className="flex items-center gap-1 px-2.5 py-1 rounded-full bg-[#35C7B8]/10 border border-[#35C7B8]/30 text-[#35C7B8] text-[11px] font-mono font-semibold">
              <Shield size={11} />
              <span>TIER 2 • INVESTIGATOR</span>
            </div>

            {/* User Info & Logout */}
            <div className="flex items-center gap-2 pl-2 border-l border-[#1E2E28]">
              <span className="text-xs font-mono text-[#A4B8AC] hidden md:inline">
                {user?.username}
              </span>
              <button
                onClick={handleLogout}
                className="p-1.5 text-[#718279] hover:text-[#FF5D68] hover:bg-[#141E19] rounded-lg transition-colors cursor-pointer"
                title="Sign Out"
              >
                <LogOut size={15} />
              </button>
            </div>
          </div>
        </header>

        {/* Content Body */}
        <main className="flex-1 overflow-y-auto overflow-x-hidden p-4 sm:p-6 bg-[#070D0B]">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
