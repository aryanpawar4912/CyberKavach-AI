import React from 'react';
import { Navigate, Link } from 'react-router-dom';
import { ShieldAlert, ArrowLeft } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';

export default function RoleProtectedRoute({ allowedRoles = [], children }) {
  const { role, loading, isAuthenticated } = useAuth();

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-bg-primary text-text-primary">
        <div className="flex flex-col items-center gap-3">
          <div className="w-6 h-6 border-2 border-border border-t-accent-emerald rounded-full animate-spin" />
          <span className="text-xs text-text-muted">Verifying Operator Clearance…</span>
        </div>
      </div>
    );
  }

  const devBypass = import.meta.env.DEV && import.meta.env.VITE_DEV_BYPASS_AUTH === 'true';
  if (!isAuthenticated && !devBypass) {
    return <Navigate to="/login" replace />;
  }

  if (allowedRoles.length > 0) {
    const normalizedRole = role === 'security_analyst' ? 'investigator' : role;
    const isAllowed =
      allowedRoles.includes(role) ||
      allowedRoles.includes(normalizedRole) ||
      (normalizedRole === 'investigator' && allowedRoles.includes('security_analyst'));

    if (!isAllowed) {
      return (
        <div className="min-h-[500px] flex-1 flex items-center justify-center p-6 bg-bg-primary text-text-primary">
          <div className="max-w-md w-full bg-bg-card border border-status-critical/40 rounded-xl p-6 text-center shadow-panel">
            <div className="w-12 h-12 mx-auto mb-4 rounded-full bg-status-critical-dim border border-status-critical/30 flex items-center justify-center text-status-critical">
              <ShieldAlert size={24} />
            </div>
            <h2 className="text-base font-semibold text-text-primary mb-2">Clearance Insufficient</h2>
            <p className="text-xs text-text-muted mb-4">
              Access to this sector is restricted. Your current clearance level (
              <span className="font-mono text-accent-emerald uppercase font-semibold">{role || 'standard_user'}</span>) does not permit entry.
            </p>
            <div className="flex justify-center">
              <Link
                to="/"
                className="ck-btn inline-flex items-center gap-2 text-xs py-2 px-4 cursor-pointer no-underline text-text-primary hover:text-accent-emerald"
              >
                <ArrowLeft size={14} />
                <span>Return to Safe Sector</span>
              </Link>
            </div>
          </div>
        </div>
      );
    }
  }

  return children;
}
