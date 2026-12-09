import React, { useState } from 'react';
import { useSearchParams, useNavigate, Link } from 'react-router-dom';
import {
  Lock, Eye, EyeOff, CheckCircle2, AlertTriangle, ArrowRight, ShieldCheck
} from 'lucide-react';
import AuthShell from '../components/common/AuthShell';
import { authService } from '../services/authService';

export default function ResetPassword() {
  const [searchParams] = useSearchParams();
  const token = searchParams.get('token') || '';
  const navigate = useNavigate();

  const [password, setPassword] = useState('');
  const [passwordConfirm, setPasswordConfirm] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [showConfirmPwd, setShowConfirmPwd] = useState(false);
  const [loading, setLoading] = useState(false);
  const [success, setSuccess] = useState(false);
  const [error, setError] = useState('');

  // Password strength calculation
  const calculateStrength = (pwd) => {
    let score = 0;
    if (pwd.length >= 8) score++;
    if (/[A-Z]/.test(pwd)) score++;
    if (/[0-9]/.test(pwd)) score++;
    if (/[^A-Za-z0-9]/.test(pwd)) score++;
    return score;
  };

  const strength = calculateStrength(password);
  const strengthLabels = ['Too Weak', 'Weak', 'Fair', 'Strong', 'Enterprise Grade'];
  const strengthColors = ['bg-[#FF4D4D]', 'bg-[#FF8800]', 'bg-[#FFB703]', 'bg-[#19E6A0]', 'bg-[#35C7B8]'];

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (!token) {
      setError('Missing reset token. Please use the link provided in your reset email.');
      return;
    }

    if (password.length < 8) {
      setError('Password must be at least 8 characters long.');
      return;
    }

    if (!/\d/.test(password) || !/[a-zA-Z]/.test(password)) {
      setError('Password must contain both letters and numbers.');
      return;
    }

    if (password !== passwordConfirm) {
      setError('Passwords do not match.');
      return;
    }

    setLoading(true);

    try {
      await authService.confirmPasswordReset({
        token,
        password,
        password_confirm: passwordConfirm,
      });
      setSuccess(true);
    } catch (err) {
      const msg =
        err.response?.data?.detail ||
        err.response?.data?.token?.[0] ||
        err.response?.data?.password?.[0] ||
        'Failed to reset password. The token may be expired or already used.';
      setError(msg);
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthShell
      title="Set New Clearance Password"
      subtitle="Establish a new secure password for your CyberKavach AI profile."
      prompt="Return to safe gateway?"
      linkText="Sign In"
      linkTo="/login"
      badgeText="CREDENTIAL RECOVERY"
    >
      {success ? (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-[#19E6A0]/10 border border-[#19E6A0]/30 flex items-start gap-3">
            <CheckCircle2 size={18} className="text-[#19E6A0] flex-shrink-0 mt-0.5" />
            <div>
              <h3 className="text-xs font-semibold text-white mb-1">Password Successfully Updated</h3>
              <p className="text-[11px] text-[#8FA39A] leading-relaxed">
                Your new clearance password is active. Existing session tokens have been invalidated for security.
              </p>
            </div>
          </div>

          <div className="pt-4">
            <button
              onClick={() => navigate('/login', { replace: true })}
              className="w-full h-10 rounded-lg bg-[#19E6A0] hover:bg-[#16CF90] text-[#070D0B] font-semibold text-xs tracking-wide flex items-center justify-center gap-2 transition-all cursor-pointer"
            >
              <span>Proceed to Sign In</span>
              <ArrowRight size={14} />
            </button>
          </div>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="auth-form space-y-4">
          {!token && (
            <div className="p-3 rounded-xl bg-[#FF4D4D]/10 border border-[#FF4D4D]/30 flex items-center gap-2 text-xs text-[#FF4D4D]">
              <AlertTriangle size={15} className="flex-shrink-0" />
              <span>No reset token detected in URL query parameters.</span>
            </div>
          )}

          {/* New Password */}
          <div>
            <label className="block text-xs font-medium text-[#D8E2DC] mb-1.5" htmlFor="new-password">
              New Password (min 8 characters, letters & numbers)
            </label>
            <div className="relative">
              <Lock size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#6B857B]" />
              <input
                id="new-password"
                type={showPwd ? 'text' : 'password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                required
                className="w-full h-10 pl-9 pr-10 rounded-lg bg-[#111A16] border border-[#1E2E28] text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0] focus:ring-1 focus:ring-[#19E6A0] transition-all"
              />
              <button
                type="button"
                onClick={() => setShowPwd(!showPwd)}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-[#6B857B] hover:text-white"
              >
                {showPwd ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>

            {/* Password strength */}
            {password && (
              <div className="mt-2 space-y-1">
                <div className="flex items-center justify-between text-[10px] font-mono">
                  <span className="text-[#8FA39A]">Strength:</span>
                  <span className="text-white font-semibold">{strengthLabels[strength]}</span>
                </div>
                <div className="grid grid-cols-4 gap-1 h-1">
                  {[0, 1, 2, 3].map((idx) => (
                    <div
                      key={idx}
                      className={`h-full rounded-full transition-all duration-300 ${
                        idx < strength ? strengthColors[strength] : 'bg-[#1E2E28]'
                      }`}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Confirm Password */}
          <div>
            <label className="block text-xs font-medium text-[#D8E2DC] mb-1.5" htmlFor="confirm-new-password">
              Confirm New Password
            </label>
            <div className="relative">
              <Lock size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#6B857B]" />
              <input
                id="confirm-new-password"
                type={showConfirmPwd ? 'text' : 'password'}
                value={passwordConfirm}
                onChange={(e) => setPasswordConfirm(e.target.value)}
                placeholder="••••••••••••"
                required
                className="w-full h-10 pl-9 pr-10 rounded-lg bg-[#111A16] border border-[#1E2E28] text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0] focus:ring-1 focus:ring-[#19E6A0] transition-all"
              />
              <button
                type="button"
                onClick={() => setShowConfirmPwd(!showConfirmPwd)}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-[#6B857B] hover:text-white"
              >
                {showConfirmPwd ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>
          </div>

          {error && (
            <div className="flex items-center gap-2 text-xs text-[#FF4D4D] bg-[#FF4D4D]/10 border border-[#FF4D4D]/30 rounded-lg p-3">
              <AlertTriangle size={15} className="flex-shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={loading || !token}
            className="w-full h-10 rounded-lg bg-[#19E6A0] hover:bg-[#16CF90] text-[#070D0B] font-semibold text-xs tracking-wide flex items-center justify-center gap-2 shadow-[0_0_20px_rgba(25,230,160,0.25)] hover:shadow-[0_0_25px_rgba(25,230,160,0.4)] disabled:opacity-50 disabled:cursor-not-allowed transition-all cursor-pointer"
          >
            {loading ? (
              <>
                <div className="w-4 h-4 border-2 border-[#070D0B] border-t-transparent rounded-full animate-spin" />
                <span>Updating Credentials…</span>
              </>
            ) : (
              <>
                <ShieldCheck size={16} />
                <span>Update Password</span>
                <ArrowRight size={14} />
              </>
            )}
          </button>
        </form>
      )}
    </AuthShell>
  );
}
