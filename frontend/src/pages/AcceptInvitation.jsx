import React, { useState, useEffect } from 'react';
import { useSearchParams, useNavigate, Link } from 'react-router-dom';
import {
  ShieldCheck, Lock, User, Eye, EyeOff, CheckCircle2, AlertTriangle, ArrowRight, ShieldAlert
} from 'lucide-react';
import AuthShell from '../components/common/AuthShell';
import { authService } from '../services/authService';

export default function AcceptInvitation() {
  const [searchParams] = useSearchParams();
  const token = searchParams.get('token') || '';
  const navigate = useNavigate();

  const [verifying, setVerifying] = useState(true);
  const [inviteData, setInviteData] = useState(null);
  const [verifyError, setVerifyError] = useState('');

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [passwordConfirm, setPasswordConfirm] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [showConfirmPwd, setShowConfirmPwd] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [submitSuccess, setSubmitSuccess] = useState(false);
  const [formError, setFormError] = useState('');

  // Verify invitation on load
  useEffect(() => {
    if (!token) {
      setVerifying(false);
      setVerifyError('Missing invitation token. Please check your invitation email.');
      return;
    }

    authService.verifyInvitation(token)
      .then((data) => {
        setInviteData(data);
        if (data.email) {
          // Pre-populate username suggestion if helpful
          const defaultUser = data.email.split('@')[0].replace(/[^a-zA-Z0-9_.-]/g, '');
          setUsername(defaultUser);
        }
      })
      .catch((err) => {
        const msg =
          err.response?.data?.detail ||
          'This invitation token is invalid, expired, or has already been used.';
        setVerifyError(msg);
      })
      .finally(() => setVerifying(false));
  }, [token]);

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
    setFormError('');

    if (!username.trim()) {
      setFormError('Operator username is required.');
      return;
    }

    if (password.length < 8) {
      setFormError('Password must be at least 8 characters long.');
      return;
    }

    if (!/\d/.test(password) || !/[a-zA-Z]/.test(password)) {
      setFormError('Password must include both letters and numbers.');
      return;
    }

    if (password !== passwordConfirm) {
      setFormError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      await authService.acceptInvitation({
        token,
        username: username.trim(),
        password,
        password_confirm: passwordConfirm,
      });
      setSubmitSuccess(true);
    } catch (err) {
      const data = err.response?.data;
      if (typeof data === 'object') {
        const firstKey = Object.keys(data)[0];
        const val = data[firstKey];
        const msg = Array.isArray(val) ? val[0] : (typeof val === 'string' ? val : 'Activation failed.');
        setFormError(`${firstKey !== 'detail' ? `${firstKey}: ` : ''}${msg}`);
      } else {
        setFormError('Failed to activate account. The invitation may be invalid or expired.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AuthShell
      title="Activate Investigator Clearance"
      subtitle="Complete your security analyst credential onboarding."
      prompt="Already completed onboarding?"
      linkText="Sign In"
      linkTo="/login"
      badgeText="SECURITY ANALYST ONBOARDING"
    >
      {verifying ? (
        <div className="py-12 flex flex-col items-center justify-center gap-3">
          <div className="w-8 h-8 rounded-full border-2 border-[#1E2E28] border-t-[#19E6A0] animate-spin" />
          <span className="text-xs text-[#8FA39A] font-mono">Verifying Cryptographic Invitation…</span>
        </div>
      ) : verifyError ? (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-[#FF4D4D]/10 border border-[#FF4D4D]/30 flex items-start gap-3">
            <ShieldAlert size={20} className="text-[#FF4D4D] flex-shrink-0 mt-0.5" />
            <div>
              <h3 className="text-xs font-semibold text-white mb-1">Invitation Not Valid</h3>
              <p className="text-[11px] text-[#8FA39A] leading-relaxed">{verifyError}</p>
            </div>
          </div>
          <Link
            to="/login"
            className="w-full h-10 rounded-lg bg-[#16231E] hover:bg-[#1E2E28] border border-[#1E2E28] text-white font-medium text-xs tracking-wide flex items-center justify-center gap-2 transition-all"
          >
            Return to Login
          </Link>
        </div>
      ) : submitSuccess ? (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-[#19E6A0]/10 border border-[#19E6A0]/30 flex items-start gap-3">
            <CheckCircle2 size={20} className="text-[#19E6A0] flex-shrink-0 mt-0.5" />
            <div>
              <h3 className="text-xs font-semibold text-white mb-1">Account Activated</h3>
              <p className="text-[11px] text-[#8FA39A] leading-relaxed">
                Your Security Analyst account has been activated with investigator triage privileges.
              </p>
            </div>
          </div>
          <button
            onClick={() => navigate('/login', { replace: true })}
            className="w-full h-10 rounded-lg bg-[#19E6A0] hover:bg-[#16CF90] text-[#070D0B] font-semibold text-xs tracking-wide flex items-center justify-center gap-2 transition-all cursor-pointer"
          >
            <span>Sign In Now</span>
            <ArrowRight size={14} />
          </button>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="auth-form space-y-4">
          {/* Invitation Details Banner */}
          <div className="p-3 rounded-xl bg-[#131E19] border border-[#1E2E28] space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="text-[#8FA39A]">Invited Email:</span>
              <span className="font-mono text-white font-medium">{inviteData?.email}</span>
            </div>
            <div className="flex items-center justify-between text-xs">
              <span className="text-[#8FA39A]">Assigned Role:</span>
              <span className="px-2 py-0.5 rounded-full bg-[#35C7B8]/15 text-[#35C7B8] text-[10px] font-mono border border-[#35C7B8]/30">
                Security Analyst / Investigator
              </span>
            </div>
            {inviteData?.invited_by && (
              <div className="flex items-center justify-between text-xs">
                <span className="text-[#8FA39A]">Authorizing Admin:</span>
                <span className="font-mono text-[#D8E2DC]">{inviteData.invited_by}</span>
              </div>
            )}
          </div>

          {/* Username */}
          <div>
            <label className="block text-xs font-medium text-[#D8E2DC] mb-1.5" htmlFor="accept-username">
              Choose Operator Username
            </label>
            <div className="relative">
              <User size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#6B857B]" />
              <input
                id="accept-username"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                className="w-full h-10 pl-9 pr-3 rounded-lg bg-[#111A16] border border-[#1E2E28] text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0] focus:ring-1 focus:ring-[#19E6A0] transition-all"
              />
            </div>
          </div>

          {/* Password */}
          <div>
            <label className="block text-xs font-medium text-[#D8E2DC] mb-1.5" htmlFor="accept-password">
              Set Password (min 8 characters, letters & numbers)
            </label>
            <div className="relative">
              <Lock size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#6B857B]" />
              <input
                id="accept-password"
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

            {/* Strength meter */}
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
            <label className="block text-xs font-medium text-[#D8E2DC] mb-1.5" htmlFor="accept-confirm-password">
              Confirm Password
            </label>
            <div className="relative">
              <Lock size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#6B857B]" />
              <input
                id="accept-confirm-password"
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

          {formError && (
            <div className="flex items-center gap-2 text-xs text-[#FF4D4D] bg-[#FF4D4D]/10 border border-[#FF4D4D]/30 rounded-lg p-3">
              <AlertTriangle size={15} className="flex-shrink-0" />
              <span>{formError}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full h-10 rounded-lg bg-[#19E6A0] hover:bg-[#16CF90] text-[#070D0B] font-semibold text-xs tracking-wide flex items-center justify-center gap-2 shadow-[0_0_20px_rgba(25,230,160,0.25)] hover:shadow-[0_0_25px_rgba(25,230,160,0.4)] disabled:opacity-50 disabled:cursor-not-allowed transition-all cursor-pointer"
          >
            {submitting ? (
              <>
                <div className="w-4 h-4 border-2 border-[#070D0B] border-t-transparent rounded-full animate-spin" />
                <span>Activating Investigator Account…</span>
              </>
            ) : (
              <>
                <ShieldCheck size={16} />
                <span>Activate Security Analyst Account</span>
                <ArrowRight size={14} />
              </>
            )}
          </button>
        </form>
      )}
    </AuthShell>
  );
}
