import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { Mail, ArrowLeft, ArrowRight, CheckCircle2, AlertTriangle, KeyRound } from 'lucide-react';
import AuthShell from '../components/common/AuthShell';
import { authService } from '../services/authService';

export default function ForgotPassword() {
  const [email, setEmail] = useState('');
  const [loading, setLoading] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!email.trim()) {
      setError('Please provide your operator email address.');
      return;
    }

    setLoading(true);
    setError('');

    try {
      await authService.requestPasswordReset(email.trim());
      setSubmitted(true);
    } catch (err) {
      // Show generic non-enumerating message even on failure
      setSubmitted(true);
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthShell
      title="Reset Password"
      subtitle="Request a secure password recovery token for your security account."
      prompt="Remembered your password?"
      linkText="Back to Sign In"
      linkTo="/login"
      badgeText="CREDENTIAL RECOVERY"
    >
      {submitted ? (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-[#19E6A0]/10 border border-[#19E6A0]/30 flex items-start gap-3">
            <CheckCircle2 size={18} className="text-[#19E6A0] flex-shrink-0 mt-0.5" />
            <div>
              <h3 className="text-xs font-semibold text-white mb-1">Reset Instructions Dispatched</h3>
              <p className="text-[11px] text-[#8FA39A] leading-relaxed">
                If an active CyberKavach AI account matches{' '}
                <span className="text-[#19E6A0] font-mono">{email}</span>, a cryptographic password reset token has been dispatched.
              </p>
            </div>
          </div>

          <div className="pt-4 flex flex-col gap-2">
            <Link
              to="/login"
              className="w-full h-10 rounded-lg bg-[#19E6A0] hover:bg-[#16CF90] text-[#070D0B] font-semibold text-xs tracking-wide flex items-center justify-center gap-2 transition-all"
            >
              <ArrowLeft size={14} />
              Return to Login
            </Link>
          </div>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="auth-form space-y-4">
          <div>
            <label className="block text-xs font-medium text-[#D8E2DC] mb-1.5" htmlFor="reset-email">
              Registered Operator Email
            </label>
            <div className="relative">
              <Mail size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#6B857B]" />
              <input
                id="reset-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@organization.com"
                required
                className="w-full h-10 pl-9 pr-3 rounded-lg bg-[#111A16] border border-[#1E2E28] text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0] focus:ring-1 focus:ring-[#19E6A0] transition-all"
              />
            </div>
            <p className="text-[11px] text-[#6B857B] mt-1.5">
              Enter your official email to receive a single-use token valid for 60 minutes.
            </p>
          </div>

          {error && (
            <div className="flex items-center gap-2 text-xs text-[#FF4D4D] bg-[#FF4D4D]/10 border border-[#FF4D4D]/30 rounded-lg p-3">
              <AlertTriangle size={15} className="flex-shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full h-10 rounded-lg bg-[#19E6A0] hover:bg-[#16CF90] text-[#070D0B] font-semibold text-xs tracking-wide flex items-center justify-center gap-2 shadow-[0_0_20px_rgba(25,230,160,0.25)] hover:shadow-[0_0_25px_rgba(25,230,160,0.4)] disabled:opacity-50 disabled:cursor-not-allowed transition-all cursor-pointer"
          >
            {loading ? (
              <>
                <div className="w-4 h-4 border-2 border-[#070D0B] border-t-transparent rounded-full animate-spin" />
                <span>Processing Request…</span>
              </>
            ) : (
              <>
                <KeyRound size={15} />
                <span>Dispatch Reset Token</span>
                <ArrowRight size={14} />
              </>
            )}
          </button>
        </form>
      )}
    </AuthShell>
  );
}
