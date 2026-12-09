import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import { Eye, EyeOff, Lock, Mail, AlertTriangle, ArrowRight } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import AuthShell from '../components/common/AuthShell';
import WelcomeTransition from '../components/common/WelcomeTransition';

export default function Login() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPwd, setShowPwd] = useState(false);
  const [loading, setLoading] = useState(false);
  const [welcomeUser, setWelcomeUser] = useState(null);
  const [error, setError] = useState('');
  const [fieldErrors, setFieldErrors] = useState({});

  const { login } = useAuth();
  const navigate = useNavigate();

  const validate = () => {
    const errs = {};
    if (!username.trim()) {
      errs.username = 'Email or Operator ID is required.';
    }
    if (!password) {
      errs.password = 'Password is required.';
    }
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (!validate()) return;

    setLoading(true);
    try {
      const u = await login(username.trim(), password);
      setWelcomeUser(u);
    } catch (err) {
      const msg = !err.response
        ? 'Unable to reach the CyberKavach backend API. Verify the backend server is running and reachable.'
        : err.response?.data?.detail ||
          err.response?.data?.non_field_errors?.[0] ||
          'Authentication failed. Please verify credentials or account status.';
      setError(msg);
      setLoading(false);
    }
  };

  return (
    <>
      <AnimatePresence>
        {welcomeUser && (
          <WelcomeTransition
            user={welcomeUser}
            onComplete={() => {
              if (welcomeUser?.role === 'administrator') {
                navigate('/admin-panel/overview', { replace: true });
              } else if (
                welcomeUser?.role === 'investigator' ||
                welcomeUser?.role === 'security_analyst'
              ) {
                navigate('/investigator/overview', { replace: true });
              } else {
                navigate('/', { replace: true });
              }
            }}
          />
        )}
      </AnimatePresence>

      <AuthShell
        title="Log in to your account"
        subtitle="Use your work email or username to log in to your workplace"
        prompt="Don't have an account yet?"
        linkText="Sign up"
        linkTo="/signup"
      >
      <form onSubmit={handleSubmit} className="space-y-4">
        {/* Email or Username */}
        <div>
          <label className="block text-xs font-medium text-[#C8D6CF] mb-1.5" htmlFor="login-username">
            Email address or Username
          </label>
          <div className="relative">
            <Mail size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-[#5E796D]" />
            <input
              id="login-username"
              type="text"
              value={username}
              onChange={(e) => {
                setUsername(e.target.value);
                if (fieldErrors.username) setFieldErrors((p) => ({ ...p, username: undefined }));
              }}
              placeholder="operator@cyberkavach.ai or username"
              autoComplete="username"
              className={`w-full h-11 pl-10 pr-3 rounded-xl bg-[#0F1B16] border ${
                fieldErrors.username ? 'border-[#FF4D4D]' : 'border-[#22352D]'
              } text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0] focus:ring-1 focus:ring-[#19E6A0] transition-all`}
            />
          </div>
          {fieldErrors.username && (
            <p className="text-[11px] text-[#FF4D4D] mt-1">{fieldErrors.username}</p>
          )}
        </div>

        {/* Password */}
        <div>
          <div className="flex items-center justify-between mb-1.5">
            <label className="block text-xs font-medium text-[#C8D6CF]" htmlFor="login-password">
              Password
            </label>
            <Link
              to="/forgot-password"
              className="text-[11px] text-[#19E6A0] hover:text-[#35C7B8] transition-colors"
            >
              Forgot password?
            </Link>
          </div>
          <div className="relative">
            <Lock size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-[#5E796D]" />
            <input
              id="login-password"
              type={showPwd ? 'text' : 'password'}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                if (fieldErrors.password) setFieldErrors((p) => ({ ...p, password: undefined }));
              }}
              placeholder="••••••••••••"
              autoComplete="current-password"
              className={`w-full h-11 pl-10 pr-10 rounded-xl bg-[#0F1B16] border ${
                fieldErrors.password ? 'border-[#FF4D4D]' : 'border-[#22352D]'
              } text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0] focus:ring-1 focus:ring-[#19E6A0] transition-all`}
            />
            <button
              type="button"
              onClick={() => setShowPwd(!showPwd)}
              aria-label={showPwd ? 'Hide password' : 'Show password'}
              className="absolute right-3.5 top-1/2 -translate-y-1/2 text-[#5E796D] hover:text-[#19E6A0] transition-colors"
            >
              {showPwd ? <EyeOff size={15} /> : <Eye size={15} />}
            </button>
          </div>
          {fieldErrors.password && (
            <p className="text-[11px] text-[#FF4D4D] mt-1">{fieldErrors.password}</p>
          )}
        </div>

        {/* Error message */}
        {error && (
          <motion.div
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            className="flex items-center gap-2 text-xs text-[#FF4D4D] bg-[#FF4D4D]/10 border border-[#FF4D4D]/30 rounded-xl p-3"
          >
            <AlertTriangle size={15} className="flex-shrink-0" />
            <span>{error}</span>
          </motion.div>
        )}

        {/* Solid Vivid Neon Green Primary Button */}
        <motion.button
          type="submit"
          disabled={loading}
          whileHover={{ scale: 1.01 }}
          whileTap={{ scale: 0.99 }}
          className="w-full h-11 mt-3 rounded-xl bg-[#19E6A0] hover:bg-[#20F0A8] active:bg-[#16CF90] text-[#070D0B] font-bold text-xs tracking-wider uppercase flex items-center justify-center gap-2 shadow-[0_0_25px_rgba(25,230,160,0.35)] hover:shadow-[0_0_35px_rgba(25,230,160,0.5)] disabled:opacity-50 disabled:cursor-not-allowed transition-all cursor-pointer"
        >
          {loading ? (
            <div className="flex items-center gap-2">
              <div className="w-4 h-4 border-2 border-[#070D0B] border-t-transparent rounded-full animate-spin" />
              <span>Authenticating…</span>
            </div>
          ) : (
            <div className="flex items-center gap-2">
              <span>Log in</span>
              <ArrowRight size={15} strokeWidth={2.4} />
            </div>
          )}
        </motion.button>
      </form>
    </AuthShell>
    </>
  );
}
