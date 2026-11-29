import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { motion, AnimatePresence } from 'framer-motion';
import { Eye, EyeOff, Lock, User, Mail, AlertTriangle, ArrowRight, Info, CheckCircle2 } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import AuthShell from '../components/common/AuthShell';
import WelcomeTransition from '../components/common/WelcomeTransition';

export default function Signup() {
  const [formData, setFormData] = useState({
    username: '',
    email: '',
    password: '',
    password_confirm: '',
  });

  const [showPwd, setShowPwd] = useState(false);
  const [showConfirmPwd, setShowConfirmPwd] = useState(false);
  const [loading, setLoading] = useState(false);
  const [welcomeUser, setWelcomeUser] = useState(null);
  const [errors, setErrors] = useState({});
  const [serverError, setServerError] = useState('');

  const { register } = useAuth();
  const navigate = useNavigate();

  // Password strength
  const calculateStrength = (pwd) => {
    let score = 0;
    if (pwd.length >= 8) score++;
    if (/[A-Z]/.test(pwd)) score++;
    if (/[0-9]/.test(pwd)) score++;
    if (/[^A-Za-z0-9]/.test(pwd)) score++;
    return score;
  };

  const strength = calculateStrength(formData.password);
  const strengthLabels = ['Too Weak', 'Weak', 'Fair', 'Strong', 'Enterprise Grade'];
  const strengthColors = ['bg-[#FF4D4D]', 'bg-[#FF8800]', 'bg-[#FFB703]', 'bg-[#19E6A0]', 'bg-[#35C7B8]'];

  const validate = () => {
    const errs = {};
    if (!formData.username.trim()) {
      errs.username = 'Username is required.';
    } else if (formData.username.length < 3) {
      errs.username = 'Username must be at least 3 characters.';
    } else if (!/^[a-zA-Z0-9_.-]+$/.test(formData.username)) {
      errs.username = 'Only letters, numbers, dots, and underscores allowed.';
    }

    if (!formData.email.trim()) {
      errs.email = 'Email address is required.';
    } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(formData.email)) {
      errs.email = 'Please enter a valid email address.';
    }

    if (!formData.password) {
      errs.password = 'Password is required.';
    } else if (formData.password.length < 8) {
      errs.password = 'Password must be at least 8 characters.';
    } else if (!/\d/.test(formData.password) || !/[a-zA-Z]/.test(formData.password)) {
      errs.password = 'Password must include both letters and numbers.';
    }

    if (formData.password !== formData.password_confirm) {
      errs.password_confirm = 'Passwords do not match.';
    }

    setErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const handleChange = (e) => {
    const { name, value } = e.target;
    setFormData((prev) => ({ ...prev, [name]: value }));
    if (errors[name]) {
      setErrors((prev) => ({ ...prev, [name]: undefined }));
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setServerError('');

    if (!validate()) return;

    setLoading(true);
    try {
      const u = await register({
        username: formData.username.trim(),
        email: formData.email.trim(),
        password: formData.password,
        password_confirm: formData.password_confirm,
      });
      setWelcomeUser(u);
    } catch (err) {
      const data = err.response?.data;
      if (typeof data === 'object') {
        const firstKey = Object.keys(data)[0];
        const val = data[firstKey];
        const msg = Array.isArray(val) ? val[0] : (typeof val === 'string' ? val : 'Registration failed.');
        setServerError(`${firstKey !== 'detail' ? `${firstKey}: ` : ''}${msg}`);
      } else {
        setServerError('Server error during registration. Please try again.');
      }
      setLoading(false);
    }
  };

  return (
    <>
      <AnimatePresence>
        {welcomeUser && (
          <WelcomeTransition
            user={welcomeUser}
            onComplete={() => navigate('/', { replace: true })}
          />
        )}
      </AnimatePresence>

      <AuthShell
        title="Create your account"
        subtitle="Register standard operator access to CyberKavach AI"
        prompt="Already have an account?"
        linkText="Log in"
        linkTo="/login"
      >
      {/* Account Clearance Notice Badge */}
      <div className="mb-4 p-3 rounded-xl bg-[#0F1B16] border border-[#23352E] flex items-start gap-2.5">
        <Info size={16} className="text-[#19E6A0] flex-shrink-0 mt-0.5" />
        <div>
          <div className="flex items-center gap-2 mb-0.5">
            <span className="text-xs font-semibold text-white">Clearance Tier:</span>
            <span className="px-2 py-0.5 rounded-full bg-[#19E6A0]/15 text-[#19E6A0] text-[10px] font-mono font-medium border border-[#19E6A0]/30">
              Standard User
            </span>
          </div>
          <p className="text-[11px] text-[#8FA39A] leading-normal">
            Self-registration assigns Standard User clearance. Security Analyst and Administrator credentials require an invitation from a SOC Administrator.
          </p>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="space-y-3.5">
        {serverError && (
          <motion.div
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            className="flex items-center gap-2 text-xs text-[#FF4D4D] bg-[#FF4D4D]/10 border border-[#FF4D4D]/30 rounded-xl p-3"
          >
            <AlertTriangle size={15} className="flex-shrink-0" />
            <span>{serverError}</span>
          </motion.div>
        )}

        {/* Username */}
        <div>
          <label className="block text-xs font-medium text-[#C8D6CF] mb-1" htmlFor="signup-username">
            Operator Username
          </label>
          <div className="relative">
            <User size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-[#5E796D]" />
            <input
              id="signup-username"
              type="text"
              name="username"
              value={formData.username}
              onChange={handleChange}
              placeholder="e.g. hunter_chen"
              className={`w-full h-10 pl-10 pr-3 rounded-xl bg-[#0F1B16] border ${
                errors.username ? 'border-[#FF4D4D]' : 'border-[#22352D]'
              } text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0] focus:ring-1 focus:ring-[#19E6A0] transition-all`}
            />
          </div>
          {errors.username && <p className="text-[11px] text-[#FF4D4D] mt-1">{errors.username}</p>}
        </div>

        {/* Email */}
        <div>
          <label className="block text-xs font-medium text-[#C8D6CF] mb-1" htmlFor="signup-email">
            Email address
          </label>
          <div className="relative">
            <Mail size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-[#5E796D]" />
            <input
              id="signup-email"
              type="email"
              name="email"
              value={formData.email}
              onChange={handleChange}
              placeholder="s.t.sharkey@outlook.com"
              className={`w-full h-10 pl-10 pr-3 rounded-xl bg-[#0F1B16] border ${
                errors.email ? 'border-[#FF4D4D]' : 'border-[#22352D]'
              } text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0] focus:ring-1 focus:ring-[#19E6A0] transition-all`}
            />
          </div>
          {errors.email && <p className="text-[11px] text-[#FF4D4D] mt-1">{errors.email}</p>}
        </div>

        {/* Password */}
        <div>
          <label className="block text-xs font-medium text-[#C8D6CF] mb-1" htmlFor="signup-password">
            Password (min 8 characters, letters & numbers)
          </label>
          <div className="relative">
            <Lock size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-[#5E796D]" />
            <input
              id="signup-password"
              type={showPwd ? 'text' : 'password'}
              name="password"
              value={formData.password}
              onChange={handleChange}
              placeholder="••••••••••••"
              className={`w-full h-10 pl-10 pr-10 rounded-xl bg-[#0F1B16] border ${
                errors.password ? 'border-[#FF4D4D]' : 'border-[#22352D]'
              } text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0] focus:ring-1 focus:ring-[#19E6A0] transition-all`}
            />
            <button
              type="button"
              onClick={() => setShowPwd(!showPwd)}
              className="absolute right-3.5 top-1/2 -translate-y-1/2 text-[#5E796D] hover:text-[#19E6A0]"
            >
              {showPwd ? <EyeOff size={15} /> : <Eye size={15} />}
            </button>
          </div>
          {errors.password && <p className="text-[11px] text-[#FF4D4D] mt-1">{errors.password}</p>}

          {/* Password Strength Indicator */}
          {formData.password && (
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
                      idx < strength ? strengthColors[strength] : 'bg-[#1C2C25]'
                    }`}
                  />
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Password Confirm */}
        <div>
          <label className="block text-xs font-medium text-[#C8D6CF] mb-1" htmlFor="signup-confirm">
            Confirm Password
          </label>
          <div className="relative">
            <Lock size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-[#5E796D]" />
            <input
              id="signup-confirm"
              type={showConfirmPwd ? 'text' : 'password'}
              name="password_confirm"
              value={formData.password_confirm}
              onChange={handleChange}
              placeholder="••••••••••••"
              className={`w-full h-10 pl-10 pr-10 rounded-xl bg-[#0F1B16] border ${
                errors.password_confirm ? 'border-[#FF4D4D]' : 'border-[#22352D]'
              } text-xs text-white placeholder-[#4E665C] focus:outline-none focus:border-[#19E6A0] focus:ring-1 focus:ring-[#19E6A0] transition-all`}
            />
            <button
              type="button"
              onClick={() => setShowConfirmPwd(!showConfirmPwd)}
              className="absolute right-3.5 top-1/2 -translate-y-1/2 text-[#5E796D] hover:text-[#19E6A0]"
            >
              {showConfirmPwd ? <EyeOff size={15} /> : <Eye size={15} />}
            </button>
          </div>
          {errors.password_confirm && (
            <p className="text-[11px] text-[#FF4D4D] mt-1">{errors.password_confirm}</p>
          )}
        </div>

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
              <span>Registering User…</span>
            </div>
          ) : (
            <div className="flex items-center gap-2">
              <CheckCircle2 size={16} />
              <span>Create Account</span>
              <ArrowRight size={15} strokeWidth={2.4} />
            </div>
          )}
        </motion.button>
      </form>
    </AuthShell>
    </>
  );
}
