import React, { useEffect } from 'react';
import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import { Shield, Lock } from 'lucide-react';
import CyberMatrixArt from './CyberMatrixArt';

export default function AuthShell({
  title,
  subtitle,
  prompt,
  linkText,
  linkTo,
  badgeText = 'SECURITY OPERATIONS CENTER // GATEWAY ACTIVE',
  children,
}) {
  // Ensure document body and html stay deep dark #070D0B across all devices and zoom levels
  useEffect(() => {
    document.documentElement.classList.add('auth-active');
    document.body.classList.add('auth-active');
    const origBodyBg = document.body.style.backgroundColor;
    const origHtmlBg = document.documentElement.style.backgroundColor;
    document.body.style.backgroundColor = '#070D0B';
    document.documentElement.style.backgroundColor = '#070D0B';

    return () => {
      document.documentElement.classList.remove('auth-active');
      document.body.classList.remove('auth-active');
      document.body.style.backgroundColor = origBodyBg;
      document.documentElement.style.backgroundColor = origHtmlBg;
    };
  }, []);

  return (
    <div className="auth-fullscreen-root fixed inset-0 z-50 w-full h-full min-h-screen min-w-full bg-[#070D0B] text-[#D8E2DC] font-sans selection:bg-[#19E6A0]/25 selection:text-[#19E6A0] overflow-y-auto lg:overflow-hidden flex flex-col lg:flex-row">
      {/* Background ambient cyberpunk lighting across the full viewport */}
      <div className="fixed inset-0 pointer-events-none overflow-hidden z-0" aria-hidden="true">
        <div className="absolute -top-32 -left-32 w-[650px] h-[650px] bg-[#19E6A0]/[0.05] rounded-full blur-[160px]" />
        <div className="absolute -bottom-32 -right-32 w-[650px] h-[650px] bg-[#35C7B8]/[0.05] rounded-full blur-[160px]" />
        <div className="absolute inset-0 bg-[radial-gradient(#19E6A015_1px,transparent_1px)] [background-size:28px_28px] opacity-40" />
      </div>

      {/* =========================================================================
          LEFT HALF: Full-Bleed Cyber Operative Defense Station (50% on Desktop)
          ========================================================================= */}
      <div className="relative z-10 w-full lg:w-1/2 flex flex-col justify-between border-b lg:border-b-0 lg:border-r border-[#19E6A0]/25 bg-gradient-to-br from-[#081510] via-[#050E0B] to-[#020604] shrink-0">
        {/* Brand Header Bar */}
        <header className="w-full flex items-center justify-between p-4 sm:p-6 lg:p-8 shrink-0 z-20">
          <Link to="/" className="flex items-center gap-3 group no-underline">
            <div className="w-10 h-10 sm:w-11 sm:h-11 rounded-xl bg-[#0E1713] border border-[#19E6A0]/50 p-1 flex items-center justify-center shadow-[0_0_18px_rgba(25,230,160,0.35)] group-hover:shadow-[0_0_26px_rgba(25,230,160,0.6)] transition-all overflow-hidden shrink-0">
              <img src="/cyberkavach-logo.jpg" alt="CyberKavach AI Logo" className="w-full h-full object-contain" />
            </div>
            <div>
              <div className="flex items-baseline gap-1.5">
                <span className="text-xl sm:text-2xl font-bold tracking-tight text-white font-display">
                  CyberKavach
                </span>
                <span className="text-xl sm:text-2xl font-bold tracking-tight text-[#19E6A0] font-display">
                  AI
                </span>
              </div>
              <span className="text-[10px] font-mono tracking-widest text-[#6B857B] uppercase block -mt-0.5">
                Threat Defense Architecture
              </span>
            </div>
          </Link>

          {/* Mobile Gateway Status Pill */}
          <div className="lg:hidden flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#0E1713]/90 border border-[#1E2E28] text-[10px] font-mono text-[#8FA39A] whitespace-nowrap shrink-0">
            <span className="w-1.5 h-1.5 rounded-full bg-[#19E6A0] animate-pulse shrink-0" />
            <span className="text-[#19E6A0]">GATEWAY ACTIVE</span>
          </div>
        </header>

        {/* Center Operative Art (Fills remaining height) */}
        <div className="relative flex-1 w-full flex items-center justify-center min-h-[320px] sm:min-h-[400px] lg:min-h-0 overflow-hidden">
          <CyberMatrixArt />
        </div>

        {/* Left Footer Telemetry Bar (Visible on desktop) */}
        <footer className="hidden lg:flex items-center justify-between px-8 py-4 border-t border-[#19E6A0]/15 text-[11px] font-mono text-[#556E63] shrink-0 z-20 bg-[#040A07]/60 backdrop-blur-sm">
          <div className="flex items-center gap-2 text-[#8FA39A]">
            <Shield size={13} className="text-[#19E6A0]" />
            <span>CYBER THREAT DEFENSE PLATFORM</span>
          </div>
          <span className="text-[#8FA39A] font-mono text-[10px]">ROLE-BASED ACCESS CONTROL</span>
        </footer>

        {/* Glowing vertical laser guideline on the right edge */}
        <div className="hidden lg:block absolute top-0 right-0 bottom-0 w-[2px] bg-gradient-to-b from-[#19E6A0]/60 via-[#35C7B8]/40 to-[#19E6A0]/20 shadow-[0_0_12px_rgba(25,230,160,0.5)] z-20 pointer-events-none" />
      </div>

      {/* =========================================================================
          RIGHT HALF: Full-Bleed Authentication Station (50% on Desktop)
          ========================================================================= */}
      <div className="relative z-10 w-full lg:w-1/2 flex flex-col justify-between bg-gradient-to-bl from-[#091510] via-[#07110D] to-[#040A08] lg:overflow-y-auto">
        {/* Top SOC Status Badge */}
        <div className="hidden lg:flex items-center justify-end p-6 lg:p-8 shrink-0">
          <div className="flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-[#0E1713]/90 border border-[#1E2E28] text-[11px] font-mono text-[#8FA39A] shadow-sm">
            <span className="w-1.5 h-1.5 rounded-full bg-[#19E6A0] animate-pulse" />
            <span>{badgeText}</span>
          </div>
        </div>

        {/* Center Form Viewport (Horizontally and Vertically Centered) */}
        <main className="w-full max-w-lg mx-auto px-6 py-8 sm:px-10 lg:px-12 my-auto flex flex-col justify-center">
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.35, ease: 'easeOut' }}
            className="w-full"
          >
            {/* Title & Subtitle */}
            <div className="mb-6 sm:mb-8">
              <h1 className="text-2xl sm:text-3xl lg:text-4xl font-extrabold text-white tracking-tight font-display mb-2">
                {title}
              </h1>
              {subtitle && (
                <p className="text-xs sm:text-sm text-[#8FA39A] leading-relaxed">
                  {subtitle}
                </p>
              )}
            </div>

            {/* Form Children Content */}
            <div className="w-full">{children}</div>

            {/* Switch Prompt Link */}
            {prompt && linkText && linkTo && (
              <div className="mt-6 sm:mt-8 text-center text-xs sm:text-sm text-[#8FA39A]">
                <span>{prompt} </span>
                <Link
                  to={linkTo}
                  className="text-[#19E6A0] hover:text-[#35C7B8] font-semibold underline decoration-[#19E6A0]/40 hover:decoration-[#35C7B8] transition-colors ml-1"
                >
                  {linkText}
                </Link>
              </div>
            )}
          </motion.div>
        </main>

        {/* Right Footer Copyright Bar */}
        <footer className="w-full p-4 sm:p-6 shrink-0 flex flex-col sm:flex-row items-center justify-between text-[11px] text-[#556E63] gap-2 border-t border-[#1E2E28]/50 bg-[#040A08]/40">
          <div className="flex items-center gap-1.5">
            <Shield size={12} className="text-[#19E6A0]" />
            <span>CyberKavach AI Threat Defense &copy; 2026</span>
          </div>
          <div className="flex items-center gap-3 font-mono text-[10px] text-[#8FA39A]">
            <span className="flex items-center gap-1">
              <Lock size={10} className="text-[#19E6A0]" />
              AUTHENTICATION GATEWAY
            </span>
            <span className="hidden sm:inline text-[#1E2E28]">|</span>
            <span className="text-[#19E6A0]">PLATFORM ONLINE</span>
          </div>
        </footer>
      </div>
    </div>
  );
}
