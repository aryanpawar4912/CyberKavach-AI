import React from 'react';
import { Link } from 'react-router-dom';
import { motion } from 'framer-motion';
import { Shield } from 'lucide-react';
import CyberMatrixArt from './CyberMatrixArt';

export default function AuthShell({
  title,
  subtitle,
  prompt,
  linkText,
  linkTo,
  children,
}) {
  return (
    <div className="auth-fullscreen-root fixed inset-0 z-50 w-screen h-screen bg-[#070D0B] text-[#D8E2DC] flex flex-col justify-between p-2 sm:p-3 lg:p-4 font-sans selection:bg-[#19E6A0]/25 selection:text-[#19E6A0] overflow-y-auto lg:overflow-hidden">
      {/* Background ambient cyberpunk lighting */}
      <div className="fixed inset-0 pointer-events-none overflow-hidden" aria-hidden="true">
        <div className="absolute top-1/4 left-1/4 w-[600px] h-[600px] bg-[#19E6A0]/[0.05] rounded-full blur-[160px]" />
        <div className="absolute bottom-1/4 right-1/4 w-[600px] h-[600px] bg-[#35C7B8]/[0.04] rounded-full blur-[160px]" />
        <div className="absolute inset-0 bg-[radial-gradient(#1E2E28_1px,transparent_1px)] [background-size:24px_24px] opacity-35" />
      </div>

      {/* Top Brand Bar */}
      <header className="relative z-20 w-full flex items-center justify-between pb-2 sm:pb-3 flex-shrink-0 px-1 sm:px-2">
        <Link to="/" className="flex items-center gap-3 group no-underline">
          <div className="w-9 h-9 sm:w-10 sm:h-10 rounded-xl bg-[#0E1713] border border-[#19E6A0]/50 p-1 flex items-center justify-center shadow-[0_0_15px_rgba(25,230,160,0.35)] group-hover:shadow-[0_0_22px_rgba(25,230,160,0.55)] transition-all overflow-hidden flex-shrink-0">
            <img src="/cyberkavach-logo.jpg" alt="CyberKavach AI Logo" className="w-full h-full object-contain" />
          </div>
          <div className="flex items-baseline gap-1.5">
            <span className="text-lg sm:text-xl font-bold tracking-tight text-white font-display">
              CyberKavach
            </span>
            <span className="text-lg sm:text-xl font-bold tracking-tight text-[#19E6A0] font-display">
              AI
            </span>
          </div>
        </Link>

        <div className="flex items-center gap-2 px-3 py-1 rounded-full bg-[#0E1713]/90 border border-[#1E2E28] text-[11px] font-mono text-[#8FA39A]">
          <span className="w-1.5 h-1.5 rounded-full bg-[#19E6A0] animate-pulse" />
          <span className="hidden sm:inline">SECURITY OPERATIONS CENTER //</span>
          <span className="text-[#19E6A0]">GATEWAY ACTIVE</span>
        </div>
      </header>

      {/* Main Full-Screen Cyber Cockpit Frame */}
      <main className="relative z-10 w-full flex-1 flex flex-col min-h-0 my-1 sm:my-2">
        <motion.div
          initial={{ opacity: 0, scale: 0.99 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.4, ease: 'easeOut' }}
          className="relative flex-1 w-full rounded-2xl sm:rounded-3xl bg-[#08120E]/95 border-2 border-[#19E6A0]/45 shadow-[0_0_60px_rgba(0,0,0,0.85),0_0_40px_rgba(25,230,160,0.15)] backdrop-blur-2xl overflow-hidden flex flex-col"
        >
          {/* Glowing Vertex Corner Nodes */}
          {/* Top-Left Chamfer Node */}
          <div className="absolute top-2.5 left-2.5 z-30 pointer-events-none">
            <span className="relative flex h-3.5 w-3.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#19E6A0] opacity-75" />
              <span className="relative inline-flex rounded-full h-3.5 w-3.5 bg-[#19E6A0] shadow-[0_0_15px_#19E6A0]" />
            </span>
          </div>

          {/* Top-Mid Node */}
          <div className="absolute top-0 left-1/3 z-30 pointer-events-none">
            <span className="inline-flex rounded-full h-2.5 w-2.5 bg-[#19E6A0] shadow-[0_0_10px_#19E6A0]" />
          </div>

          {/* Top-Right Chamfer Node */}
          <div className="absolute top-2.5 right-2.5 z-30 pointer-events-none">
            <span className="relative flex h-3.5 w-3.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#19E6A0] opacity-75" />
              <span className="relative inline-flex rounded-full h-3.5 w-3.5 bg-[#19E6A0] shadow-[0_0_15px_#19E6A0]" />
            </span>
          </div>

          {/* Right-Mid Notch Node */}
          <div className="absolute top-1/2 -right-1.5 -translate-y-1/2 z-30 pointer-events-none">
            <span className="inline-flex rounded-full h-3.5 w-3.5 bg-[#19E6A0] shadow-[0_0_14px_#19E6A0]" />
          </div>

          {/* Bottom-Right Chamfer Node */}
          <div className="absolute bottom-2.5 right-2.5 z-30 pointer-events-none">
            <span className="relative flex h-3.5 w-3.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#19E6A0] opacity-75" />
              <span className="relative inline-flex rounded-full h-3.5 w-3.5 bg-[#19E6A0] shadow-[0_0_15px_#19E6A0]" />
            </span>
          </div>

          {/* Bottom-Mid Node */}
          <div className="absolute bottom-0 left-2/3 z-30 pointer-events-none">
            <span className="inline-flex rounded-full h-2.5 w-2.5 bg-[#19E6A0] shadow-[0_0_10px_#19E6A0]" />
          </div>

          {/* Bottom-Left Chamfer Node */}
          <div className="absolute bottom-2.5 left-2.5 z-30 pointer-events-none">
            <span className="relative flex h-3.5 w-3.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-[#19E6A0] opacity-75" />
              <span className="relative inline-flex rounded-full h-3.5 w-3.5 bg-[#19E6A0] shadow-[0_0_15px_#19E6A0]" />
            </span>
          </div>

          {/* Left-Mid Notch Node */}
          <div className="absolute top-1/2 -left-1.5 -translate-y-1/2 z-30 pointer-events-none">
            <span className="inline-flex rounded-full h-3.5 w-3.5 bg-[#19E6A0] shadow-[0_0_14px_#19E6A0]" />
          </div>

          {/* Full-Bleed 2-Column Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-12 flex-1 w-full h-full min-h-0">
            {/* Left Column: Cyber Operative Matrix Art (Fills full 50% left screen) */}
            <div className="lg:col-span-6 relative border-b lg:border-b-0 lg:border-r border-[#19E6A0]/30 overflow-hidden flex flex-col justify-center bg-gradient-to-b from-[#081510] via-[#050E0B] to-[#030806]">
              <CyberMatrixArt />

              {/* Glowing vertical separator divider */}
              <div className="hidden lg:block absolute top-0 right-0 bottom-0 w-[2px] bg-gradient-to-b from-[#19E6A0]/60 via-[#35C7B8]/50 to-[#19E6A0]/30 shadow-[0_0_12px_rgba(25,230,160,0.6)]" />
            </div>

            {/* Right Column: Form Viewport (Fills 50% right screen, perfectly centered) */}
            <div className="lg:col-span-6 p-6 sm:p-10 lg:p-14 xl:p-16 flex flex-col justify-center bg-gradient-to-b from-[#091410] via-[#07110D] to-[#050C09] relative overflow-y-auto">
              <div className="w-full max-w-lg mx-auto py-2">
                {/* Form Title & Subtitle */}
                <div className="mb-6 sm:mb-8">
                  <h1 className="text-2xl sm:text-3xl lg:text-4xl font-extrabold text-white tracking-tight font-display mb-2 sm:mb-2.5">
                    {title}
                  </h1>
                  {subtitle && (
                    <p className="text-xs sm:text-sm text-[#8FA39A] leading-relaxed">
                      {subtitle}
                    </p>
                  )}
                </div>

                {/* Form Body */}
                <div className="w-full">{children}</div>

                {/* Switch Prompt */}
                {prompt && linkText && linkTo && (
                  <div className="mt-6 sm:mt-8 text-center text-xs sm:text-sm text-[#8FA39A]">
                    <span>{prompt} </span>
                    <Link
                      to={linkTo}
                      className="text-[#19E6A0] hover:text-[#35C7B8] font-semibold underline decoration-[#19E6A0]/40 hover:decoration-[#35C7B8] transition-colors"
                    >
                      {linkText}
                    </Link>
                  </div>
                )}
              </div>
            </div>
          </div>
        </motion.div>
      </main>

      {/* Footnote Bar */}
      <footer className="relative z-20 w-full flex flex-col sm:flex-row items-center justify-between text-[11px] text-[#556E63] gap-2 pt-2 px-1 sm:px-2 flex-shrink-0">
        <div className="flex items-center gap-1.5">
          <Shield size={12} className="text-[#19E6A0]" />
          <span>CyberKavach AI Threat Defense Architecture &copy; 2026</span>
        </div>
        <div className="flex items-center gap-4 font-mono text-[10px]">
          <span>MIL-STD-810G</span>
          <span>FIPS 140-3 LEVEL 3</span>
          <span className="text-[#19E6A0]">ENCRYPTION: AES-256-GCM</span>
        </div>
      </footer>
    </div>
  );
}
