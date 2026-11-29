import React, { useEffect, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { ShieldCheck, Cpu, KeyRound, Radio } from 'lucide-react';

export default function WelcomeTransition({ user, onComplete }) {
  const [progress, setProgress] = useState(15);
  const [phaseText, setPhaseText] = useState('VERIFYING OPERATOR CLEARANCE...');

  const role = user?.role || 'standard_user';
  const username = user?.username || 'Operator';

  const roleConfig = {
    administrator: {
      title: 'COMMAND CLEARANCE GRANTED',
      badge: 'SYSTEM ADMINISTRATOR // LEVEL-3 MASTER CLEARANCE',
      subtext: `Welcome back, Administrator ${username}. Master SOC orchestration online.`,
      icon: ShieldCheck,
      color: '#19E6A0',
      glow: 'rgba(25, 230, 160, 0.45)',
    },
    investigator: {
      title: 'INVESTIGATOR CLEARANCE GRANTED',
      badge: 'SECURITY ANALYST // TIER-2 TRIAGE CLEARANCE',
      subtext: `Welcome back, Analyst ${username}. Live incident investigation enabled.`,
      icon: KeyRound,
      color: '#35C7B8',
      glow: 'rgba(53, 199, 184, 0.45)',
    },
    security_analyst: {
      title: 'INVESTIGATOR CLEARANCE GRANTED',
      badge: 'SECURITY ANALYST // TIER-2 TRIAGE CLEARANCE',
      subtext: `Welcome back, Analyst ${username}. Live incident investigation enabled.`,
      icon: KeyRound,
      color: '#35C7B8',
      glow: 'rgba(53, 199, 184, 0.45)',
    },
    standard_user: {
      title: 'OPERATOR CLEARANCE GRANTED',
      badge: 'TIER-1 OPERATOR // TELEMETRY ACCESS',
      subtext: `Welcome, Operator ${username}. Network threat detection streaming ready.`,
      icon: Cpu,
      color: '#19E6A0',
      glow: 'rgba(25, 230, 160, 0.35)',
    },
  }[role] || {
    title: 'OPERATOR CLEARANCE GRANTED',
    badge: 'TIER-1 OPERATOR // TELEMETRY ACCESS',
    subtext: `Welcome, Operator ${username}. Network threat detection streaming ready.`,
    icon: Radio,
    color: '#19E6A0',
    glow: 'rgba(25, 230, 160, 0.35)',
  };

  const RoleIcon = roleConfig.icon;

  useEffect(() => {
    const t1 = setTimeout(() => {
      setProgress(55);
      setPhaseText('SYNCHRONIZING SOC WORKSPACE...');
    }, 450);

    const t2 = setTimeout(() => {
      setProgress(100);
      setPhaseText('WORKSPACE DECRYPTED // LAUNCHING...');
    }, 900);

    const t3 = setTimeout(() => {
      if (onComplete) onComplete();
    }, 1450);

    return () => {
      clearTimeout(t1);
      clearTimeout(t2);
      clearTimeout(t3);
    };
  }, [onComplete]);

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0, scale: 1.04 }}
      transition={{ duration: 0.35 }}
      className="fixed inset-0 z-[100] bg-[#060D0A] flex flex-col items-center justify-center p-6 text-white overflow-hidden select-none"
    >
      {/* Background ambient radar rings */}
      <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
        <motion.div
          animate={{ scale: [0.8, 1.4, 2], opacity: [0.6, 0.25, 0] }}
          transition={{ duration: 2.2, repeat: Infinity, ease: 'easeOut' }}
          className="absolute w-[350px] h-[350px] rounded-full border border-[#19E6A0]/30 pointer-events-none"
        />
        <motion.div
          animate={{ scale: [0.8, 1.4, 2], opacity: [0.6, 0.25, 0] }}
          transition={{ duration: 2.2, repeat: Infinity, ease: 'easeOut', delay: 0.7 }}
          className="absolute w-[350px] h-[350px] rounded-full border border-[#35C7B8]/25 pointer-events-none"
        />
        <div className="absolute w-[600px] h-[600px] rounded-full bg-[#19E6A0]/[0.05] blur-[120px]" />
        <div className="absolute inset-0 bg-[radial-gradient(#1E2E28_1px,transparent_1px)] [background-size:24px_24px] opacity-30" />
      </div>

      {/* Center Welcome Card */}
      <div className="relative z-10 flex flex-col items-center text-center max-w-lg w-full">
        {/* Animated CyberKavach AI Logo Container */}
        <div className="relative mb-6">
          {/* Rotating outer orbital ring */}
          <motion.div
            animate={{ rotate: 360 }}
            transition={{ duration: 10, repeat: Infinity, ease: 'linear' }}
            className="absolute -inset-4 rounded-full border border-dashed border-[#19E6A0]/50 pointer-events-none"
          />

          {/* Logo Frame with Pulse */}
          <motion.div
            initial={{ scale: 0.75, opacity: 0, rotate: -8 }}
            animate={{ scale: [0.75, 1.08, 1], opacity: 1, rotate: 0 }}
            transition={{ duration: 0.7, ease: 'easeOut' }}
            className="relative w-28 h-28 sm:w-32 sm:h-32 rounded-2xl bg-gradient-to-b from-[#13231C] to-[#0A130F] p-1.5 border border-[#19E6A0]/60 shadow-[0_0_35px_rgba(25,230,160,0.4)] flex items-center justify-center overflow-hidden"
          >
            <img
              src="/cyberkavach-logo.jpg"
              alt="CyberKavach AI"
              className="w-full h-full object-contain rounded-xl drop-shadow-[0_0_12px_rgba(25,230,160,0.6)]"
            />
          </motion.div>
        </div>

        {/* Project Brand */}
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, delay: 0.2 }}
          className="mb-2"
        >
          <span className="text-sm font-bold tracking-widest font-mono text-[#8FA39A] uppercase">
            CYBERKAVACH <span className="text-[#19E6A0]">AI</span>
          </span>
        </motion.div>

        {/* Clearance Title */}
        <motion.h1
          initial={{ opacity: 0, scale: 0.95 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.5, delay: 0.3 }}
          style={{ textShadow: `0 0 25px ${roleConfig.glow}` }}
          className="text-2xl sm:text-3xl font-extrabold tracking-tight font-display text-white mb-2"
        >
          {roleConfig.title}
        </motion.h1>

        {/* Role Badge */}
        <motion.div
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, delay: 0.4 }}
          className="inline-flex items-center gap-2 px-3.5 py-1 rounded-full bg-[#111F19] border border-[#19E6A0]/30 text-xs font-mono font-medium text-[#19E6A0] mb-4 shadow-sm"
        >
          <RoleIcon size={14} className="text-[#19E6A0]" />
          <span>{roleConfig.badge}</span>
        </motion.div>

        {/* Subtext */}
        <motion.p
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          transition={{ duration: 0.5, delay: 0.5 }}
          className="text-xs sm:text-sm text-[#8FA39A] mb-8 leading-relaxed px-4"
        >
          {roleConfig.subtext}
        </motion.p>

        {/* Progress Bar & Decryption Phase */}
        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, delay: 0.4 }}
          className="w-full max-w-xs space-y-2"
        >
          <div className="h-1.5 w-full bg-[#101E17] rounded-full overflow-hidden border border-[#1E2E28]">
            <motion.div
              initial={{ width: '10%' }}
              animate={{ width: `${progress}%` }}
              transition={{ duration: 0.4, ease: 'easeInOut' }}
              className="h-full bg-gradient-to-r from-[#35C7B8] to-[#19E6A0] rounded-full shadow-[0_0_10px_#19E6A0]"
            />
          </div>

          <div className="flex items-center justify-between text-[10px] font-mono text-[#6B857B]">
            <span className="text-[#19E6A0] tracking-wider">{phaseText}</span>
            <span>{progress}%</span>
          </div>
        </motion.div>
      </div>

      {/* Bottom Telemetry Timestamp */}
      <div className="absolute bottom-6 font-mono text-[10px] text-[#4E665C]">
        SEC_SESSION // ENCRYPTED HANDSHAKE ESTABLISHED
      </div>
    </motion.div>
  );
}
