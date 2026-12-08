import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';

export default function CyberMatrixArt() {
  const [matrixCols, setMatrixCols] = useState([]);

  useEffect(() => {
    // Generate randomized matrix code columns covering the full width
    const cols = Array.from({ length: 22 }).map((_, i) => ({
      id: i,
      left: `${(i / 21) * 94 + 3}%`,
      speed: 3 + Math.random() * 4,
      delay: Math.random() * 2.5,
      chars: Array.from({ length: 24 })
        .map(() => (Math.random() > 0.5 ? (Math.random() > 0.5 ? '1' : '0') : String.fromCharCode(65 + Math.floor(Math.random() * 26))))
        .join(' '),
      opacity: 0.18 + Math.random() * 0.28,
    }));
    setMatrixCols(cols);
  }, []);

  return (
    <div className="relative w-full h-full min-h-[260px] sm:min-h-[340px] lg:min-h-full bg-gradient-to-b from-[#091510] via-[#06100C] to-[#030806] flex items-center justify-center overflow-hidden p-4 sm:p-8 lg:p-10 select-none flex-1">
      {/* Background radial matrix glow */}
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_center,_var(--tw-gradient-stops))] from-[#19E6A0]/20 via-transparent to-transparent pointer-events-none" />

      {/* Grid line matrix background */}
      <div className="absolute inset-0 bg-[linear-gradient(to_right,#19E6A00A_1px,transparent_1px),linear-gradient(to_bottom,#19E6A00A_1px,transparent_1px)] bg-[size:32px_32px] pointer-events-none" />

      {/* Cascading Matrix Digital Streams */}
      <div className="absolute inset-0 overflow-hidden pointer-events-none font-mono text-[9px] sm:text-[10px] text-[#19E6A0]/35 leading-tight">
        {matrixCols.map((col) => (
          <motion.div
            key={col.id}
            initial={{ y: -250, opacity: 0 }}
            animate={{ y: [0, 650], opacity: [0, col.opacity, 0] }}
            transition={{
              duration: col.speed,
              repeat: Infinity,
              ease: 'linear',
              delay: col.delay,
            }}
            style={{ left: col.left }}
            className="absolute top-0 flex flex-col items-center tracking-widest break-all w-3"
          >
            {col.chars}
          </motion.div>
        ))}
      </div>

      {/* Ambient green spotlight behind operative */}
      <div className="absolute w-96 h-96 rounded-full bg-[#19E6A0]/12 blur-[110px] pointer-events-none" />

      {/* Cyber Operative Vector Illustration */}
      <div className="relative z-10 w-full max-w-[240px] sm:max-w-[340px] lg:max-w-[420px] xl:max-w-[460px] flex flex-col items-center">
        <svg
          viewBox="0 0 320 360"
          className="w-full h-auto drop-shadow-[0_0_28px_rgba(25,230,160,0.4)]"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
        >
          <defs>
            {/* Gradients */}
            <linearGradient id="hoodGrad" x1="160" y1="40" x2="160" y2="220" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#0B1A14" />
              <stop offset="50%" stopColor="#0E231B" />
              <stop offset="100%" stopColor="#050C09" />
            </linearGradient>

            <linearGradient id="edgeGlow" x1="100" y1="50" x2="220" y2="210" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#35C7B8" stopOpacity="0.85" />
              <stop offset="60%" stopColor="#19E6A0" stopOpacity="0.95" />
              <stop offset="100%" stopColor="#111B16" stopOpacity="0.2" />
            </linearGradient>

            <linearGradient id="screenBeam" x1="160" y1="280" x2="160" y2="120" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#19E6A0" stopOpacity="0.5" />
              <stop offset="60%" stopColor="#19E6A0" stopOpacity="0.2" />
              <stop offset="100%" stopColor="#19E6A0" stopOpacity="0" />
            </linearGradient>

            <filter id="glowFilter" x="-20%" y="-20%" width="140%" height="140%">
              <feGaussianBlur stdDeviation="3.5" result="blur" />
              <feComposite in="SourceGraphic" in2="blur" operator="over" />
            </filter>
          </defs>

          {/* Laptop Screen Light Cone / Beam projecting up */}
          <polygon
            points="120,270 200,270 240,110 80,110"
            fill="url(#screenBeam)"
            className="animate-pulse"
            style={{ animationDuration: '4s' }}
          />

          {/* Hood Silhouette */}
          <path
            d="M95 240 C95 130 110 60 160 55 C210 60 225 130 225 240 C210 260 185 270 160 270 C135 270 110 260 95 240 Z"
            fill="url(#hoodGrad)"
            stroke="url(#edgeGlow)"
            strokeWidth="2.5"
          />

          {/* Deep Face Void with digital code reflection */}
          <path
            d="M125 125 C125 90 140 80 160 80 C180 80 195 90 195 125 C195 170 180 185 160 185 C140 185 125 170 125 125 Z"
            fill="#030806"
          />

          {/* Code Matrix inside operative face mask */}
          <text x="135" y="105" fill="#19E6A0" opacity="0.85" fontSize="6.5" fontFamily="monospace">0 1 1 0 1</text>
          <text x="132" y="118" fill="#35C7B8" opacity="0.95" fontSize="7" fontFamily="monospace">1 0 K A V</text>
          <text x="134" y="131" fill="#19E6A0" opacity="0.9" fontSize="6.5" fontFamily="monospace">A C H _ A I</text>
          <text x="133" y="144" fill="#19E6A0" opacity="0.75" fontSize="6" fontFamily="monospace">0 1 0 1 1</text>
          <text x="136" y="157" fill="#35C7B8" opacity="0.6" fontSize="6" fontFamily="monospace">9 9 . 8 %</text>

          {/* Hood Fold lines */}
          <path d="M120 180 Q160 195 200 180" stroke="#19E6A0" strokeWidth="1" opacity="0.4" fill="none" />
          <path d="M110 210 Q160 230 210 210" stroke="#19E6A0" strokeWidth="1" opacity="0.3" fill="none" />

          {/* Operative Torso / Tactical Jacket */}
          <path
            d="M60 330 C60 270 90 240 120 235 L160 250 L200 235 C230 240 260 270 260 330 Z"
            fill="#07120D"
            stroke="#19E6A0"
            strokeWidth="1.5"
            opacity="0.8"
          />

          {/* Laptop Base and Screen */}
          <g transform="translate(100, 255)">
            {/* Screen lid angled forward */}
            <polygon points="15,15 105,15 95,-35 25,-35" fill="#0E211A" stroke="#19E6A0" strokeWidth="1.5" />
            {/* Screen display glowing */}
            <polygon points="20,10 100,10 90,-30 30,-30" fill="#102B21" />
            <line x1="38" y1="-20" x2="82" y2="-20" stroke="#19E6A0" strokeWidth="1.5" />
            <line x1="36" y1="-12" x2="75" y2="-12" stroke="#35C7B8" strokeWidth="1" />
            <line x1="39" y1="-4" x2="84" y2="-4" stroke="#19E6A0" strokeWidth="1" />
            {/* Keyboard base */}
            <polygon points="0,20 120,20 105,15 15,15" fill="#0A1813" stroke="#19E6A0" strokeWidth="1.2" />
          </g>

          {/* Reaching Cybernetic Hand / Operative Gesture */}
          <g transform="translate(30, 110)">
            {/* Arm sleeve */}
            <path d="M35 155 Q45 100 65 75" stroke="#19E6A0" strokeWidth="10" strokeLinecap="round" opacity="0.3" />
            <path d="M35 155 Q45 100 65 75" stroke="#0E231B" strokeWidth="7" strokeLinecap="round" />
            {/* Palm */}
            <circle cx="68" cy="70" r="16" fill="#0A1813" stroke="#19E6A0" strokeWidth="1.8" />
            {/* Extended Fingers with Cyber Nodes */}
            <path d="M82 72 Q92 70 95 62" stroke="#19E6A0" strokeWidth="3" strokeLinecap="round" />
            <circle cx="95" cy="62" r="2.8" fill="#19E6A0" filter="url(#glowFilter)" />
            <path d="M78 57 Q86 42 88 32" stroke="#19E6A0" strokeWidth="3" strokeLinecap="round" />
            <circle cx="88" cy="32" r="2.8" fill="#19E6A0" filter="url(#glowFilter)" />
            <path d="M68 54 Q72 35 73 22" stroke="#19E6A0" strokeWidth="3" strokeLinecap="round" />
            <circle cx="73" cy="22" r="2.8" fill="#19E6A0" filter="url(#glowFilter)" />
            <path d="M58 57 Q56 42 54 30" stroke="#19E6A0" strokeWidth="3" strokeLinecap="round" />
            <circle cx="54" cy="30" r="2.8" fill="#19E6A0" filter="url(#glowFilter)" />
            <path d="M52 68 Q44 58 40 50" stroke="#19E6A0" strokeWidth="2.8" strokeLinecap="round" />
            <circle cx="40" cy="50" r="2.5" fill="#19E6A0" filter="url(#glowFilter)" />

            {/* Hologram Matrix Ring emitted from hand */}
            <ellipse
              cx="68"
              cy="70"
              rx="32"
              ry="32"
              stroke="#19E6A0"
              strokeWidth="0.8"
              strokeDasharray="4 3"
              fill="none"
              opacity="0.75"
              className="animate-spin"
              style={{ transformOrigin: '68px 70px', animationDuration: '12s' }}
            />
          </g>
        </svg>

        {/* Status Bar under operative */}
        <div className="w-full mt-3 sm:mt-5 px-3 py-1.5 sm:px-3.5 sm:py-2 rounded-xl bg-[#0E1A15]/85 border border-[#19E6A0]/30 backdrop-blur-md flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-[10px] sm:text-[11px] font-mono text-[#8FA39A]">
          <span className="flex items-center gap-1.5 text-[#19E6A0] whitespace-nowrap">
            <span className="w-2 h-2 rounded-full bg-[#19E6A0] animate-pulse shrink-0" />
            OPERATOR ACCESS: READY
          </span>
          <span className="text-[#35C7B8] whitespace-nowrap">SYSTEM STATUS: ONLINE</span>
        </div>
      </div>
    </div>
  );
}
