/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx,ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // CyberKavach AI Design System (CSS-variable-backed for light auth + dark SOC)
        bg: {
          primary: 'rgb(var(--ck-bg-primary) / <alpha-value>)',
          secondary: 'rgb(var(--ck-bg-secondary) / <alpha-value>)',
          card: 'rgb(var(--ck-bg-card) / <alpha-value>)',
          elevated: 'rgb(var(--ck-bg-elevated) / <alpha-value>)',
        },
        accent: {
          emerald: 'rgb(var(--ck-accent-emerald) / <alpha-value>)',
          cyan: 'rgb(var(--ck-accent-cyan) / <alpha-value>)',
          'emerald-dim': 'rgb(var(--ck-accent-emerald-dim) / <alpha-value>)',
          'cyan-dim': 'rgb(var(--ck-accent-cyan-dim) / <alpha-value>)',
          glow: 'var(--ck-accent-glow)',
        },
        text: {
          primary: 'rgb(var(--ck-text-primary) / <alpha-value>)',
          secondary: 'rgb(var(--ck-text-secondary) / <alpha-value>)',
          muted: 'rgb(var(--ck-text-muted) / <alpha-value>)',
          inverse: 'rgb(var(--ck-text-inverse) / <alpha-value>)',
        },
        status: {
          critical: 'rgb(var(--ck-status-critical) / <alpha-value>)',
          'critical-dim': 'rgb(var(--ck-status-critical-dim) / <alpha-value>)',
          warning: 'rgb(var(--ck-status-warning) / <alpha-value>)',
          'warning-dim': 'rgb(var(--ck-status-warning-dim) / <alpha-value>)',
          safe: 'rgb(var(--ck-status-safe) / <alpha-value>)',
          'safe-dim': 'rgb(var(--ck-status-safe-dim) / <alpha-value>)',
          unknown: 'rgb(var(--ck-status-unknown) / <alpha-value>)',
          info: 'rgb(var(--ck-status-info) / <alpha-value>)',
        },
        border: {
          DEFAULT: 'rgb(var(--ck-border-primary) / <alpha-value>)',
          subtle: 'rgb(var(--ck-border-subtle) / <alpha-value>)',
          accent: 'var(--ck-border-accent)',
        },
      },
      fontFamily: {
        mono: ['var(--font-data)', 'JetBrains Mono', 'DM Mono', 'Consolas', 'monospace'],
        sans: ['var(--font-body)', 'Inter', 'DM Sans', 'Segoe UI', 'sans-serif'],
        display: ['var(--font-display)', 'Inter', 'Cormorant Garamond', 'serif'],
      },
      fontSize: {
        '2xs': ['10px', '14px'],
        xs: ['11px', '16px'],
        sm: ['12px', '18px'],
        base: ['13px', '20px'],
        md: ['14px', '20px'],
        lg: ['15px', '22px'],
        xl: ['16px', '24px'],
        '2xl': ['18px', '26px'],
        '3xl': ['22px', '30px'],
        '4xl': ['28px', '36px'],
      },
      spacing: {
        sidebar: '232px',
        'sidebar-collapsed': '60px',
        topbar: '56px',
      },
      boxShadow: {
        glow: 'var(--ck-shadow-glow)',
        'glow-sm': 'var(--ck-shadow-glow-sm)',
        'glow-lg': 'var(--ck-shadow-glow-lg)',
        'glow-critical': 'var(--ck-shadow-glow-critical)',
        'glow-warning': 'var(--ck-shadow-glow-warning)',
        card: 'var(--ck-shadow-card)',
        panel: 'var(--ck-shadow-panel)',
      },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite',
        'ping-slow': 'ping 2s cubic-bezier(0, 0, 0.2, 1) infinite',
        'fade-in': 'fadeIn 0.3s ease-in-out',
        'slide-in': 'slideIn 0.2s ease-out',
      },
      keyframes: {
        fadeIn: { '0%': { opacity: 0 }, '100%': { opacity: 1 } },
        slideIn: { '0%': { transform: 'translateX(-8px)', opacity: 0 }, '100%': { transform: 'translateX(0)', opacity: 1 } },
      },
      backdropBlur: { xs: '2px' },
    },
  },
  plugins: [],
};
