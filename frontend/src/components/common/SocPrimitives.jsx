import React, { useEffect, useState } from 'react';
import { motion } from 'framer-motion';

/**
 * Smoothly animates a numeric KPI counter while respecting reduced-motion preferences.
 */
export function AnimatedCounter({ value, duration = 600, formatter }) {
  const numeric = Number(value);
  const isFiniteNum = Number.isFinite(numeric);
  const [display, setDisplay] = useState(isFiniteNum ? numeric : 0);

  useEffect(() => {
    if (!isFiniteNum) return;
    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (prefersReduced) {
      setDisplay(numeric);
      return;
    }

    let rafId;
    const startVal = 0;
    const startTime = performance.now();
    const step = (now) => {
      const progress = Math.min(1, (now - startTime) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplay(Math.round(startVal + (numeric - startVal) * eased));
      if (progress < 1) {
        rafId = requestAnimationFrame(step);
      }
    };
    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [numeric, isFiniteNum, duration]);

  if (!isFiniteNum) return <span>N/A</span>;
  return <span>{formatter ? formatter(display) : display.toLocaleString()}</span>;
}

/**
 * Reusable SOC card container with subtle entrance animation.
 */
export function SocCard({ children, className = '', delay = 0 }) {
  return (
    <motion.section
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.22, delay, ease: 'easeOut' }}
      className={`ck-card ${className}`}
    >
      {children}
    </motion.section>
  );
}

/**
 * Consistent responsive page header with title, subtitle, status badge, and actions.
 */
export function SocPageHeader({ title, subtitle, badge, actions, className = '' }) {
  return (
    <header className={`flex flex-col gap-3 border-b border-border bg-bg-secondary/60 px-4 py-3.5 sm:px-6 lg:flex-row lg:items-center lg:justify-between ${className}`}>
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-lg font-semibold tracking-tight text-text-primary sm:text-xl">
            {title}
          </h1>
          {badge}
        </div>
        {subtitle && (
          <p className="mt-0.5 text-xs text-text-secondary">
            {subtitle}
          </p>
        )}
      </div>
      {actions && (
        <div className="flex flex-wrap items-center gap-2">
          {actions}
        </div>
      )}
    </header>
  );
}

/**
 * Loading skeleton card for smooth async states.
 */
export function SkeletonCard({ lines = 3, className = '' }) {
  return (
    <div className={`ck-card p-4 animate-pulse ${className}`} aria-hidden="true">
      <div className="h-3 w-1/3 rounded bg-bg-elevated" />
      <div className="mt-3 space-y-2">
        {Array.from({ length: lines }).map((_, idx) => (
          <div
            key={idx}
            className="h-2.5 rounded bg-bg-elevated/80"
            style={{ width: `${90 - idx * 15}%` }}
          />
        ))}
      </div>
    </div>
  );
}
