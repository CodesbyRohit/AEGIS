"use client";

import * as React from "react";
import { ArrowUpRight } from "lucide-react";
import type { Verdict } from "@/lib/types";
import { cn, getVerdictStyles } from "@/lib/utils";

interface TrustScoreGaugeProps {
  score: number;
  verdict: Verdict;
  previousScore?: number;
  size?: number;
}

export function TrustScoreGauge({
  score,
  verdict,
  previousScore,
  size = 228,
}: TrustScoreGaugeProps) {
  const [displayScore, setDisplayScore] = React.useState(0);
  const clamped = Math.max(0, Math.min(100, score));
  const styles = getVerdictStyles(verdict);

  React.useEffect(() => {
    const start = performance.now();
    const duration = 850;
    let raf = 0;

    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - t, 3);
      setDisplayScore(Math.round(clamped * eased));
      if (t < 1) {
        raf = requestAnimationFrame(tick);
      }
    };

    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [clamped]);

  // 240-degree radial gauge arc centered at top
  const strokeWidth = 14;
  const center = size / 2;
  const radius = size / 2 - strokeWidth - 10;
  const circumference = 2 * Math.PI * radius;
  const arcFraction = 240 / 360;
  const arcLength = circumference * arcFraction;
  const dashOffset = arcLength * (1 - displayScore / 100);
  const delta = previousScore !== undefined ? clamped - previousScore : undefined;

  // Calibration tick marks along the 240° sweep
  const ticks = Array.from({ length: 11 }, (_, i) => {
    const angleDeg = 150 + (240 / 10) * i;
    const rad = (angleDeg * Math.PI) / 180;
    const inner = radius - 14;
    const outer = radius - (i % 5 === 0 ? 7 : 10);
    return {
      x1: center + Math.cos(rad) * inner,
      y1: center + Math.sin(rad) * inner,
      x2: center + Math.cos(rad) * outer,
      y2: center + Math.sin(rad) * outer,
      major: i % 5 === 0,
    };
  });

  return (
    <div className="flex flex-col items-center">
      <div className="relative" style={{ width: size, height: size * 0.84 }}>
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          className="overflow-visible"
          role="img"
          aria-label={`Trust Score ${clamped} out of 100 — ${verdict}`}
        >
          <defs>
            <filter id="gauge-glow" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          {/* Subtle tick marks */}
          {ticks.map((t, idx) => (
            <line
              key={idx}
              x1={t.x1}
              y1={t.y1}
              x2={t.x2}
              y2={t.y2}
              stroke={t.major ? "rgba(148,163,184,0.38)" : "rgba(148,163,184,0.16)"}
              strokeWidth={t.major ? 1.75 : 1}
              strokeLinecap="round"
            />
          ))}

          {/* Track arc */}
          <circle
            cx={center}
            cy={center}
            r={radius}
            fill="none"
            stroke="rgba(148, 163, 184, 0.14)"
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={`${arcLength} ${circumference}`}
            transform={`rotate(150 ${center} ${center})`}
          />

          {/* Active progress arc */}
          <circle
            cx={center}
            cy={center}
            r={radius}
            fill="none"
            stroke={styles.stroke}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeDashoffset={dashOffset}
            transform={`rotate(150 ${center} ${center})`}
            filter="url(#gauge-glow)"
          />
        </svg>

        {/* Center score readout */}
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center pt-5">
          <span className="text-[11px] font-medium uppercase tracking-[0.18em] text-slate-400">
            Trust Score
          </span>
          <div className="mt-1 flex items-baseline gap-1">
            <span
              className="font-mono text-5xl sm:text-6xl font-bold tracking-tight tabular-nums text-slate-50"
              style={{ textShadow: `0 0 28px ${styles.glow}` }}
            >
              {displayScore}
            </span>
            <span className="font-mono text-base font-medium text-slate-500">/100</span>
          </div>

          {delta !== undefined && delta > 0 && (
            <span className="mt-1.5 inline-flex items-center gap-0.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-300">
              <ArrowUpRight className="h-3 w-3" />+{delta} pts
            </span>
          )}
        </div>
      </div>

      <div
        className={cn(
          "mt-1 inline-flex items-center gap-2 rounded-full border px-4 py-1.5 text-sm font-semibold",
          styles.bg,
          styles.border,
          styles.text
        )}
      >
        <span
          className="h-2 w-2 rounded-full"
          style={{ backgroundColor: styles.stroke }}
        />
        {verdict}
      </div>
    </div>
  );
}
