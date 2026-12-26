"use client";

import * as React from "react";
import {
  AlertTriangle,
  ChevronDown,
  FileCode2,
  Lightbulb,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { AGENT_MAP } from "@/lib/demo-data";
import type { Finding } from "@/lib/types";
import { cn, getSeverityStyles } from "@/lib/utils";
import { Badge } from "./ui/badge";
import { CodeBlock } from "./code-block";

interface FindingCardProps {
  finding: Finding;
  expanded: boolean;
  onToggle: () => void;
}

export function FindingCard({ finding, expanded, onToggle }: FindingCardProps) {
  const sev = getSeverityStyles(finding.severity);
  const agent = AGENT_MAP[finding.agent];

  return (
    <div
      className={cn(
        "print-card overflow-hidden rounded-xl border border-white/[0.08] border-l-[3px] bg-surface-1/90 transition-all duration-150",
        sev.borderLeft,
        expanded ? "border-white/[0.14] bg-surface-1" : "hover:border-white/[0.14] hover:bg-surface-2/60"
      )}
    >
      {/* Collapsed summary header (matches table columns on desktop) */}
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        className="w-full px-4 py-4 text-left sm:px-5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-sky-400/60"
      >
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-[110px_minmax(0,1fr)_145px_190px_32px] lg:items-center lg:gap-4">
          {/* Severity */}
          <div className="flex items-center justify-between lg:justify-start">
            <Badge variant={finding.severity}>
              <span className={cn("h-1.5 w-1.5 rounded-full", sev.dot)} />
              {sev.label}
            </Badge>
            <ChevronDown
              className={cn(
                "no-print h-4 w-4 text-slate-400 transition-transform duration-200 lg:hidden",
                expanded && "rotate-180 text-slate-200"
              )}
            />
          </div>

          {/* Title & File:Line */}
          <div className="min-w-0">
            <h4 className="text-sm font-semibold leading-snug text-slate-100">
              {finding.title}
            </h4>
            <div className="mt-1 flex items-center gap-1.5 font-mono text-[11.5px] text-slate-400">
              <FileCode2 className="h-3.5 w-3.5 shrink-0 text-slate-500" />
              <span className="truncate">
                {finding.file}:{finding.line}
              </span>
            </div>
          </div>

          {/* Agent */}
          <div className="flex items-center gap-2">
            <span
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-[11px] font-medium",
                agent.badgeClass
              )}
            >
              <span className={cn("h-1.5 w-1.5 rounded-full", agent.dotClass)} />
              {agent.shortName}
            </span>
          </div>

          {/* OWASP & MITRE ATT&CK */}
          <div className="flex flex-col gap-0.5 text-[11px]">
            <span className="truncate font-medium text-slate-300" title={finding.owaspCategory}>
              {finding.owaspCategory}
            </span>
            <span
              className="font-mono text-slate-400"
              title={finding.mitreName}
            >
              {finding.mitreId === "N/A"
                ? "MITRE: N/A"
                : `MITRE ${finding.mitreId}`}
            </span>
          </div>

          {/* Chevron desktop */}
          <div className="no-print hidden justify-end lg:flex">
            <ChevronDown
              className={cn(
                "h-4 w-4 text-slate-400 transition-transform duration-200",
                expanded && "rotate-180 text-slate-100"
              )}
            />
          </div>
        </div>
      </button>

      {/* Expanded technical evidence & suggestion */}
      <div
        className={cn(
          "border-t border-white/[0.06] bg-surface-0/45 px-4 py-5 sm:px-5 print-expand",
          expanded ? "block animate-fade-in-up" : "hidden"
        )}
      >
        <div className="space-y-4">
          {/* Technical metadata chips */}
          <div className="flex flex-wrap gap-2 text-[11px]">
            <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 text-slate-300">
              <strong className="font-medium text-slate-400">Agent:</strong> {agent.name}
            </span>
            <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 font-mono text-slate-300">
              <strong className="font-sans font-medium text-slate-400">Location:</strong>{" "}
              {finding.file}:{finding.line}
            </span>
            <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 text-slate-300">
              <strong className="font-medium text-slate-400">OWASP:</strong>{" "}
              {finding.owaspCategory}
            </span>
            <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-2.5 py-1 text-slate-300">
              <strong className="font-medium text-slate-400">MITRE ATT&amp;CK:</strong>{" "}
              <span className="font-mono">{finding.mitreId}</span>
              {finding.mitreId !== "N/A" ? ` — ${finding.mitreName}` : ""}
            </span>
          </div>

          {/* Risk Explanation */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-4">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
                Why it is risky
              </div>
              <p className="mt-2 text-[13px] leading-relaxed text-slate-300">
                {finding.whyRisky}
              </p>
            </div>
            <div className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-4">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <ShieldAlert className="h-3.5 w-3.5 text-sky-400" />
                Plain-English business impact
              </div>
              <p className="mt-2 text-[13px] leading-relaxed text-slate-300">
                {finding.businessImpact}
              </p>
            </div>
          </div>

          {/* Evidence & Suggested Fix side-by-side on large screens */}
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <CodeBlock
              label={`Evidence · ${finding.file}:${finding.line}`}
              code={finding.evidence}
              tone="evidence"
            />
            <div className="flex flex-col gap-2">
              <CodeBlock
                label="Suggested Fix · Review Only (No Auto-Apply)"
                code={finding.suggestedFixCode}
                tone="fix"
                copyable
              />
              <p className="flex items-start gap-1.5 text-xs leading-relaxed text-slate-400 px-1">
                <Lightbulb className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                <span>{finding.suggestedFixSummary}</span>
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 text-[11px] text-slate-500">
            <Sparkles className="h-3 w-3" />
            AEGIS provides read-only guidance. Copy and review this fix manually before re-running your audit.
          </div>
        </div>
      </div>
    </div>
  );
}
