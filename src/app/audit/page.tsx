"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Clock,
  Code2,
  GitBranch,
  Globe,
  Loader2,
  PackageSearch,
  Pause,
  Play,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Workflow,
} from "lucide-react";
import { useAudit } from "@/components/audit-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { buildAuditReport, buildLiveStreamEvents } from "@/lib/audit-engine";
import { AGENT_MAP, AGENTS, DEMO_REPO_URL } from "@/lib/demo-data";
import type {
  AgentId,
  AgentStatus,
  AuditReport,
  LiveStreamEvent,
} from "@/lib/types";
import {
  cn,
  getSeverityStyles,
  getVerdictStyles,
  parseGitHubRepoUrl,
} from "@/lib/utils";

const AGENT_ICONS: Record<AgentId, React.ComponentType<{ className?: string }>> = {
  security: ShieldCheck,
  functional: Workflow,
  quality: Code2,
  dependency: PackageSearch,
};

// Staggered completion speeds so parallel agents feel genuinely autonomous
const AGENT_SPEEDS: Record<AgentId, number> = {
  dependency: 1.18,
  functional: 1.04,
  quality: 0.96,
  security: 0.88,
};

const FILE_TARGETS: Record<AgentId, number> = {
  security: 42,
  functional: 28,
  quality: 61,
  dependency: 3,
};

function getAgentStatus(progress: number): AgentStatus {
  if (progress >= 100) return "complete";
  if (progress >= 52) return "analysing";
  return "scanning";
}

function getStatusLabel(status: AgentStatus): string {
  if (status === "complete") return "Complete";
  if (status === "analysing") return "Analysing";
  return "Scanning";
}

export default function LiveAuditPage() {
  const router = useRouter();
  const { activeSession, hydrated, commitReport, startAudit } = useAudit();

  // If user lands directly on /audit without starting an audit, give them a clean fallback CTA
  const [progress, setProgress] = React.useState<Record<AgentId, number>>({
    security: 0,
    functional: 0,
    quality: 0,
    dependency: 0,
  });
  const [elapsedSec, setElapsedSec] = React.useState(0);
  const [completedReport, setCompletedReport] = React.useState<AuditReport | null>(null);
  const [autoRedirectPaused, setAutoRedirectPaused] = React.useState(false);
  const [redirectCountdown, setRedirectCountdown] = React.useState(2.2);

  const committedForIdRef = React.useRef<string | null>(null);
  const startedAtRef = React.useRef<number>(Date.now());

  const sessionKey = activeSession?.reportId ?? null;

  const streamCatalog = React.useMemo<LiveStreamEvent[]>(() => {
    if (!activeSession) return [];
    return buildLiveStreamEvents(
      activeSession.repoUrl,
      activeSession.runNumber,
      activeSession.isDemo
    );
  }, [activeSession]);

  // Reset and run parallel 4-agent simulation whenever a new activeSession starts
  React.useEffect(() => {
    if (!hydrated || !activeSession) return;

    startedAtRef.current = Date.now();
    setElapsedSec(0);
    setCompletedReport(null);
    setAutoRedirectPaused(false);
    setRedirectCountdown(2.2);
    setProgress({ security: 4, functional: 6, quality: 5, dependency: 8 });

    const interval = window.setInterval(() => {
      const elapsed = (Date.now() - startedAtRef.current) / 1000;
      setElapsedSec(elapsed);

      setProgress((prev) => {
        const next: Record<AgentId, number> = {
          security: Math.min(100, prev.security + (1.65 + Math.random() * 0.9) * AGENT_SPEEDS.security),
          functional: Math.min(100, prev.functional + (1.65 + Math.random() * 0.9) * AGENT_SPEEDS.functional),
          quality: Math.min(100, prev.quality + (1.65 + Math.random() * 0.9) * AGENT_SPEEDS.quality),
          dependency: Math.min(100, prev.dependency + (1.65 + Math.random() * 0.9) * AGENT_SPEEDS.dependency),
        };
        if (
          next.security >= 100 &&
          next.functional >= 100 &&
          next.quality >= 100 &&
          next.dependency >= 100
        ) {
          window.clearInterval(interval);
        }
        return next;
      });
    }, 110);

    return () => window.clearInterval(interval);
  }, [hydrated, sessionKey, activeSession]);

  const allComplete =
    progress.security >= 100 &&
    progress.functional >= 100 &&
    progress.quality >= 100 &&
    progress.dependency >= 100;

  const overallProgress = Math.round(
    (progress.security + progress.functional + progress.quality + progress.dependency) / 4
  );

  // Build & persist report once when all 4 agents complete
  React.useEffect(() => {
    if (!allComplete || !activeSession) return;
    if (committedForIdRef.current === activeSession.reportId) return;

    committedForIdRef.current = activeSession.reportId;
    const duration = Number(
      Math.max(4.2, (Date.now() - startedAtRef.current) / 1000).toFixed(1)
    );

    const report = buildAuditReport({
      id: activeSession.reportId,
      repoUrl: activeSession.repoUrl,
      appUrl: activeSession.appUrl,
      runNumber: activeSession.runNumber,
      parentReportId: activeSession.parentReportId,
      previousScore: activeSession.previousScore,
      isDemo: activeSession.isDemo,
      isVerificationRerun: activeSession.isVerificationRerun,
      durationSeconds: duration,
    });

    commitReport(report);
    setCompletedReport(report);
  }, [allComplete, activeSession, commitReport]);

  // Smooth auto-redirect after completion (unless paused)
  React.useEffect(() => {
    if (!completedReport || autoRedirectPaused) return;

    const tick = window.setInterval(() => {
      setRedirectCountdown((prev) => {
        const next = Math.max(0, prev - 0.1);
        if (next === 0) {
          window.clearInterval(tick);
        }
        return next;
      });
    }, 100);

    const timer = window.setTimeout(() => {
      router.push(`/report/${completedReport.id}`);
    }, 2200);

    return () => {
      window.clearInterval(tick);
      window.clearTimeout(timer);
    };
  }, [completedReport, autoRedirectPaused, router]);

  // Compute events revealed so far (newest first in feed)
  const visibleEvents = React.useMemo(() => {
    return streamCatalog
      .filter((ev) => progress[ev.agent] >= ev.atProgress)
      .slice()
      .sort((a, b) => b.atProgress - a.atProgress);
  }, [streamCatalog, progress]);

  if (!hydrated) {
    return (
      <div className="mx-auto flex max-w-6xl items-center justify-center px-4 py-28">
        <Loader2 className="h-6 w-6 animate-spin text-sky-400" />
      </div>
    );
  }

  if (!activeSession) {
    return (
      <div className="mx-auto max-w-xl px-4 py-24 text-center">
        <Card className="p-8">
          <Activity className="mx-auto h-8 w-8 text-sky-400" />
          <h1 className="mt-4 text-xl font-semibold text-slate-100">
            No active audit running
          </h1>
          <p className="mt-2 text-sm text-slate-400">
            Enter a GitHub repository URL on the home screen, or run the sample ShopFlow AI demo audit.
          </p>
          <div className="mt-6 flex flex-col justify-center gap-3 sm:flex-row">
            <Button
              onClick={() => {
                startAudit({ repoUrl: DEMO_REPO_URL, isDemo: true });
              }}
            >
              <Play className="h-4 w-4" />
              Run Demo Live Audit
            </Button>
            <Link href="/">
              <Button variant="outline" className="w-full sm:w-auto">
                Back to Upload
              </Button>
            </Link>
          </div>
        </Card>
      </div>
    );
  }

  const parsedRepo = parseGitHubRepoUrl(activeSession.repoUrl);
  const displayRepo = parsedRepo.valid
    ? `${parsedRepo.owner}/${parsedRepo.name}`
    : activeSession.repoUrl;

  const liveFindingsCount = visibleEvents.filter((e) => e.kind === "finding").length;
  const liveResolvedCount = visibleEvents.filter((e) => e.kind === "resolved").length;
  const vs = completedReport ? getVerdictStyles(completedReport.verdict) : null;

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6 sm:py-10">
      {/* Top Status Header */}
      <div className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-sky-500/30 bg-sky-500/10 px-2.5 py-0.5 text-[11px] font-medium text-sky-300">
              {allComplete ? (
                <CheckCircle2 className="h-3 w-3 text-emerald-400" />
              ) : (
                <span className="h-1.5 w-1.5 rounded-full bg-sky-400 animate-pulse-dot" />
              )}
              {allComplete ? "Audit Complete" : "4 Agents Running in Parallel"}
            </span>
            <Badge variant="secondary">Run #{activeSession.runNumber}</Badge>
            {activeSession.isVerificationRerun && (
              <Badge variant="default">
                <RefreshCw className="h-3 w-3" />
                Verification Re-run
              </Badge>
            )}
          </div>

          <h1 className="mt-3 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-2xl font-bold tracking-tight text-slate-50 sm:text-3xl">
            <GitBranch className="h-6 w-6 text-slate-400" />
            <span className="font-mono text-xl sm:text-2xl">{displayRepo}</span>
          </h1>

          {activeSession.appUrl && (
            <p className="mt-1.5 inline-flex items-center gap-1.5 font-mono text-xs text-slate-400">
              <Globe className="h-3.5 w-3.5 text-sky-400" />
              Live URL checks active: {activeSession.appUrl}
            </p>
          )}
        </div>

        <div className="flex items-center gap-5 rounded-xl border border-white/[0.08] bg-surface-1/80 px-4 py-3">
          <div>
            <p className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
              Overall Progress
            </p>
            <p className="font-mono text-xl font-bold tabular-nums text-slate-100">
              {overallProgress}%
            </p>
          </div>
          <div className="h-8 w-px bg-white/[0.08]" />
          <div>
            <p className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
              Elapsed
            </p>
            <p className="inline-flex items-center gap-1 font-mono text-base font-semibold tabular-nums text-slate-200">
              <Clock className="h-3.5 w-3.5 text-slate-500" />
              {elapsedSec.toFixed(1)}s
            </p>
          </div>
          <div className="h-8 w-px bg-white/[0.08]" />
          <div>
            <p className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
              {activeSession.isVerificationRerun ? "Fixed / Open" : "Findings"}
            </p>
            <p className="font-mono text-base font-semibold tabular-nums text-slate-100">
              {activeSession.isVerificationRerun ? (
                <span>
                  <span className="text-emerald-400">{liveResolvedCount}</span>
                  <span className="text-slate-600"> / </span>
                  <span className="text-amber-300">{liveFindingsCount}</span>
                </span>
              ) : (
                <span className={liveFindingsCount > 0 ? "text-rose-300" : "text-slate-300"}>
                  {liveFindingsCount}
                </span>
              )}
            </p>
          </div>
        </div>
      </div>

      {/* Verification Re-run Context Banner */}
      {activeSession.isVerificationRerun && (
        <div className="mt-5 flex items-start gap-3 rounded-xl border border-sky-500/25 bg-sky-500/[0.07] px-4 py-3 text-xs leading-relaxed text-sky-200">
          <Sparkles className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
          <p>
            <strong>Simulated Re-run Verification:</strong> Re-auditing repository after developer
            applied AEGIS&apos;s suggested fixes from the previous run
            {activeSession.previousScore !== undefined
              ? ` (previous score: ${activeSession.previousScore}/100).`
              : "."}{" "}
            AEGIS itself never modifies your code.
          </p>
        </div>
      )}

      {/* Completion Callout + Redirect Banner */}
      {completedReport && vs && (
        <Card className="mt-6 border-emerald-500/30 bg-emerald-950/20 p-5 animate-fade-in-up">
          <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-4">
              <div
                className={cn(
                  "flex h-14 w-14 shrink-0 items-center justify-center rounded-2xl border font-mono text-2xl font-bold tabular-nums",
                  vs.bg,
                  vs.border,
                  vs.text
                )}
              >
                {completedReport.trustScore}
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-base font-semibold text-slate-50">
                    Report Ready — {completedReport.verdict}
                  </h2>
                  {completedReport.previousScore !== undefined &&
                    completedReport.trustScore > completedReport.previousScore && (
                      <Badge variant="success">
                        +{completedReport.trustScore - completedReport.previousScore} pts improved
                      </Badge>
                    )}
                </div>
                <p className="mt-0.5 text-xs text-slate-400">
                  {autoRedirectPaused
                    ? "Auto-open paused. Click View Report when ready."
                    : `Opening full report in ${redirectCountdown.toFixed(1)}s…`}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2.5">
              <Button
                variant="outline"
                size="sm"
                onClick={() => setAutoRedirectPaused((p) => !p)}
              >
                {autoRedirectPaused ? (
                  <>
                    <Play className="h-3.5 w-3.5" />
                    Resume
                  </>
                ) : (
                  <>
                    <Pause className="h-3.5 w-3.5" />
                    Stay on Log
                  </>
                )}
              </Button>
              <Link href={`/report/${completedReport.id}`}>
                <Button size="sm">
                  View Report
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              </Link>
            </div>
          </div>
        </Card>
      )}

      {/* 4 Parallel Agents Grid */}
      <section className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {AGENTS.map((agent) => {
          const Icon = AGENT_ICONS[agent.id];
          const pct = Math.round(progress[agent.id]);
          const status = getAgentStatus(pct);
          const agentEvents = visibleEvents.filter((e) => e.agent === agent.id);
          const latestEvent = agentEvents[0];
          const findings = agentEvents.filter((e) => e.kind === "finding").length;
          const resolved = agentEvents.filter((e) => e.kind === "resolved").length;
          const filesDone = Math.max(
            1,
            Math.round((FILE_TARGETS[agent.id] * Math.min(100, pct)) / 100)
          );

          return (
            <div
              key={agent.id}
              className={cn(
                "aegis-card flex flex-col rounded-2xl border p-5 transition-all duration-300",
                status === "complete"
                  ? "border-emerald-500/25"
                  : agent.borderActiveClass
              )}
            >
              {/* Header */}
              <div className="flex items-start justify-between gap-2">
                <span
                  className={cn(
                    "inline-flex h-9 w-9 items-center justify-center rounded-xl border",
                    agent.badgeClass
                  )}
                >
                  <Icon className="h-[18px] w-[18px]" />
                </span>

                <span
                  className={cn(
                    "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium",
                    status === "complete"
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : status === "analysing"
                      ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
                      : "border-sky-500/30 bg-sky-500/10 text-sky-300"
                  )}
                >
                  {status === "complete" ? (
                    <CheckCircle2 className="h-3 w-3" />
                  ) : (
                    <span
                      className={cn(
                        "h-1.5 w-1.5 rounded-full animate-pulse-dot",
                        status === "analysing" ? "bg-amber-400" : "bg-sky-400"
                      )}
                    />
                  )}
                  {getStatusLabel(status)}
                </span>
              </div>

              <h2 className="mt-4 text-sm font-semibold text-slate-100">
                {agent.name}
              </h2>
              <p className="mt-1 text-[11.5px] leading-relaxed text-slate-400">
                {agent.tagline}
              </p>

              {/* Progress Bar */}
              <div className="mt-4 space-y-1.5">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-slate-400">
                    {filesDone}/{FILE_TARGETS[agent.id]}{" "}
                    {agent.id === "dependency" ? "manifests" : "files"}
                  </span>
                  <span className="font-mono font-semibold tabular-nums text-slate-200">
                    {pct}%
                  </span>
                </div>
                <Progress
                  value={pct}
                  active={status !== "complete"}
                  indicatorClassName={
                    status === "complete" ? "bg-emerald-400" : agent.barClass
                  }
                />
              </div>

              {/* Latest Streaming Note */}
              <div className="mt-4 flex-1 rounded-xl border border-white/[0.06] bg-surface-0/70 p-3">
                <p className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
                  {status === "complete" ? "Summary" : "Live Activity"}
                </p>
                <p className="mt-1 line-clamp-2 text-[11.5px] leading-relaxed text-slate-300">
                  {latestEvent
                    ? latestEvent.message
                    : "Initializing parallel AST & rule workers…"}
                </p>
              </div>

              {/* Compact Footer Counters */}
              <div className="mt-3 flex items-center justify-between text-[11px] font-mono text-slate-400">
                <span>
                  {findings} {findings === 1 ? "issue" : "issues"}
                </span>
                {resolved > 0 ? (
                  <span className="text-emerald-400">{resolved} fixed</span>
                ) : (
                  <span className="text-slate-500">
                    {agentEvents.filter((e) => e.kind === "suggestion").length} checks
                  </span>
                )}
              </div>
            </div>
          );
        })}
      </section>

      {/* Optional Deployed App URL Live Checks */}
      {activeSession.appUrl && (
        <section className="mt-5 rounded-2xl border border-white/[0.08] bg-surface-1/75 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
              <Globe className="h-4 w-4 text-sky-400" />
              Optional Live URL Checks
              <span className="font-mono font-normal text-slate-500">
                ({activeSession.appUrl})
              </span>
            </div>
            <Badge variant="secondary" className="text-[10px]">
              Simulated MVP probe
            </Badge>
          </div>
          <div className="mt-3 grid grid-cols-2 gap-2.5 lg:grid-cols-4">
            {[
              { name: "HTTPS Encryption", at: 20 },
              { name: "Security Headers", at: 45 },
              { name: "CORS Policy", at: 65 },
              { name: "Exposed Routes", at: 82 },
            ].map((chk) => {
              const done = overallProgress >= chk.at;
              return (
                <div
                  key={chk.name}
                  className="flex items-center justify-between rounded-lg border border-white/[0.06] bg-surface-0/60 px-3 py-2 text-xs"
                >
                  <span className="text-slate-300 truncate">{chk.name}</span>
                  {done ? (
                    <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  ) : (
                    <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-slate-500" />
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Live Streaming Feed */}
      <section className="mt-6">
        <Card className="overflow-hidden">
          <div className="flex items-center justify-between border-b border-white/[0.07] bg-white/[0.02] px-5 py-3.5">
            <div className="flex items-center gap-2.5">
              <Activity className="h-4 w-4 text-sky-400" />
              <h2 className="text-sm font-semibold text-slate-100">
                Live Agent Findings &amp; Suggestions Stream
              </h2>
            </div>
            <span className="font-mono text-xs text-slate-400">
              {visibleEvents.length} events
            </span>
          </div>

          <div className="max-h-[340px] divide-y divide-white/[0.05] overflow-y-auto">
            {visibleEvents.length === 0 ? (
              <div className="px-5 py-10 text-center text-xs text-slate-500">
                Connecting agents and queuing repository scan…
              </div>
            ) : (
              visibleEvents.map((ev) => {
                const agent = AGENT_MAP[ev.agent];
                const sevStyle = ev.severity ? getSeverityStyles(ev.severity) : null;
                return (
                  <div
                    key={ev.id}
                    className="flex flex-col gap-1.5 px-5 py-3 animate-fade-in-up sm:flex-row sm:items-center sm:justify-between sm:gap-4"
                  >
                    <div className="flex min-w-0 items-start gap-2.5 sm:items-center">
                      <span
                        className={cn(
                          "mt-1.5 h-2 w-2 shrink-0 rounded-full sm:mt-0",
                          ev.kind === "resolved"
                            ? "bg-emerald-400"
                            : ev.kind === "finding" && sevStyle
                            ? sevStyle.dot
                            : agent.dotClass
                        )}
                      />
                      <span
                        className={cn(
                          "shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-medium",
                          agent.badgeClass
                        )}
                      >
                        {agent.shortName}
                      </span>

                      {ev.kind === "finding" && sevStyle && (
                        <Badge variant={ev.severity} className="shrink-0 text-[10px] px-2 py-0">
                          {sevStyle.label}
                        </Badge>
                      )}
                      {ev.kind === "resolved" && (
                        <Badge variant="success" className="shrink-0 text-[10px] px-2 py-0">
                          Resolved
                        </Badge>
                      )}
                      {ev.kind === "suggestion" && (
                        <span className="shrink-0 rounded-full border border-white/[0.08] bg-white/[0.03] px-2 py-0 text-[10px] font-medium text-slate-400">
                          Note
                        </span>
                      )}

                      <span
                        className={cn(
                          "text-xs leading-snug",
                          ev.kind === "finding"
                            ? "font-medium text-slate-100"
                            : ev.kind === "resolved"
                            ? "text-emerald-200"
                            : "text-slate-400"
                        )}
                      >
                        {ev.message}
                      </span>
                    </div>

                    {ev.location && (
                      <span className="shrink-0 pl-4 font-mono text-[11px] text-slate-500 sm:pl-0">
                        {ev.location}
                      </span>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </Card>
      </section>
    </div>
  );
}
