"use client";

import * as React from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import {
  AlertOctagon,
  AlertTriangle,
  ArrowLeft,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  Code2,
  Download,
  ExternalLink,
  FileCode2,
  FileJson,
  FileText,
  GitBranch,
  Globe,
  Info,
  PackageSearch,
  Printer,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Workflow,
} from "lucide-react";
import { useAudit } from "@/components/audit-provider";
import { FindingCard } from "@/components/finding-card";
import { TrustScoreGauge } from "@/components/trust-score-gauge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { reportToMarkdown } from "@/lib/audit-engine";
import { AGENTS } from "@/lib/demo-data";
import type { AgentId, Severity } from "@/lib/types";
import { cn, formatRelativeTime, getSeverityStyles, getVerdictStyles } from "@/lib/utils";

const AGENT_ICONS: Record<AgentId, React.ComponentType<{ className?: string }>> = {
  security: ShieldCheck,
  functional: Workflow,
  quality: Code2,
  dependency: PackageSearch,
};

function triggerDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export default function ReportPage() {
  const params = useParams<{ id: string }>();
  const router = useRouter();
  const { getReportById, startAudit, hydrated } = useAudit();

  const report = params?.id ? getReportById(params.id) : undefined;

  const [severityFilter, setSeverityFilter] = React.useState<"all" | Severity>("all");
  const [agentFilter, setAgentFilter] = React.useState<"all" | AgentId>("all");
  const [query, setQuery] = React.useState("");
  const [expandedIds, setExpandedIds] = React.useState<Set<string>>(() => new Set());
  const [showPassed, setShowPassed] = React.useState(false);
  const [downloadMenuOpen, setDownloadMenuOpen] = React.useState(false);
  const menuRef = React.useRef<HTMLDivElement>(null);

  // Auto-expand the first critical finding so judges immediately inspect code evidence + suggested fix
  React.useEffect(() => {
    if (!report || report.findings.length === 0) return;
    const firstCritical =
      report.findings.find((f) => f.severity === "critical") ?? report.findings[0];
    setExpandedIds(new Set([firstCritical.id]));
  }, [report?.id]);

  // Close download menu on outside click
  React.useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setDownloadMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, []);

  if (!hydrated) {
    return (
      <div className="mx-auto max-w-6xl px-4 py-16">
        <div className="h-64 animate-pulse rounded-2xl border border-white/[0.06] bg-surface-1/60" />
      </div>
    );
  }

  if (!report) {
    return (
      <div className="mx-auto max-w-lg px-4 py-24 text-center">
        <Card className="p-8">
          <ShieldAlert className="mx-auto h-9 w-9 text-amber-400" />
          <h1 className="mt-4 text-xl font-semibold text-slate-100">
            Report not found
          </h1>
          <p className="mt-2 text-sm text-slate-400">
            Reports are stored locally in your browser. Start a new audit or load the demo report.
          </p>
          <div className="mt-6 flex justify-center gap-3">
            <Link href="/">
              <Button>Run New Audit</Button>
            </Link>
            <Link href="/report/demo-shopflow-run-1">
              <Button variant="outline">View Demo Report</Button>
            </Link>
          </div>
        </Card>
      </div>
    );
  }

  const criticalCount = report.findings.filter((f) => f.severity === "critical").length;
  const mediumCount = report.findings.filter((f) => f.severity === "medium").length;
  const lowCount = report.findings.filter((f) => f.severity === "low").length;
  const verdictStyles = getVerdictStyles(report.verdict);

  const filteredFindings = report.findings.filter((f) => {
    if (severityFilter !== "all" && f.severity !== severityFilter) return false;
    if (agentFilter !== "all" && f.agent !== agentFilter) return false;
    if (query.trim()) {
      const q = query.toLowerCase();
      return (
        f.title.toLowerCase().includes(q) ||
        f.file.toLowerCase().includes(q) ||
        f.owaspCategory.toLowerCase().includes(q) ||
        f.mitreId.toLowerCase().includes(q) ||
        f.whyRisky.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const handleRerun = () => {
    startAudit({
      repoUrl: report.repoUrl,
      appUrl: report.appUrl,
      isDemo: report.isDemo,
      parentReport: report,
    });
    router.push("/audit");
  };

  const toggleFinding = (id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const expandAll = () => setExpandedIds(new Set(filteredFindings.map((f) => f.id)));
  const collapseAll = () => setExpandedIds(new Set());

  const handlePrint = () => {
    setDownloadMenuOpen(false);
    window.print();
  };

  const handleDownloadMarkdown = () => {
    setDownloadMenuOpen(false);
    triggerDownload(
      `aegis-report-${report.repoName}-run-${report.runNumber}.md`,
      reportToMarkdown(report),
      "text/markdown;charset=utf-8"
    );
  };

  const handleDownloadJson = () => {
    setDownloadMenuOpen(false);
    triggerDownload(
      `aegis-report-${report.repoName}-run-${report.runNumber}.json`,
      JSON.stringify(report, null, 2),
      "application/json;charset=utf-8"
    );
  };

  const scoreDelta =
    report.previousScore !== undefined ? report.trustScore - report.previousScore : undefined;

  return (
    <div className="mx-auto max-w-6xl px-4 pb-20 pt-8 sm:px-6 sm:pt-10">
      {/* Report Top Header & Actions */}
      <div className="flex flex-col gap-5 border-b border-white/[0.08] pb-6 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Link
              href="/"
              className="no-print inline-flex items-center gap-1 text-slate-400 hover:text-slate-100"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              All Audits
            </Link>
            <span className="no-print text-slate-600">/</span>
            <Badge variant="secondary">Run #{report.runNumber}</Badge>
            {report.isDemo && (
              <Badge variant="default">Demo App · Simulated Audit</Badge>
            )}
            <span className="text-slate-500">
              {formatRelativeTime(report.createdAt)} · {report.durationSeconds.toFixed(1)}s
            </span>
          </div>

          <h1 className="mt-3 flex flex-wrap items-center gap-2.5 text-2xl font-bold tracking-tight text-slate-50 sm:text-3xl">
            <GitBranch className="h-6 w-6 text-sky-400" />
            <span className="font-mono text-xl sm:text-2xl">
              {report.repoOwner}/{report.repoName}
            </span>
          </h1>

          <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
            <a
              href={report.repoUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 font-mono hover:text-sky-300"
            >
              {report.repoUrl}
              <ExternalLink className="h-3 w-3" />
            </a>
            {report.appUrl && (
              <span className="inline-flex items-center gap-1 font-mono text-slate-400">
                <Globe className="h-3 w-3 text-sky-400" />
                {report.appUrl}
              </span>
            )}
          </div>
        </div>

        {/* Action Buttons */}
        <div className="no-print flex flex-wrap items-center gap-2.5">
          <div className="relative" ref={menuRef}>
            <Button
              variant="outline"
              onClick={() => setDownloadMenuOpen((v) => !v)}
              aria-expanded={downloadMenuOpen}
            >
              <Download className="h-4 w-4" />
              <span>Download Report</span>
              <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
            </Button>

            {downloadMenuOpen && (
              <div className="absolute right-0 z-30 mt-2 w-56 overflow-hidden rounded-xl border border-white/[0.12] bg-surface-2 p-1.5 shadow-2xl">
                <button
                  type="button"
                  onClick={handlePrint}
                  className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs font-medium text-slate-200 hover:bg-white/[0.06]"
                >
                  <Printer className="h-4 w-4 text-sky-400" />
                  Print / Save as PDF
                </button>
                <button
                  type="button"
                  onClick={handleDownloadMarkdown}
                  className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs font-medium text-slate-200 hover:bg-white/[0.06]"
                >
                  <FileText className="h-4 w-4 text-emerald-400" />
                  Download Markdown (.md)
                </button>
                <button
                  type="button"
                  onClick={handleDownloadJson}
                  className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs font-medium text-slate-200 hover:bg-white/[0.06]"
                >
                  <FileJson className="h-4 w-4 text-amber-400" />
                  Download Raw JSON (.json)
                </button>
              </div>
            )}
          </div>

          <Button onClick={handleRerun}>
            <RefreshCw className="h-4 w-4" />
            <span>
              {report.runNumber >= 3 ? "Re-run Audit" : "Re-run Audit"}
            </span>
          </Button>
        </div>
      </div>

      {/* Score Improvement Delta Banner (when re-run) */}
      {scoreDelta !== undefined && scoreDelta > 0 && (
        <div className="mt-6 flex flex-col gap-3 rounded-2xl border border-emerald-500/30 bg-emerald-500/[0.08] px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-300">
              <ArrowUpRight className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-emerald-200">
                Trust Score improved from {report.previousScore} to {report.trustScore} (+{scoreDelta} points)
              </h2>
              <p className="mt-0.5 text-xs text-emerald-200/75">
                {report.resolvedFindingsCount}{" "}
                {report.resolvedFindingsCount === 1 ? "issue" : "issues"} verified fixed since Run #1
                (simulated verification after developer applied AEGIS recommendations).
              </p>
            </div>
          </div>
          {report.parentReportId && (
            <Link
              href={`/report/${report.parentReportId}`}
              className="no-print shrink-0 text-xs font-medium text-emerald-300 underline-offset-4 hover:underline"
            >
              Compare with Run #{report.runNumber - 1}
            </Link>
          )}
        </div>
      )}

      {/* =================================================================== */}
      {/* LAYER A — SIMPLIFIED REPORT (NO TECH JARGON, FOR MANAGERS / ADMINS) */}
      {/* =================================================================== */}
      <section className="mt-8" aria-labelledby="simplified-report-heading">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <span className="text-[11px] font-semibold uppercase tracking-[0.16em] text-sky-400">
              Layer 1 · Executive View
            </span>
            <h2
              id="simplified-report-heading"
              className="mt-0.5 text-xl font-bold tracking-tight text-slate-50"
            >
              Simplified Report
            </h2>
          </div>
          <span className="text-xs text-slate-400">
            Plain-English summary for founders, admins &amp; reviewers
          </span>
        </div>

        {/* Main Executive Row: Gauge + KPI Summary Cards */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Trust Score Gauge Card */}
          <Card className="flex flex-col items-center justify-center p-6 sm:p-8 lg:col-span-5">
            <TrustScoreGauge
              score={report.trustScore}
              verdict={report.verdict}
              previousScore={report.previousScore}
            />
            <p className="mt-4 max-w-sm text-center text-sm leading-relaxed text-slate-300">
              {report.verdictHeadline}
            </p>
            {report.runNumber < 3 && (
              <p className="no-print mt-3 text-center text-[11px] text-slate-500">
                Tip: Click <strong className="text-slate-300">Re-run Audit</strong> to simulate
                verifying fixes and watch this score improve.
              </p>
            )}
          </Card>

          {/* Summary Cards + 4-Agent Breakdown */}
          <div className="flex flex-col gap-5 lg:col-span-7">
            {/* 3 Primary Summary Cards */}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <Card className="border-rose-500/20 p-5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-400">
                    Critical Issues
                  </span>
                  <AlertOctagon className="h-4 w-4 text-rose-400" />
                </div>
                <p className="mt-3 font-mono text-4xl font-bold tabular-nums text-rose-400">
                  {criticalCount}
                </p>
                <p className="mt-1.5 text-[11.5px] text-slate-500">
                  {criticalCount === 0
                    ? "No deployment blockers"
                    : "Fix before going live"}
                </p>
              </Card>

              <Card className="border-amber-500/20 p-5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-400">
                    Medium Issues
                  </span>
                  <AlertTriangle className="h-4 w-4 text-amber-400" />
                </div>
                <p className="mt-3 font-mono text-4xl font-bold tabular-nums text-amber-400">
                  {mediumCount}
                </p>
                <p className="mt-1.5 text-[11.5px] text-slate-500">
                  {mediumCount === 0
                    ? "All medium risks cleared"
                    : "Fix soon after launch"}
                </p>
              </Card>

              <Card className="border-emerald-500/20 p-5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-400">
                    Passed Checks
                  </span>
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                </div>
                <p className="mt-3 font-mono text-4xl font-bold tabular-nums text-emerald-400">
                  {report.passedChecks.length}
                </p>
                <p className="mt-1.5 text-[11.5px] text-slate-500">
                  {lowCount > 0
                    ? `+ ${lowCount} low-priority tips`
                    : "Clean health checks"}
                </p>
              </Card>
            </div>

            {/* 4-Agent Breakdown Mini-Bars */}
            <Card className="flex-1 p-5 sm:p-6">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-100">
                  Health by Review Area
                </h3>
                <span className="font-mono text-[11px] text-slate-500">Score / 100</span>
              </div>

              <div className="mt-4 space-y-3.5">
                {AGENTS.map((agent) => {
                  const Icon = AGENT_ICONS[agent.id];
                  const stats = report.agentSummaries[agent.id];
                  const issueTotal = stats.critical + stats.medium + stats.low;
                  const barColor =
                    stats.score >= 80
                      ? "bg-emerald-400"
                      : stats.score >= 50
                      ? "bg-amber-400"
                      : "bg-rose-400";

                  return (
                    <div key={agent.id} className="space-y-1.5">
                      <div className="flex items-center justify-between text-xs">
                        <span className="inline-flex items-center gap-2 font-medium text-slate-200">
                          <Icon className="h-3.5 w-3.5 text-slate-400" />
                          {agent.name}
                        </span>
                        <div className="flex items-center gap-3">
                          <span className="text-[11px] text-slate-500">
                            {issueTotal === 0
                              ? "Clean"
                              : `${issueTotal} ${issueTotal === 1 ? "issue" : "issues"}`}
                          </span>
                          <span className="w-8 text-right font-mono font-semibold tabular-nums text-slate-100">
                            {stats.score}
                          </span>
                        </div>
                      </div>
                      <div className="h-2 w-full overflow-hidden rounded-full bg-white/[0.06]">
                        <div
                          className={cn("h-full rounded-full transition-all duration-700", barColor)}
                          style={{ width: `${stats.score}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </Card>
          </div>
        </div>

        {/* Business Risks in Simple English */}
        <Card className="mt-5 p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-base font-semibold text-slate-100">
              What this means for your business
            </h3>
            <span
              className={cn(
                "rounded-full border px-2.5 py-0.5 text-[11px] font-medium",
                verdictStyles.bg,
                verdictStyles.border,
                verdictStyles.text
              )}
            >
              Plain English · Zero Jargon
            </span>
          </div>

          {report.executiveRisks.length === 0 ? (
            <div className="mt-4 flex items-center gap-3 rounded-xl border border-emerald-500/20 bg-emerald-500/[0.06] p-4 text-sm text-emerald-200">
              <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-400" />
              No major business risks were detected. Your application meets baseline launch standards.
            </div>
          ) : (
            <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
              {report.executiveRisks.map((risk) => {
                const sev = getSeverityStyles(risk.severity);
                return (
                  <div
                    key={risk.id}
                    className={cn(
                      "rounded-xl border border-white/[0.07] border-l-[3px] bg-surface-0/55 p-4",
                      sev.borderLeft
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <h4 className="text-sm font-semibold text-slate-100">
                        {risk.title}
                      </h4>
                      <Badge variant={risk.severity} className="shrink-0">
                        {sev.label}
                      </Badge>
                    </div>
                    <p className="mt-1.5 text-[13px] leading-relaxed text-slate-400">
                      {risk.description}
                    </p>
                  </div>
                );
              })}
            </div>
          )}
        </Card>

        {/* Optional Live URL Check Results */}
        {report.liveUrlChecks && (
          <Card className="mt-5 p-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="inline-flex items-center gap-2 text-base font-semibold text-slate-100">
                <Globe className="h-4 w-4 text-sky-400" />
                Live App URL Checks
              </h3>
              <Badge variant="secondary" className="font-mono text-[10px]">
                {report.appUrl} · Simulated check
              </Badge>
            </div>
            <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {report.liveUrlChecks.map((check) => (
                <div
                  key={check.id}
                  className="rounded-xl border border-white/[0.07] bg-surface-0/60 p-3.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-200">
                      {check.name}
                    </span>
                    <Badge
                      variant={
                        check.status === "pass"
                          ? "success"
                          : check.status === "warn"
                          ? "medium"
                          : "critical"
                      }
                      className="text-[10px] px-2 py-0"
                    >
                      {check.status === "pass"
                        ? "Pass"
                        : check.status === "warn"
                        ? "Warn"
                        : "Fail"}
                    </Badge>
                  </div>
                  <p className="mt-1.5 text-[11.5px] leading-relaxed text-slate-400">
                    {check.detail}
                  </p>
                </div>
              ))}
            </div>
          </Card>
        )}
      </section>

      {/* Section Divider */}
      <div className="my-12 flex items-center gap-4">
        <div className="h-px flex-1 bg-white/[0.08]" />
        <span className="inline-flex items-center gap-2 rounded-full border border-white/[0.1] bg-surface-1 px-4 py-1 text-[11px] font-medium uppercase tracking-widest text-slate-400">
          <FileCode2 className="h-3.5 w-3.5 text-sky-400" />
          Technical Deep Dive Below
        </span>
        <div className="h-px flex-1 bg-white/[0.08]" />
      </div>

      {/* =================================================================== */}
      {/* LAYER B — DEVELOPER REPORT (TECHNICAL, EVIDENCE & COPYABLE FIXES)   */}
      {/* =================================================================== */}
      <section aria-labelledby="developer-report-heading">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <span className="text-[11px] font-semibold uppercase tracking-[0.16em] text-sky-400">
              Layer 2 · Engineering View
            </span>
            <h2
              id="developer-report-heading"
              className="mt-0.5 text-xl font-bold tracking-tight text-slate-50"
            >
              Developer Report
            </h2>
          </div>

          <div className="no-print flex items-center gap-2">
            <Button variant="ghost" size="sm" onClick={expandAll}>
              Expand all
            </Button>
            <Button variant="ghost" size="sm" onClick={collapseAll}>
              Collapse all
            </Button>
          </div>
        </div>

        {/* Review-Only Assurance Banner */}
        <div className="mt-4 flex items-start gap-3 rounded-xl border border-sky-500/20 bg-sky-500/[0.06] px-4 py-3 text-xs leading-relaxed text-slate-300">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
          <p>
            <strong className="text-slate-100">Review &amp; Suggest Only:</strong> AEGIS does{" "}
            <strong className="text-slate-100">not</strong> auto-correct or edit your codebase.
            Inspect the evidence, apply the suggested snippets manually, and run{" "}
            <strong className="text-sky-300">Re-run Audit</strong> to verify your updated Trust Score.
          </p>
        </div>

        {/* Filter Bar */}
        <div className="no-print mt-5 flex flex-col gap-3 rounded-2xl border border-white/[0.07] bg-surface-1/75 p-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-1.5">
            {(["all", "critical", "medium", "low"] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={cn(
                  "rounded-lg border px-3 py-1.5 text-xs font-medium capitalize transition-colors",
                  severityFilter === sev
                    ? "border-sky-400/40 bg-sky-500/15 text-sky-200"
                    : "border-white/[0.08] bg-white/[0.02] text-slate-400 hover:bg-white/[0.05] hover:text-slate-200"
                )}
              >
                {sev === "all"
                  ? `All (${report.findings.length})`
                  : `${sev} (${report.findings.filter((f) => f.severity === sev).length})`}
              </button>
            ))}

            <span className="mx-1 hidden h-4 w-px bg-white/[0.1] sm:inline-block" />

            <select
              value={agentFilter}
              onChange={(e) => setAgentFilter(e.target.value as "all" | AgentId)}
              aria-label="Filter by agent"
              className="h-8 rounded-lg border border-white/[0.1] bg-surface-0 px-2.5 text-xs text-slate-200 focus:border-sky-400/60 focus:outline-none"
            >
              <option value="all">All 4 Agents</option>
              {AGENTS.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </select>
          </div>

          <div className="relative w-full lg:w-64">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search file, OWASP, MITRE…"
              className="h-8 pl-8 text-xs bg-surface-0/80"
            />
          </div>
        </div>

        {/* Desktop Column Headers */}
        <div className="mt-4 hidden grid-cols-[110px_minmax(0,1fr)_145px_190px_32px] gap-4 px-5 pb-2 text-[10.5px] font-semibold uppercase tracking-wider text-slate-500 lg:grid">
          <span>Severity</span>
          <span>Finding &amp; File Location</span>
          <span>Agent</span>
          <span>OWASP / MITRE</span>
          <span />
        </div>

        {/* Findings List */}
        <div className="mt-2 space-y-3">
          {filteredFindings.length === 0 ? (
            <Card className="p-8 text-center text-sm text-slate-400">
              No findings match your current filters.
            </Card>
          ) : (
            filteredFindings.map((finding) => (
              <FindingCard
                key={finding.id}
                finding={finding}
                expanded={expandedIds.has(finding.id)}
                onToggle={() => toggleFinding(finding.id)}
              />
            ))
          )}
        </div>

        {/* Resolved Issues (when re-run) */}
        {report.resolvedFindingTitles.length > 0 && (
          <Card className="mt-8 border-emerald-500/20 bg-emerald-950/10 p-5">
            <h3 className="inline-flex items-center gap-2 text-sm font-semibold text-emerald-300">
              <Sparkles className="h-4 w-4" />
              Verified Fixed Since Initial Audit ({report.resolvedFindingTitles.length})
            </h3>
            <ul className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
              {report.resolvedFindingTitles.map((title) => (
                <li
                  key={title}
                  className="flex items-start gap-2 text-xs text-emerald-100/80"
                >
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  <span className="line-through decoration-emerald-500/40">{title}</span>
                </li>
              ))}
            </ul>
          </Card>
        )}

        {/* Passed Checks Collapsible Card */}
        <Card className="mt-6 overflow-hidden">
          <button
            type="button"
            onClick={() => setShowPassed((p) => !p)}
            aria-expanded={showPassed}
            className="flex w-full items-center justify-between px-5 py-4 text-left hover:bg-white/[0.02]"
          >
            <div className="flex items-center gap-2.5">
              <CheckCircle2 className="h-[18px] w-[18px] text-emerald-400" />
              <span className="text-sm font-semibold text-slate-100">
                Passed Checks ({report.passedChecks.length})
              </span>
              <span className="hidden text-xs text-slate-500 sm:inline">
                Automated guardrails verified across all 4 agents
              </span>
            </div>
            <ChevronDown
              className={cn(
                "no-print h-4 w-4 text-slate-400 transition-transform duration-200",
                showPassed && "rotate-180"
              )}
            />
          </button>

          <div
            className={cn(
              "border-t border-white/[0.06] bg-surface-0/40 p-5 print-expand",
              showPassed ? "block" : "hidden"
            )}
          >
            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
              {report.passedChecks.map((check) => (
                <div
                  key={check.id}
                  className="flex items-start gap-2.5 rounded-lg border border-white/[0.05] bg-white/[0.015] p-3"
                >
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  <div>
                    <p className="text-xs font-medium text-slate-200">{check.label}</p>
                    <p className="mt-0.5 text-[11px] text-slate-500">{check.plainSummary}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </Card>
      </section>
    </div>
  );
}
