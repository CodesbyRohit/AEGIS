"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertCircle,
  ArrowRight,
  Code2,
  GitBranch,
  Globe,
  History,
  PackageSearch,
  Play,
  ShieldCheck,
  Workflow,
} from "lucide-react";
import { useAudit } from "@/components/audit-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { AGENTS, DEMO_REPO_URL } from "@/lib/demo-data";
import {
  cn,
  formatRelativeTime,
  getVerdictStyles,
  parseGitHubRepoUrl,
  validateOptionalAppUrl,
} from "@/lib/utils";

const AGENT_ICONS = {
  security: ShieldCheck,
  functional: Workflow,
  quality: Code2,
  dependency: PackageSearch,
};

export default function LandingPage() {
  const router = useRouter();
  const { startAudit, loadDemoReport, reports, hydrated } = useAudit();

  const [repoUrl, setRepoUrl] = React.useState("");
  const [appUrl, setAppUrl] = React.useState("");
  const [repoError, setRepoError] = React.useState<string | null>(null);
  const [appError, setAppError] = React.useState<string | null>(null);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const repoCheck = parseGitHubRepoUrl(repoUrl);
    const appCheck = validateOptionalAppUrl(appUrl);

    setRepoError(repoCheck.valid ? null : repoCheck.error ?? "Invalid repository URL.");
    setAppError(appCheck.valid ? null : appCheck.error ?? "Invalid app URL.");

    if (!repoCheck.valid || !appCheck.valid) return;

    startAudit({
      repoUrl: repoCheck.normalizedUrl,
      appUrl: appCheck.normalizedUrl,
      isDemo: repoCheck.normalizedUrl.toLowerCase() === DEMO_REPO_URL.toLowerCase(),
    });
    router.push("/audit");
  };

  const handleTryDemo = () => {
    const demoReport = loadDemoReport();
    router.push(`/report/${demoReport.id}`);
  };

  return (
    <div className="relative overflow-x-clip">
      {/* Subtle hero grid & atmospheric light */}
      <div className="aegis-hero-grid pointer-events-none absolute inset-x-0 top-0 h-[540px]" />
      <div className="pointer-events-none absolute left-1/2 top-[-180px] h-[420px] w-[780px] -translate-x-1/2 rounded-full bg-sky-500/[0.09] blur-[110px]" />

      <div className="relative mx-auto max-w-6xl px-4 pb-20 pt-14 sm:px-6 sm:pt-20">
        {/* Hero */}
        <div className="mx-auto max-w-3xl text-center">
          <div className="mb-6 inline-flex items-center gap-2 rounded-full border border-sky-400/20 bg-sky-500/[0.08] px-3.5 py-1 text-xs font-medium text-sky-300">
            <span className="h-1.5 w-1.5 rounded-full bg-sky-400 animate-pulse-dot" />
            Pre-deployment assurance for AI-generated apps
          </div>

          <h1 className="text-balance text-3xl font-bold tracking-tight text-slate-50 sm:text-5xl sm:leading-[1.12]">
            AEGIS{" "}
            <span className="text-slate-500 font-normal">—</span>{" "}
            <span className="bg-gradient-to-b from-slate-50 to-slate-300 bg-clip-text text-transparent">
              Trust your vibe code before you deploy it
            </span>
          </h1>

          <p className="mx-auto mt-5 max-w-xl text-balance text-[15px] leading-relaxed text-slate-400 sm:text-base">
            Paste your GitHub repository. Four specialized AI agents automatically audit security,
            user flows, code quality, and packages in parallel—then deliver one clear go/no-go report.
          </p>
        </div>

        {/* Focal Single-Screen Upload Card */}
        <div className="mx-auto mt-10 max-w-2xl">
          <Card className="p-5 sm:p-8 border-white/[0.11] shadow-[0_24px_80px_-24px_rgba(0,0,0,0.85)]">
            <form onSubmit={handleSubmit} noValidate className="space-y-5">
              {/* Primary Required GitHub Repo Input */}
              <div className="space-y-2">
                <label
                  htmlFor="repo-url"
                  className="flex items-center justify-between text-sm font-medium text-slate-200"
                >
                  <span className="inline-flex items-center gap-2">
                    <GitBranch className="h-4 w-4 text-sky-400" />
                    GitHub Repository URL
                  </span>
                  <span className="text-[11px] font-medium text-sky-400">Required</span>
                </label>

                <Input
                  id="repo-url"
                  type="url"
                  value={repoUrl}
                  onChange={(e) => {
                    setRepoUrl(e.target.value);
                    if (repoError) setRepoError(null);
                  }}
                  placeholder="https://github.com/acme-commerce/shopflow-ai"
                  aria-invalid={Boolean(repoError)}
                  className={cn(
                    "font-mono text-[13px]",
                    repoError && "border-rose-500/60 focus-visible:border-rose-400 focus-visible:ring-rose-500/20"
                  )}
                />

                {repoError ? (
                  <p className="flex items-center gap-1.5 text-xs text-rose-400">
                    <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                    {repoError}
                  </p>
                ) : (
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
                    <span>Works with any public or sample GitHub repository link.</span>
                    <button
                      type="button"
                      onClick={() => {
                        setRepoUrl(DEMO_REPO_URL);
                        setRepoError(null);
                      }}
                      className="text-sky-400/90 hover:text-sky-300 underline-offset-4 hover:underline"
                    >
                      Use sample repo
                    </button>
                  </div>
                )}
              </div>

              {/* Optional Deployed URL */}
              <div className="space-y-2 rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
                <label
                  htmlFor="app-url"
                  className="flex items-center justify-between text-xs font-medium text-slate-300"
                >
                  <span className="inline-flex items-center gap-2">
                    <Globe className="h-3.5 w-3.5 text-slate-400" />
                    Deployed App URL
                  </span>
                  <Badge variant="secondary" className="text-[10px]">
                    Optional
                  </Badge>
                </label>

                <Input
                  id="app-url"
                  type="url"
                  value={appUrl}
                  onChange={(e) => {
                    setAppUrl(e.target.value);
                    if (appError) setAppError(null);
                  }}
                  placeholder="https://shopflow-ai.vercel.app"
                  aria-invalid={Boolean(appError)}
                  className={cn(
                    "h-10 font-mono text-xs bg-surface-0/60",
                    appError && "border-rose-500/60 focus-visible:border-rose-400 focus-visible:ring-rose-500/20"
                  )}
                />

                {appError ? (
                  <p className="flex items-center gap-1.5 text-xs text-rose-400">
                    <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                    {appError}
                  </p>
                ) : (
                  <p className="text-[11px] text-slate-500">
                    Adds basic live checks for HTTPS, security headers (CSP / HSTS), CORS, and exposed routes.
                  </p>
                )}
              </div>

              {/* Actions */}
              <div className="flex flex-col gap-3 pt-1 sm:flex-row">
                <Button type="submit" size="lg" className="flex-1">
                  <span>Run AEGIS Audit</span>
                  <ArrowRight className="h-4 w-4" />
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="lg"
                  onClick={handleTryDemo}
                  className="sm:w-auto"
                >
                  <Play className="h-3.5 w-3.5 text-sky-400" />
                  <span>Try Demo Audit</span>
                </Button>
              </div>
            </form>
          </Card>

          <p className="mt-4 text-center text-xs text-slate-500">
            No login required · Read-only recommendations (never edits your code) · Instant demo mode
          </p>
        </div>

        {/* 4 Autonomous Agents Overview Strip */}
        <section className="mt-16">
          <div className="mb-5 flex flex-col items-center justify-between gap-1 text-center sm:flex-row sm:text-left">
            <h2 className="text-xs font-semibold uppercase tracking-[0.16em] text-slate-400">
              Four autonomous agents run in parallel
            </h2>
            <span className="text-xs text-slate-500">
              One click · Simplified + Developer report
            </span>
          </div>

          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
            {AGENTS.map((agent) => {
              const Icon = AGENT_ICONS[agent.id];
              return (
                <div
                  key={agent.id}
                  className="rounded-xl border border-white/[0.07] bg-surface-1/75 p-4 transition-colors hover:border-white/[0.12]"
                >
                  <div className="flex items-center gap-2.5">
                    <span
                      className={cn(
                        "inline-flex h-8 w-8 items-center justify-center rounded-lg border",
                        agent.badgeClass
                      )}
                    >
                      <Icon className="h-4 w-4" />
                    </span>
                    <h3 className="text-sm font-semibold text-slate-100">
                      {agent.name}
                    </h3>
                  </div>
                  <p className="mt-3 text-xs leading-relaxed text-slate-400">
                    {agent.tagline}
                  </p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Recent Audits strip (shown only when local history exists) */}
        {hydrated && reports.length > 0 && (
          <section className="mt-14">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.16em] text-slate-400">
                <History className="h-3.5 w-3.5" />
                Recent Local Audits
              </h2>
              <Link
                href="/history"
                className="text-xs font-medium text-sky-400 hover:text-sky-300"
              >
                View all ({reports.length})
              </Link>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
              {reports.slice(0, 3).map((r) => {
                const vs = getVerdictStyles(r.verdict);
                return (
                  <Link
                    key={r.id}
                    href={`/report/${r.id}`}
                    className="group flex items-center justify-between rounded-xl border border-white/[0.07] bg-surface-1/80 px-4 py-3 transition-colors hover:border-white/[0.15] hover:bg-surface-2/80"
                  >
                    <div className="min-w-0">
                      <p className="truncate font-mono text-xs font-medium text-slate-200 group-hover:text-white">
                        {r.repoOwner}/{r.repoName}
                      </p>
                      <p className="mt-0.5 text-[11px] text-slate-500">
                        Run #{r.runNumber} · {formatRelativeTime(r.createdAt)}
                      </p>
                    </div>
                    <div className="ml-3 flex items-center gap-2 shrink-0">
                      <span
                        className={cn(
                          "rounded-full border px-2.5 py-0.5 font-mono text-xs font-semibold tabular-nums",
                          vs.bg,
                          vs.border,
                          vs.text
                        )}
                      >
                        {r.trustScore}
                      </span>
                      <ArrowRight className="h-3.5 w-3.5 text-slate-500 transition-transform group-hover:translate-x-0.5 group-hover:text-slate-300" />
                    </div>
                  </Link>
                );
              })}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
