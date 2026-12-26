"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  ArrowUpRight,
  GitBranch,
  History,
  Play,
  Plus,
  Trash2,
} from "lucide-react";
import { useAudit } from "@/components/audit-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { cn, formatRelativeTime, getVerdictStyles } from "@/lib/utils";

export default function HistoryPage() {
  const router = useRouter();
  const { reports, hydrated, deleteReport, clearHistory, loadDemoReport } = useAudit();

  const handleLoadDemo = () => {
    const demo = loadDemoReport();
    router.push(`/report/${demo.id}`);
  };

  return (
    <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-[0.16em] text-sky-400">
            <History className="h-3.5 w-3.5" />
            Local Browser History
          </span>
          <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-50 sm:text-3xl">
            Audit Reports
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Every scan creates a separate snapshot saved locally in your browser.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          {reports.length > 0 && (
            <Button variant="ghost" size="sm" onClick={clearHistory}>
              Clear history
            </Button>
          )}
          <Link href="/">
            <Button size="sm">
              <Plus className="h-4 w-4" />
              New Audit
            </Button>
          </Link>
        </div>
      </div>

      {!hydrated ? (
        <div className="mt-8 h-40 animate-pulse rounded-2xl border border-white/[0.06] bg-surface-1/60" />
      ) : reports.length === 0 ? (
        <Card className="mt-8 p-12 text-center">
          <History className="mx-auto h-8 w-8 text-slate-500" />
          <h2 className="mt-4 text-base font-semibold text-slate-100">
            No audit reports yet
          </h2>
          <p className="mx-auto mt-1.5 max-w-sm text-sm text-slate-400">
            Run an audit on any GitHub repository or open the pre-built vulnerable demo report.
          </p>
          <div className="mt-6 flex flex-col justify-center gap-3 sm:flex-row">
            <Link href="/">
              <Button>Run AEGIS Audit</Button>
            </Link>
            <Button variant="outline" onClick={handleLoadDemo}>
              <Play className="h-3.5 w-3.5 text-sky-400" />
              Try Demo Audit
            </Button>
          </div>
        </Card>
      ) : (
        <div className="mt-6 space-y-3">
          {reports.map((report) => {
            const critical = report.findings.filter((f) => f.severity === "critical").length;
            const medium = report.findings.filter((f) => f.severity === "medium").length;
            const vs = getVerdictStyles(report.verdict);
            const delta =
              report.previousScore !== undefined
                ? report.trustScore - report.previousScore
                : undefined;

            return (
              <Card
                key={report.id}
                className="flex flex-col gap-4 p-5 transition-colors hover:border-white/[0.14] sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="flex items-start gap-4 min-w-0">
                  <div
                    className={cn(
                      "flex h-14 w-14 shrink-0 flex-col items-center justify-center rounded-xl border font-mono",
                      vs.bg,
                      vs.border,
                      vs.text
                    )}
                  >
                    <span className="text-xl font-bold leading-none tabular-nums">
                      {report.trustScore}
                    </span>
                    <span className="mt-0.5 text-[9px] uppercase opacity-75">/100</span>
                  </div>

                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex items-center gap-1.5 font-mono text-sm font-semibold text-slate-100 truncate">
                        <GitBranch className="h-3.5 w-3.5 text-slate-500" />
                        {report.repoOwner}/{report.repoName}
                      </span>
                      <Badge variant="secondary">Run #{report.runNumber}</Badge>
                      {delta !== undefined && delta > 0 && (
                        <Badge variant="success">
                          <ArrowUpRight className="h-3 w-3" />+{delta} pts
                        </Badge>
                      )}
                    </div>

                    <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
                      <span className={cn("font-medium", vs.text)}>{report.verdict}</span>
                      <span>·</span>
                      <span className="text-rose-300/90">{critical} critical</span>
                      <span className="text-amber-300/90">{medium} medium</span>
                      <span className="text-emerald-300/90">
                        {report.passedChecks.length} passed
                      </span>
                      <span>·</span>
                      <span>{formatRelativeTime(report.createdAt)}</span>
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <Button
                    variant="ghost"
                    size="icon"
                    onClick={() => deleteReport(report.id)}
                    aria-label={`Delete report for ${report.repoName} run ${report.runNumber}`}
                    className="text-slate-500 hover:text-rose-300"
                  >
                    <Trash2 className="h-4 w-4" />
                  </Button>
                  <Link href={`/report/${report.id}`}>
                    <Button variant="outline" size="sm">
                      Open Report
                      <ArrowRight className="h-3.5 w-3.5" />
                    </Button>
                  </Link>
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
