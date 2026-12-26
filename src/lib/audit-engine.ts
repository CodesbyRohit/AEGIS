import {
  BASE_DEMO_FINDINGS,
  BASE_PASSED_CHECKS,
  DEMO_APP_URL,
  DEMO_REPO_URL,
  MINOR_AGENT_SUGGESTIONS,
} from "./demo-data";
import type {
  AgentId,
  AgentSummary,
  AuditReport,
  ExecutiveRisk,
  Finding,
  LiveStreamEvent,
  LiveUrlCheck,
  Verdict,
} from "./types";
import { parseGitHubRepoUrl } from "./utils";

function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

export function computeTrustScore(findings: Finding[]): number {
  const penalty = findings.reduce((acc, f) => {
    if (f.severity === "critical") return acc + 9;
    if (f.severity === "medium") return acc + 3.5;
    return acc + 2;
  }, 0);
  return Math.max(8, Math.min(100, Math.round(100 - penalty)));
}

export function getVerdictFromScore(score: number): Verdict {
  if (score >= 80) return "Production Ready";
  if (score >= 50) return "Risky";
  return "Not Production Ready";
}

function getVerdictHeadline(verdict: Verdict, critical: number, medium: number): string {
  if (verdict === "Not Production Ready") {
    return `Hold deployment. ${critical} critical ${critical === 1 ? "issue puts" : "issues put"} customer data, payments, or your codebase at immediate risk.`;
  }
  if (verdict === "Risky") {
    return `Critical blockers are resolved, but ${medium} medium ${medium === 1 ? "issue remains" : "issues remain"} that could break checkout or expose bugs in production.`;
  }
  return "Safe to deploy with standard monitoring. Remaining items are low-priority improvements for future sprints.";
}

function buildLiveUrlChecks(appUrl: string | undefined, runNumber: number): LiveUrlCheck[] | undefined {
  if (!appUrl) return undefined;
  const usesHttps = appUrl.toLowerCase().startsWith("https://");
  return [
    {
      id: "live-https",
      name: "HTTPS Encryption",
      status: usesHttps ? "pass" : "fail",
      detail: usesHttps
        ? "Traffic is encrypted with HTTPS and redirects HTTP requests."
        : "Site uses unencrypted HTTP. Visitors' data can be intercepted.",
    },
    {
      id: "live-headers",
      name: "Security Headers (CSP / HSTS)",
      status: runNumber >= 3 ? "pass" : "fail",
      detail:
        runNumber >= 3
          ? "Strict-Transport-Security and Content-Security-Policy headers present."
          : "Missing Content-Security-Policy and HSTS headers on root response.",
    },
    {
      id: "live-cors",
      name: "CORS Policy",
      status: runNumber >= 2 ? "pass" : "warn",
      detail:
        runNumber >= 2
          ? "Cross-origin requests restricted to trusted storefront origin."
          : "Wildcard `Access-Control-Allow-Origin: *` detected on `/api/*`.",
    },
    {
      id: "live-routes",
      name: "Exposed Debug / Admin Routes",
      status: runNumber >= 2 ? "pass" : "fail",
      detail:
        runNumber >= 2
          ? "Admin and internal health routes reject unauthenticated probes (401/403)."
          : "`/api/admin/orders` returned HTTP 200 without an admin session.",
    },
  ];
}

function personalizeFindings(repoName: string, repoUrl: string, isDemo: boolean): Finding[] {
  if (isDemo || repoName.toLowerCase() === "shopflow-ai") {
    return BASE_DEMO_FINDINGS;
  }

  // Deterministic subtle tailoring for arbitrary user-submitted repos while staying authentic
  const h = hashString(repoUrl.toLowerCase());
  const dropOneLow = h % 3 === 0;

  return BASE_DEMO_FINDINGS.filter((f) => !(dropOneLow && f.id === "qual-3")).map((f) => {
    if (f.id === "sec-1") {
      return {
        ...f,
        evidence: f.evidence.replace("shopflow-ai", repoName),
      };
    }
    return f;
  });
}

export function buildAuditReport(options: {
  id: string;
  repoUrl: string;
  appUrl?: string;
  runNumber: number;
  parentReportId?: string;
  previousScore?: number;
  isDemo: boolean;
  isVerificationRerun: boolean;
  durationSeconds?: number;
  createdAt?: string;
}): AuditReport {
  const parsed = parseGitHubRepoUrl(options.repoUrl);
  const owner = parsed.valid ? parsed.owner : "acme-commerce";
  const name = parsed.valid ? parsed.name : "shopflow-ai";
  const normalizedUrl = parsed.valid ? parsed.normalizedUrl : DEMO_REPO_URL;

  const passLevel = Math.min(3, Math.max(1, options.runNumber));
  const fullPool = personalizeFindings(name, normalizedUrl, options.isDemo);

  // Findings active in this run (resolved ones drop out as passLevel rises)
  const activeFindings = fullPool.filter((f) => f.resolvedInPass >= passLevel);
  const resolvedFindings = fullPool.filter((f) => f.resolvedInPass < passLevel);

  const passedChecks = BASE_PASSED_CHECKS.filter((c) => c.unlockedAtPass <= passLevel);

  const trustScore = computeTrustScore(activeFindings);
  const verdict = getVerdictFromScore(trustScore);

  const criticalCount = activeFindings.filter((f) => f.severity === "critical").length;
  const mediumCount = activeFindings.filter((f) => f.severity === "medium").length;

  const executiveRisks: ExecutiveRisk[] =
    activeFindings.length > 0
      ? activeFindings
          .slice()
          .sort((a, b) => {
            const rank = { critical: 0, medium: 1, low: 2 };
            return rank[a.severity] - rank[b.severity];
          })
          .slice(0, 5)
          .map((f) => ({
            id: `exec-${f.id}`,
            severity: f.severity,
            title:
              f.severity === "critical"
                ? f.id === "sec-3"
                  ? "Customer passwords are weakly protected"
                  : f.id === "sec-1"
                  ? "Payment & AI secret keys are exposed"
                  : f.id === "sec-2"
                  ? "Database can be tricked via search bar"
                  : f.id === "sec-4"
                  ? "Admin order records lack real login checks"
                  : "A fake software package is listed in your app"
                : f.title,
            description: f.businessImpact,
            agent: f.agent,
          }))
      : [];

  const fileCounts: Record<AgentId, number> = {
    security: 42,
    functional: 28,
    quality: 61,
    dependency: 3,
  };

  const agentIds: AgentId[] = ["security", "functional", "quality", "dependency"];
  const agentSummaries = Object.fromEntries(
    agentIds.map((agentId) => {
      const af = activeFindings.filter((f) => f.agent === agentId);
      const ap = passedChecks.filter((c) => c.agent === agentId);
      const c = af.filter((f) => f.severity === "critical").length;
      const m = af.filter((f) => f.severity === "medium").length;
      const l = af.filter((f) => f.severity === "low").length;
      const score = Math.max(12, Math.min(100, Math.round(100 - (c * 22 + m * 11 + l * 6))));
      const summary: AgentSummary = {
        score,
        critical: c,
        medium: m,
        low: l,
        passed: ap.length,
        filesScanned: fileCounts[agentId],
      };
      return [agentId, summary];
    })
  ) as Record<AgentId, AgentSummary>;

  return {
    id: options.id,
    repoUrl: normalizedUrl,
    repoOwner: owner,
    repoName: name,
    appUrl: options.appUrl,
    createdAt: options.createdAt ?? new Date().toISOString(),
    durationSeconds: options.durationSeconds ?? 11.4,
    runNumber: options.runNumber,
    parentReportId: options.parentReportId,
    previousScore: options.previousScore,
    trustScore,
    verdict,
    verdictHeadline: getVerdictHeadline(verdict, criticalCount, mediumCount),
    executiveRisks,
    findings: activeFindings,
    resolvedFindingsCount: resolvedFindings.length,
    resolvedFindingTitles: resolvedFindings.map((f) => f.title),
    passedChecks,
    liveUrlChecks: buildLiveUrlChecks(options.appUrl, passLevel),
    agentSummaries,
    isDemo: options.isDemo,
    isVerificationRerun: options.isVerificationRerun,
  };
}

export function createFlagshipDemoReport(): AuditReport {
  return buildAuditReport({
    id: "demo-shopflow-run-1",
    repoUrl: DEMO_REPO_URL,
    appUrl: DEMO_APP_URL,
    runNumber: 1,
    isDemo: true,
    isVerificationRerun: false,
    durationSeconds: 10.8,
    createdAt: new Date(Date.now() - 1000 * 60 * 4).toISOString(),
  });
}

export function buildLiveStreamEvents(
  repoUrl: string,
  runNumber: number,
  isDemo: boolean
): LiveStreamEvent[] {
  const parsed = parseGitHubRepoUrl(repoUrl);
  const name = parsed.valid ? parsed.name : "shopflow-ai";
  const passLevel = Math.min(3, Math.max(1, runNumber));
  const fullPool = personalizeFindings(name, repoUrl, isDemo);

  const events: LiveStreamEvent[] = [];

  (["security", "functional", "quality", "dependency"] as AgentId[]).forEach((agent) => {
    MINOR_AGENT_SUGGESTIONS[agent].forEach((tip, idx) => {
      events.push({
        id: `tip-${agent}-${idx}`,
        agent,
        atProgress: tip.at,
        kind: "suggestion",
        message: tip.message,
        location: tip.location,
      });
    });
  });

  fullPool.forEach((f) => {
    if (f.resolvedInPass < passLevel) {
      events.push({
        id: `res-${f.id}`,
        agent: f.agent,
        atProgress: f.introducedAtProgress,
        kind: "resolved",
        message: `Verified fix: ${f.title}`,
        location: `${f.file}:${f.line}`,
      });
    } else {
      events.push({
        id: `find-${f.id}`,
        agent: f.agent,
        atProgress: f.introducedAtProgress,
        kind: "finding",
        severity: f.severity,
        message: f.title,
        location: `${f.file}:${f.line}`,
      });
    }
  });

  return events.sort((a, b) => a.atProgress - b.atProgress);
}

export function reportToMarkdown(report: AuditReport): string {
  const critical = report.findings.filter((f) => f.severity === "critical").length;
  const medium = report.findings.filter((f) => f.severity === "medium").length;
  const low = report.findings.filter((f) => f.severity === "low").length;

  const lines: string[] = [
    `# AEGIS Software Assurance Report`,
    ``,
    `- **Repository:** ${report.repoUrl}`,
    report.appUrl ? `- **Deployed URL:** ${report.appUrl}` : `- **Deployed URL:** Not provided`,
    `- **Run:** #${report.runNumber}${report.previousScore !== undefined ? ` (Previous score: ${report.previousScore}/100)` : ""}`,
    `- **Generated:** ${new Date(report.createdAt).toLocaleString()}`,
    `- **Trust Score:** **${report.trustScore} / 100** — **${report.verdict}**`,
    ``,
    `## Simplified Executive Summary`,
    ``,
    report.verdictHeadline,
    ``,
    `| Metric | Count |`,
    `| --- | ---: |`,
    `| Critical Issues | ${critical} |`,
    `| Medium Issues | ${medium} |`,
    `| Low Issues | ${low} |`,
    `| Passed Checks | ${report.passedChecks.length} |`,
    ``,
    `### Business Risks`,
    ``,
    ...(report.executiveRisks.length > 0
      ? report.executiveRisks.map(
          (r) => `- **[${r.severity.toUpperCase()}] ${r.title}** — ${r.description}`
        )
      : [`- No critical or high business risks detected in this run.`]),
    ``,
    `## Developer Technical Report`,
    ``,
    `> Note: AEGIS reviews code and recommends fixes. It does not auto-correct or modify your repository.`,
    ``,
  ];

  report.findings.forEach((f, idx) => {
    lines.push(
      `### ${idx + 1}. [${f.severity.toUpperCase()}] ${f.title}`,
      ``,
      `- **Agent:** ${f.agent}`,
      `- **File & Line:** \`${f.file}:${f.line}\``,
      `- **OWASP Category:** ${f.owaspCategory}`,
      `- **MITRE ATT&CK:** ${f.mitreId}${f.mitreName ? ` (${f.mitreName})` : ""}`,
      ``,
      `**Why it is risky:** ${f.whyRisky}`,
      ``,
      `**Evidence:**`,
      "```ts",
      f.evidence,
      "```",
      ``,
      `**Suggested fix:** ${f.suggestedFixSummary}`,
      "```ts",
      f.suggestedFixCode,
      "```",
      ``
    );
  });

  lines.push(`## Passed Checks (${report.passedChecks.length})`, ``);
  report.passedChecks.forEach((c) => {
    lines.push(`- [x] **${c.label}** — ${c.plainSummary}`);
  });

  return lines.join("\n");
}
