export type AgentId = "security" | "functional" | "quality" | "dependency";

export type AgentStatus = "scanning" | "analysing" | "complete";

export type Severity = "critical" | "medium" | "low";

export type Verdict = "Production Ready" | "Risky" | "Not Production Ready";

export interface AgentMeta {
  id: AgentId;
  name: string;
  shortName: string;
  tagline: string;
  scope: string[];
  accentColor: string;
  dotClass: string;
  badgeClass: string;
  borderActiveClass: string;
  barClass: string;
}

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  agent: AgentId;
  file: string;
  line: number;
  owaspCategory: string;
  mitreId: string;
  mitreName: string;
  businessImpact: string;
  evidence: string;
  whyRisky: string;
  suggestedFixSummary: string;
  suggestedFixCode: string;
  introducedAtProgress: number;
  resolvedInPass: number;
}

export interface PassedCheck {
  id: string;
  agent: AgentId;
  label: string;
  plainSummary: string;
  unlockedAtPass: number;
}

export interface LiveUrlCheck {
  id: string;
  name: string;
  status: "pass" | "warn" | "fail";
  detail: string;
}

export interface LiveStreamEvent {
  id: string;
  agent: AgentId;
  atProgress: number;
  kind: "status" | "suggestion" | "finding" | "resolved";
  severity?: Severity;
  message: string;
  location?: string;
}

export interface ExecutiveRisk {
  id: string;
  severity: Severity;
  title: string;
  description: string;
  agent: AgentId;
}

export interface AgentSummary {
  score: number;
  critical: number;
  medium: number;
  low: number;
  passed: number;
  filesScanned: number;
}

export interface AuditReport {
  id: string;
  repoUrl: string;
  repoOwner: string;
  repoName: string;
  appUrl?: string;
  createdAt: string;
  durationSeconds: number;
  runNumber: number;
  parentReportId?: string;
  previousScore?: number;
  trustScore: number;
  verdict: Verdict;
  verdictHeadline: string;
  executiveRisks: ExecutiveRisk[];
  findings: Finding[];
  resolvedFindingsCount: number;
  resolvedFindingTitles: string[];
  passedChecks: PassedCheck[];
  liveUrlChecks?: LiveUrlCheck[];
  agentSummaries: Record<AgentId, AgentSummary>;
  isDemo: boolean;
  isVerificationRerun: boolean;
}

export interface ActiveAuditSession {
  reportId: string;
  repoUrl: string;
  appUrl?: string;
  runNumber: number;
  parentReportId?: string;
  previousScore?: number;
  isDemo: boolean;
  isVerificationRerun: boolean;
}
