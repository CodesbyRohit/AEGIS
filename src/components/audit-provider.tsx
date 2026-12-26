"use client";

import * as React from "react";
import { buildAuditReport, createFlagshipDemoReport } from "@/lib/audit-engine";
import { DEMO_APP_URL, DEMO_REPO_URL } from "@/lib/demo-data";
import type { ActiveAuditSession, AuditReport } from "@/lib/types";

const STORAGE_KEY = "aegis_audit_reports_v1";
const SESSION_KEY = "aegis_active_session_v1";

interface StartAuditParams {
  repoUrl: string;
  appUrl?: string;
  isDemo?: boolean;
  parentReport?: AuditReport;
}

interface AuditContextValue {
  reports: AuditReport[];
  activeSession: ActiveAuditSession | null;
  hydrated: boolean;
  startAudit: (params: StartAuditParams) => ActiveAuditSession;
  loadDemoReport: () => AuditReport;
  commitReport: (report: AuditReport) => void;
  clearActiveSession: () => void;
  getReportById: (id: string) => AuditReport | undefined;
  deleteReport: (id: string) => void;
  clearHistory: () => void;
}

const AuditContext = React.createContext<AuditContextValue | null>(null);

function makeReportId(prefix: string): string {
  const rand = Math.random().toString(36).slice(2, 7);
  return `${prefix}-${Date.now().toString(36)}-${rand}`;
}

export function AuditProvider({ children }: { children: React.ReactNode }) {
  const [reports, setReports] = React.useState<AuditReport[]>([]);
  const [activeSession, setActiveSession] = React.useState<ActiveAuditSession | null>(null);
  const [hydrated, setHydrated] = React.useState(false);

  // Hydrate from localStorage once on mount
  React.useEffect(() => {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as AuditReport[];
        if (Array.isArray(parsed)) {
          setReports(parsed);
        }
      }
      const savedSession = window.localStorage.getItem(SESSION_KEY);
      if (savedSession) {
        setActiveSession(JSON.parse(savedSession) as ActiveAuditSession);
      }
    } catch {
      // Ignore storage errors (private browsing / corrupted state)
    } finally {
      setHydrated(true);
    }
  }, []);

  // Persist report history
  React.useEffect(() => {
    if (!hydrated) return;
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(reports));
    } catch {
      // Ignore quota errors
    }
  }, [reports, hydrated]);

  // Persist active session for reload resilience on /audit
  React.useEffect(() => {
    if (!hydrated) return;
    try {
      if (activeSession) {
        window.localStorage.setItem(SESSION_KEY, JSON.stringify(activeSession));
      } else {
        window.localStorage.removeItem(SESSION_KEY);
      }
    } catch {
      // Ignore storage errors
    }
  }, [activeSession, hydrated]);

  const startAudit = React.useCallback(
    ({ repoUrl, appUrl, isDemo = false, parentReport }: StartAuditParams): ActiveAuditSession => {
      const isRerun = Boolean(parentReport);
      const nextRunNumber = parentReport ? parentReport.runNumber + 1 : 1;
      const session: ActiveAuditSession = {
        reportId: makeReportId(isRerun ? "rerun" : "audit"),
        repoUrl,
        appUrl: appUrl || undefined,
        runNumber: nextRunNumber,
        parentReportId: parentReport?.id,
        previousScore: parentReport?.trustScore,
        isDemo,
        isVerificationRerun: isRerun,
      };
      setActiveSession(session);
      return session;
    },
    []
  );

  const loadDemoReport = React.useCallback((): AuditReport => {
    const existing = reports.find((r) => r.id === "demo-shopflow-run-1");
    if (existing) return existing;

    const demo = createFlagshipDemoReport();
    setReports((prev) => {
      if (prev.some((r) => r.id === demo.id)) return prev;
      return [demo, ...prev];
    });
    return demo;
  }, [reports]);

  const commitReport = React.useCallback((report: AuditReport) => {
    setReports((prev) => {
      const withoutDup = prev.filter((r) => r.id !== report.id);
      return [report, ...withoutDup].slice(0, 25);
    });
  }, []);

  const clearActiveSession = React.useCallback(() => {
    setActiveSession(null);
  }, []);

  const getReportById = React.useCallback(
    (id: string): AuditReport | undefined => {
      const found = reports.find((r) => r.id === id);
      if (found) return found;
      if (id === "demo-shopflow-run-1") {
        return createFlagshipDemoReport();
      }
      if (id === "demo-shopflow-run-2") {
        return buildAuditReport({
          id: "demo-shopflow-run-2",
          repoUrl: DEMO_REPO_URL,
          appUrl: DEMO_APP_URL,
          runNumber: 2,
          parentReportId: "demo-shopflow-run-1",
          previousScore: 28,
          isDemo: true,
          isVerificationRerun: true,
        });
      }
      return undefined;
    },
    [reports]
  );

  const deleteReport = React.useCallback((id: string) => {
    setReports((prev) => prev.filter((r) => r.id !== id));
  }, []);

  const clearHistory = React.useCallback(() => {
    setReports([]);
  }, []);

  const value = React.useMemo(
    () => ({
      reports,
      activeSession,
      hydrated,
      startAudit,
      loadDemoReport,
      commitReport,
      clearActiveSession,
      getReportById,
      deleteReport,
      clearHistory,
    }),
    [
      reports,
      activeSession,
      hydrated,
      startAudit,
      loadDemoReport,
      commitReport,
      clearActiveSession,
      getReportById,
      deleteReport,
      clearHistory,
    ]
  );

  return <AuditContext.Provider value={value}>{children}</AuditContext.Provider>;
}

export function useAudit() {
  const ctx = React.useContext(AuditContext);
  if (!ctx) {
    throw new Error("useAudit must be used within AuditProvider");
  }
  return ctx;
}
