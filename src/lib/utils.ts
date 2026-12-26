import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { Severity, Verdict } from "./types";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function parseGitHubRepoUrl(raw: string): {
  valid: boolean;
  normalizedUrl: string;
  owner: string;
  name: string;
  error?: string;
} {
  const trimmed = raw.trim();
  if (!trimmed) {
    return {
      valid: false,
      normalizedUrl: "",
      owner: "",
      name: "",
      error: "Please enter a GitHub repository URL.",
    };
  }

  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  try {
    const parsed = new URL(candidate);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
    if (host !== "github.com") {
      return {
        valid: false,
        normalizedUrl: "",
        owner: "",
        name: "",
        error: "Enter a valid github.com repository URL (e.g. https://github.com/owner/repo).",
      };
    }

    const segments = parsed.pathname
      .split("/")
      .map((s) => s.trim())
      .filter(Boolean);

    if (segments.length < 2) {
      return {
        valid: false,
        normalizedUrl: "",
        owner: "",
        name: "",
        error: "Include both owner and repository name (e.g. https://github.com/owner/repo).",
      };
    }

    const owner = segments[0];
    const name = segments[1].replace(/\.git$/i, "");

    if (!owner || !name) {
      return {
        valid: false,
        normalizedUrl: "",
        owner: "",
        name: "",
        error: "Could not read repository name from this URL.",
      };
    }

    return {
      valid: true,
      normalizedUrl: `https://github.com/${owner}/${name}`,
      owner,
      name,
    };
  } catch {
    return {
      valid: false,
      normalizedUrl: "",
      owner: "",
      name: "",
      error: "Enter a valid URL like https://github.com/acme/shopflow-ai.",
    };
  }
}

export function validateOptionalAppUrl(raw: string): {
  valid: boolean;
  normalizedUrl?: string;
  error?: string;
} {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: true };
  }

  let candidate = trimmed;
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  try {
    const parsed = new URL(candidate);
    if (!parsed.hostname.includes(".")) {
      return {
        valid: false,
        error: "Enter a valid deployed URL (e.g. https://your-app.vercel.app).",
      };
    }
    return {
      valid: true,
      normalizedUrl: parsed.origin + (parsed.pathname === "/" ? "" : parsed.pathname),
    };
  } catch {
    return {
      valid: false,
      error: "Enter a valid deployed URL (e.g. https://your-app.vercel.app).",
    };
  }
}

export function getVerdictStyles(verdict: Verdict) {
  switch (verdict) {
    case "Production Ready":
      return {
        stroke: "#10b981",
        glow: "rgba(16, 185, 129, 0.35)",
        text: "text-emerald-400",
        bg: "bg-emerald-500/10",
        border: "border-emerald-500/30",
        softText: "text-emerald-300",
      };
    case "Risky":
      return {
        stroke: "#f59e0b",
        glow: "rgba(245, 158, 11, 0.35)",
        text: "text-amber-400",
        bg: "bg-amber-500/10",
        border: "border-amber-500/30",
        softText: "text-amber-300",
      };
    case "Not Production Ready":
      return {
        stroke: "#f43f5e",
        glow: "rgba(244, 63, 94, 0.38)",
        text: "text-rose-400",
        bg: "bg-rose-500/10",
        border: "border-rose-500/30",
        softText: "text-rose-300",
      };
  }
}

export function getSeverityStyles(severity: Severity) {
  switch (severity) {
    case "critical":
      return {
        label: "Critical",
        badge: "bg-rose-500/10 text-rose-300 border-rose-500/30",
        dot: "bg-rose-400",
        borderLeft: "border-l-rose-500/80",
      };
    case "medium":
      return {
        label: "Medium",
        badge: "bg-amber-500/10 text-amber-300 border-amber-500/30",
        dot: "bg-amber-400",
        borderLeft: "border-l-amber-500/80",
      };
    case "low":
      return {
        label: "Low",
        badge: "bg-sky-500/10 text-sky-300 border-sky-500/30",
        dot: "bg-sky-400",
        borderLeft: "border-l-sky-500/70",
      };
  }
}

export function formatRelativeTime(iso: string): string {
  const date = new Date(iso);
  const diffSec = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (diffSec < 45) return "Just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return date.toLocaleDateString(undefined, { month: "short", day: "numeric" });
}
