"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { History, Plus } from "lucide-react";
import { AegisLogo } from "./aegis-logo";
import { useAudit } from "./audit-provider";
import { cn } from "@/lib/utils";

export function SiteHeader() {
  const pathname = usePathname();
  const { reports, hydrated } = useAudit();

  return (
    <header className="no-print sticky top-0 z-40 border-b border-white/[0.07] bg-surface-0/80 backdrop-blur-xl">
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
        <Link
          href="/"
          className="group flex items-center gap-2.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400/60 rounded-lg"
        >
          <AegisLogo size={28} className="transition-transform duration-200 group-hover:scale-105" />
          <div className="flex items-center gap-2">
            <span className="text-[15px] font-semibold tracking-tight text-slate-50">
              AEGIS
            </span>
            <span className="hidden sm:inline-flex items-center rounded-full border border-white/[0.1] bg-white/[0.04] px-2 py-0.5 text-[10px] font-medium uppercase tracking-wider text-slate-400">
              Assurance MVP
            </span>
          </div>
        </Link>

        <nav className="flex items-center gap-1.5 sm:gap-2">
          <Link
            href="/"
            className={cn(
              "inline-flex h-9 items-center gap-1.5 rounded-lg px-3 text-sm font-medium transition-colors",
              pathname === "/"
                ? "bg-white/[0.08] text-white"
                : "text-slate-400 hover:bg-white/[0.05] hover:text-slate-100"
            )}
          >
            <Plus className="h-3.5 w-3.5" />
            <span>New Audit</span>
          </Link>
          <Link
            href="/history"
            className={cn(
              "inline-flex h-9 items-center gap-1.5 rounded-lg px-3 text-sm font-medium transition-colors",
              pathname === "/history"
                ? "bg-white/[0.08] text-white"
                : "text-slate-400 hover:bg-white/[0.05] hover:text-slate-100"
            )}
          >
            <History className="h-3.5 w-3.5" />
            <span>History</span>
            {hydrated && reports.length > 0 && (
              <span className="ml-0.5 inline-flex h-5 min-w-5 items-center justify-center rounded-full bg-sky-500/15 px-1.5 font-mono text-[10px] font-semibold text-sky-300">
                {reports.length}
              </span>
            )}
          </Link>
        </nav>
      </div>
    </header>
  );
}
