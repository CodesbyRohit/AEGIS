import type { Metadata } from "next";
import { AuditProvider } from "@/components/audit-provider";
import { SiteHeader } from "@/components/site-header";
import "./globals.css";

export const metadata: Metadata = {
  title: "AEGIS — Trust your vibe code before you deploy it",
  description:
    "AI Software Assurance Platform that audits AI-generated and vibe-coded applications across security, functional QA, code quality, and dependencies before deployment.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className="flex min-h-screen flex-col bg-surface-0 text-slate-100">
        <AuditProvider>
          <SiteHeader />
          <main className="flex-1">{children}</main>
          <footer className="no-print border-t border-white/[0.06] bg-surface-0/60 py-6">
            <div className="mx-auto flex max-w-6xl flex-col items-center justify-between gap-2 px-4 text-xs text-slate-500 sm:flex-row sm:px-6">
              <p>
                <span className="font-semibold text-slate-300">AEGIS</span> — AI Software Assurance Platform
              </p>
              <p>
                Read-only code review · Never auto-modifies repositories · Hackathon MVP (local mock engine)
              </p>
            </div>
          </footer>
        </AuditProvider>
      </body>
    </html>
  );
}
