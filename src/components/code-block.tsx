"use client";

import * as React from "react";
import { Check, Copy } from "lucide-react";
import { cn } from "@/lib/utils";

interface CodeBlockProps {
  label: string;
  code: string;
  tone?: "evidence" | "fix";
  copyable?: boolean;
}

export function CodeBlock({
  label,
  code,
  tone = "evidence",
  copyable = false,
}: CodeBlockProps) {
  const [copied, setCopied] = React.useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable — silent fallback
    }
  };

  return (
    <div
      className={cn(
        "print-code overflow-hidden rounded-xl border",
        tone === "fix"
          ? "border-emerald-500/20 bg-emerald-950/15"
          : "border-white/[0.08] bg-surface-0/90"
      )}
    >
      <div
        className={cn(
          "flex items-center justify-between border-b px-3.5 py-2",
          tone === "fix"
            ? "border-emerald-500/15 bg-emerald-500/[0.05]"
            : "border-white/[0.06] bg-white/[0.02]"
        )}
      >
        <span
          className={cn(
            "text-[11px] font-medium uppercase tracking-wider",
            tone === "fix" ? "text-emerald-300" : "text-slate-400"
          )}
        >
          {label}
        </span>

        {copyable && (
          <button
            type="button"
            onClick={handleCopy}
            className="no-print inline-flex items-center gap-1 rounded-md border border-white/10 bg-white/[0.04] px-2 py-0.5 text-[11px] font-medium text-slate-300 transition-colors hover:bg-white/[0.08] hover:text-white"
          >
            {copied ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" />
                <span className="text-emerald-300">Copied</span>
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                <span>Copy snippet</span>
              </>
            )}
          </button>
        )}
      </div>

      <pre className="overflow-x-auto p-3.5 font-mono text-[12px] leading-[1.65] text-slate-200">
        <code>{code}</code>
      </pre>
    </div>
  );
}
