import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium tracking-wide transition-colors whitespace-nowrap",
  {
    variants: {
      variant: {
        default: "border-sky-500/30 bg-sky-500/10 text-sky-300",
        secondary: "border-white/10 bg-white/[0.05] text-slate-300",
        critical: "border-rose-500/30 bg-rose-500/10 text-rose-300",
        medium: "border-amber-500/30 bg-amber-500/10 text-amber-300",
        low: "border-sky-500/25 bg-sky-500/10 text-sky-300",
        success: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
        outline: "border-white/15 bg-transparent text-slate-300",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return (
    <span className={cn(badgeVariants({ variant }), className)} {...props} />
  );
}

export { Badge, badgeVariants };
