import * as React from "react";
import { cn } from "@/lib/utils";

interface ProgressProps extends React.HTMLAttributes<HTMLDivElement> {
  value: number;
  indicatorClassName?: string;
  active?: boolean;
}

const Progress = React.forwardRef<HTMLDivElement, ProgressProps>(
  ({ className, value, indicatorClassName, active = false, ...props }, ref) => {
    const clamped = Math.max(0, Math.min(100, value));
    return (
      <div
        ref={ref}
        role="progressbar"
        aria-valuenow={Math.round(clamped)}
        aria-valuemin={0}
        aria-valuemax={100}
        className={cn(
          "relative h-2 w-full overflow-hidden rounded-full bg-white/[0.07]",
          className
        )}
        {...props}
      >
        <div
          className={cn(
            "relative h-full rounded-full transition-all duration-150 ease-out overflow-hidden",
            indicatorClassName ?? "bg-sky-400"
          )}
          style={{ width: `${clamped}%` }}
        >
          {active && clamped > 0 && clamped < 100 && (
            <span className="absolute inset-0 bg-gradient-to-r from-transparent via-white/40 to-transparent animate-scan-shimmer" />
          )}
        </div>
      </div>
    );
  }
);
Progress.displayName = "Progress";

export { Progress };
