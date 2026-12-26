import { cn } from "@/lib/utils";

interface AegisLogoProps {
  className?: string;
  size?: number;
}

export function AegisLogo({ className, size = 28 }: AegisLogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={cn("shrink-0", className)}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="aegis-shield-grad" x1="6" y1="3" x2="30" y2="33" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38BDF8" />
          <stop offset="100%" stopColor="#0284C7" />
        </linearGradient>
      </defs>
      <path
        d="M18 3L5.5 7.8V16.9C5.5 24.65 10.82 31.1 18 33.2C25.18 31.1 30.5 24.65 30.5 16.9V7.8L18 3Z"
        fill="rgba(14, 165, 233, 0.14)"
        stroke="url(#aegis-shield-grad)"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path
        d="M12.5 18.2L16.3 22L23.8 14.2"
        stroke="#7DD3FC"
        strokeWidth="2.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
