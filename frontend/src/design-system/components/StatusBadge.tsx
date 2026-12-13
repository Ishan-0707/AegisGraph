import { cn } from "@/lib/utils";

export type BadgeTone =
  | "healthy"
  | "degraded"
  | "unhealthy"
  | "info"
  | "neutral"
  | "critical"
  | "high"
  | "medium"
  | "low";

const TONE_STYLES: Record<BadgeTone, string> = {
  healthy: "bg-emerald-400/10 text-emerald-200 border-emerald-300/20",
  degraded: "bg-amber-300/10 text-amber-100 border-amber-200/20",
  unhealthy: "bg-rose-400/10 text-rose-200 border-rose-300/20",
  info: "bg-emerald-400/10 text-emerald-200 border-emerald-300/20",
  neutral: "bg-elevated text-text-secondary border-border-strong",
  critical: "bg-severity-critical/12 text-rose-200 border-severity-critical/25",
  high: "bg-severity-high/12 text-orange-200 border-severity-high/25",
  medium: "bg-severity-medium/12 text-amber-100 border-severity-medium/25",
  low: "bg-severity-low/10 text-emerald-200 border-severity-low/20",
};

const DOT_STYLES: Record<BadgeTone, string> = {
  healthy: "bg-status-healthy",
  degraded: "bg-status-degraded",
  unhealthy: "bg-status-unhealthy",
  info: "bg-accent-primary",
  neutral: "bg-text-muted",
  critical: "bg-severity-critical",
  high: "bg-severity-high",
  medium: "bg-severity-medium",
  low: "bg-severity-low",
};

export interface StatusBadgeProps {
  label: string;
  tone?: BadgeTone;
  withDot?: boolean;
  className?: string;
}

export function StatusBadge({
  label,
  tone = "neutral",
  withDot = false,
  className,
}: StatusBadgeProps) {
  return (
    <span
      className={cn(
        "aegis-status-badge inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[10.5px] font-semibold",
        TONE_STYLES[tone],
        className,
      )}
    >
      {withDot ? (
        <span
          className={cn(
            "h-1.5 w-1.5 rounded-full",
            DOT_STYLES[tone],
            (tone === "critical" || tone === "unhealthy") && "aegis-critical-pulse",
          )}
          aria-hidden="true"
        />
      ) : null}
      {label}
    </span>
  );
}
