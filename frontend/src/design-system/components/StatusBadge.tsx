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
  healthy: "bg-status-healthy/12 text-status-healthy border-status-healthy/30",
  degraded: "bg-status-degraded/12 text-status-degraded border-status-degraded/30",
  unhealthy: "bg-status-unhealthy/12 text-status-unhealthy border-status-unhealthy/30",
  info: "bg-accent-primary/12 text-accent-primary border-accent-primary/30",
  neutral: "bg-elevated text-text-secondary border-border-strong",
  critical: "bg-severity-critical/12 text-severity-critical border-severity-critical/30",
  high: "bg-severity-high/12 text-severity-high border-severity-high/30",
  medium: "bg-severity-medium/12 text-severity-medium border-severity-medium/30",
  low: "bg-severity-low/12 text-severity-low border-severity-low/30",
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
        "inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] font-medium uppercase tracking-wider",
        TONE_STYLES[tone],
        className,
      )}
    >
      {withDot ? (
        <span className={cn("h-1.5 w-1.5 rounded-full", DOT_STYLES[tone])} aria-hidden="true" />
      ) : null}
      {label}
    </span>
  );
}
