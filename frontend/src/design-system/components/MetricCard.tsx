import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

import { StatusBadge, type BadgeTone } from "./StatusBadge";

export type MetricAccent = "neutral" | "primary" | "teal" | "amber" | "critical" | "healthy";

const ACCENT_BAR: Record<MetricAccent, string> = {
  neutral: "bg-border-strong",
  primary: "bg-accent-primary",
  teal: "bg-[#14B8A6]",
  amber: "bg-[#F59E0B]",
  critical: "bg-severity-critical",
  healthy: "bg-status-healthy",
};

const ICON_BG: Record<MetricAccent, string> = {
  neutral: "bg-elevated text-text-secondary border-border-subtle",
  primary: "bg-accent-primary/10 text-accent-primary border-accent-primary/20",
  teal: "bg-[#14B8A6]/10 text-[#0F766E] border-[#14B8A6]/25",
  amber: "bg-[#F59E0B]/10 text-[#B45309] border-[#F59E0B]/25",
  critical: "bg-severity-critical/10 text-severity-critical border-severity-critical/25",
  healthy: "bg-status-healthy/10 text-status-healthy border-status-healthy/25",
};

export interface MetricCardProps {
  label: string;
  value: string;
  detail?: string;
  statusLabel?: string;
  statusTone?: BadgeTone;
  accent?: MetricAccent;
  icon?: ReactNode;
  className?: string;
}

export function MetricCard({
  label,
  value,
  detail,
  statusLabel,
  statusTone = "neutral",
  accent = "neutral",
  icon,
  className,
}: MetricCardProps) {
  return (
    <div
      className={cn(
        "relative overflow-hidden rounded-xl border border-border-subtle bg-surface p-4 shadow-[0_1px_3px_rgba(15,23,42,0.05)] transition-all hover:border-border-strong hover:shadow-md",
        className,
      )}
    >
      <div className={cn("absolute inset-x-0 top-0 h-0.5", ACCENT_BAR[accent])} aria-hidden="true" />
      <div className="flex items-start justify-between gap-2">
        <span className="text-[11px] font-semibold uppercase tracking-wider text-text-muted">
          {label}
        </span>
        {icon ? (
          <span
            className={cn(
              "flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border",
              ICON_BG[accent],
            )}
          >
            {icon}
          </span>
        ) : null}
      </div>
      <div className="mt-2.5 flex items-baseline justify-between gap-2">
        <span className="font-mono text-2xl font-semibold tabular-nums tracking-tight text-text-primary">
          {value}
        </span>
        {statusLabel ? (
          <StatusBadge label={statusLabel} tone={statusTone} withDot />
        ) : null}
      </div>
      {detail ? <p className="mt-2 text-xs leading-relaxed text-text-secondary">{detail}</p> : null}
    </div>
  );
}
