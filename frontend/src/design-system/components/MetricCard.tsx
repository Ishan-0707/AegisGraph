import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

import { StatusBadge, type BadgeTone } from "./StatusBadge";

export type MetricAccent = "neutral" | "primary" | "teal" | "amber" | "critical" | "healthy";

const ACCENT_BAR: Record<MetricAccent, string> = {
  neutral: "bg-border-strong",
  primary: "bg-accent-primary",
  teal: "bg-[#43C894]",
  amber: "bg-[#C5A96F]",
  critical: "bg-severity-critical",
  healthy: "bg-status-healthy",
};

const ICON_BG: Record<MetricAccent, string> = {
  neutral: "bg-elevated text-text-secondary border-border-subtle",
  primary: "bg-accent-primary/12 text-accent-primary border-accent-primary/30",
  teal: "bg-[#43C894]/12 text-[#8DDBB5] border-[#43C894]/30",
  amber: "bg-[#C5A96F]/12 text-[#E0CA9A] border-[#C5A96F]/30",
  critical: "bg-severity-critical/12 text-severity-critical border-severity-critical/30",
  healthy: "bg-status-healthy/12 text-status-healthy border-status-healthy/30",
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
        "aegis-panel relative overflow-hidden rounded-xl border border-border-subtle p-4 transition-all duration-150 hover:border-border-strong",
        className,
      )}
    >
      <div className={cn("absolute inset-x-0 top-0 h-0.5", ACCENT_BAR[accent])} aria-hidden="true" />
      <div className="flex items-start justify-between gap-2">
        <span className="text-[10px] font-semibold uppercase tracking-[0.14em] text-text-muted">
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
      {detail ? <p className="mt-2 text-xs leading-relaxed text-text-muted">{detail}</p> : null}
    </div>
  );
}
