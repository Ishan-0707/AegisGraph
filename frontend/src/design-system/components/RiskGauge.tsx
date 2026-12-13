import type { CSSProperties } from "react";

import { cn } from "@/lib/utils";

export const CHART_THEME = {
  gridStroke: "rgba(178, 199, 186, 0.12)",
  axisTick: { fill: "#829188", fontSize: 11, fontFamily: "'Inter', ui-sans-serif, system-ui, sans-serif" },
  tooltipContentStyle: {
    backgroundColor: "#17211d",
    borderColor: "rgba(67, 200, 148, 0.24)",
    borderRadius: "10px",
    color: "#e8eee9",
    fontSize: "12px",
    boxShadow: "0 16px 36px -8px rgba(0,0,0,0.8)",
  } satisfies CSSProperties,
  tooltipLabelStyle: { color: "#b7c5bb", fontWeight: 600, marginBottom: "4px" } satisfies CSSProperties,
  tooltipItemStyle: { color: "#e8eee9" } satisfies CSSProperties,
};

function gaugeStroke(score: number): string {
  if (score >= 75) return "#e16f67";
  if (score >= 50) return "#d89c61";
  if (score >= 25) return "#d3b36e";
  return "#70b998";
}

export function RiskGauge({
  score,
  label = "Risk Index",
  sublabel,
  size = 112,
  invertGood = false,
  className,
}: {
  score: number;
  label?: string;
  sublabel?: string;
  size?: number;
  invertGood?: boolean;
  className?: string;
}) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(score) ? score : 0));
  const r = 40;
  const circumference = Math.PI * r;
  const offset = circumference - (clamped / 100) * circumference;
  const color = invertGood
    ? clamped >= 60
      ? "#70b998"
      : clamped >= 25
        ? "#c5a96f"
        : "#d89c61"
    : gaugeStroke(clamped);

  return (
    <div className={cn("inline-flex flex-col items-center", className)}>
      <svg
        width={size}
        height={size * 0.62}
        viewBox="0 0 100 62"
        className="overflow-visible"
        aria-label={`${label}: ${clamped}`}
      >
        <path
          d="M 10 52 A 40 40 0 0 1 90 52"
          fill="none"
          stroke="rgba(178, 199, 186, 0.16)"
          strokeWidth="8"
          strokeLinecap="round"
        />
        <path
          d="M 10 52 A 40 40 0 0 1 90 52"
          fill="none"
          stroke={color}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{
            transition: "stroke-dashoffset 450ms ease",
            filter: `drop-shadow(0 0 6px ${color}55)`,
          }}
        />
        <text
          x="50"
          y="46"
          textAnchor="middle"
          className="fill-text-primary font-mono text-[16px] font-bold"
        >
          {clamped.toFixed(clamped % 1 === 0 ? 0 : 1)}
        </text>
      </svg>
      <span className="mt-0.5 text-[10px] font-semibold uppercase tracking-widest text-text-muted">
        {label}
      </span>
      {sublabel ? <span className="text-[11px] text-text-secondary">{sublabel}</span> : null}
    </div>
  );
}

export function SeverityDistributionBar({
  critical = 0,
  high = 0,
  medium = 0,
  low = 0,
  className,
}: {
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
  className?: string;
}) {
  const total = critical + high + medium + low;
  const segments = [
    { key: "Critical", value: critical, color: "bg-severity-critical", text: "text-severity-critical" },
    { key: "High", value: high, color: "bg-severity-high", text: "text-severity-high" },
    { key: "Medium", value: medium, color: "bg-severity-medium", text: "text-severity-medium" },
    { key: "Low", value: low, color: "bg-severity-low", text: "text-severity-low" },
  ];

  return (
    <div className={cn("space-y-2", className)}>
      <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-elevated ring-1 ring-border-subtle">
        {total === 0 ? (
          <div className="h-full w-full bg-interactive/50" />
        ) : (
          segments.map((seg) =>
            seg.value > 0 ? (
              <div
                key={seg.key}
                style={{ width: `${(seg.value / total) * 100}%` }}
                className={cn("h-full transition-all duration-300", seg.color)}
                title={`${seg.key}: ${seg.value}`}
              />
            ) : null,
          )
        )}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        {segments.map((seg) => (
          <span key={seg.key} className="inline-flex items-center gap-1.5 text-text-secondary">
            <span className={cn("h-2 w-2 rounded-full", seg.color)} />
            <span>{seg.key}</span>
            <span className={cn("font-mono font-semibold tabular-nums", seg.text)}>{seg.value}</span>
          </span>
        ))}
      </div>
    </div>
  );
}
