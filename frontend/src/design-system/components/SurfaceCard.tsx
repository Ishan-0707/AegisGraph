import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

export interface SurfaceCardProps {
  title?: string;
  subtitle?: string;
  icon?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  noPadding?: boolean;
}

export function SurfaceCard({
  title,
  subtitle,
  icon,
  action,
  children,
  className,
  noPadding = false,
}: SurfaceCardProps) {
  return (
    <section
      className={cn(
        "rounded-xl border border-border-subtle bg-surface shadow-[0_1px_3px_rgba(15,23,42,0.05)] transition-shadow",
        className,
      )}
    >
      {title || subtitle || action ? (
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border-subtle px-5 py-3.5">
          <div className="flex min-w-0 items-center gap-2.5">
            {icon ? (
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-border-subtle bg-elevated text-text-secondary">
                {icon}
              </span>
            ) : null}
            <div className="min-w-0">
              {title ? (
                <h2 className="truncate text-sm font-semibold tracking-tight text-text-primary">
                  {title}
                </h2>
              ) : null}
              {subtitle ? (
                <p className="mt-0.5 text-xs text-text-muted">{subtitle}</p>
              ) : null}
            </div>
          </div>
          {action ? <div className="flex items-center gap-2">{action}</div> : null}
        </header>
      ) : null}
      <div className={noPadding ? "" : "p-5"}>{children}</div>
    </section>
  );
}
