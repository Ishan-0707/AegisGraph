import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

export interface SurfaceCardProps {
  title?: string;
  subtitle?: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}

export function SurfaceCard({
  title,
  subtitle,
  action,
  children,
  className,
}: SurfaceCardProps) {
  return (
    <section
      className={cn(
        "rounded-lg border border-border-subtle bg-surface shadow-sm",
        className,
      )}
    >
      {title || subtitle || action ? (
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border-subtle px-4 py-3">
          <div>
            {title ? (
              <h2 className="text-sm font-semibold tracking-tight text-text-primary">
                {title}
              </h2>
            ) : null}
            {subtitle ? (
              <p className="mt-0.5 text-xs text-text-muted">{subtitle}</p>
            ) : null}
          </div>
          {action ? <div className="flex items-center gap-2">{action}</div> : null}
        </header>
      ) : null}
      <div className="p-4">{children}</div>
    </section>
  );
}
