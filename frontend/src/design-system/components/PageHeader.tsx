import type { ReactNode } from "react";

import { Breadcrumbs, type BreadcrumbItem } from "./Breadcrumbs";
import { StatusBadge, type BadgeTone } from "./StatusBadge";

export interface PageHeaderProps {
  title: string;
  description: string;
  breadcrumbs?: BreadcrumbItem[];
  badge?: { label: string; tone?: BadgeTone };
  actions?: ReactNode;
}

export function PageHeader({
  title,
  description,
  breadcrumbs,
  badge,
  actions,
}: PageHeaderProps) {
  return (
    <header className="mb-6 flex flex-col gap-3 border-b border-border-subtle pb-5 sm:flex-row sm:items-end sm:justify-between">
      <div className="space-y-1.5">
        {breadcrumbs && breadcrumbs.length > 0 ? <Breadcrumbs items={breadcrumbs} /> : null}
        <div className="flex flex-wrap items-center gap-2.5 pt-0.5">
          <h1 className="font-display text-[28px] font-bold leading-tight tracking-[-0.02em] text-text-primary">
            {title}
          </h1>
          {badge ? <StatusBadge label={badge.label} tone={badge.tone ?? "info"} withDot /> : null}
        </div>
        <p className="max-w-3xl text-xs leading-relaxed text-text-muted">{description}</p>
      </div>
      {actions ? <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div> : null}
    </header>
  );
}
