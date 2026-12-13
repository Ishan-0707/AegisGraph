import { AlertTriangle, Inbox, Loader2, RefreshCw } from "lucide-react";
import type { ReactNode } from "react";

import { Button } from "./Button";

export function LoadingState({ label = "Loading platform telemetry..." }: { label?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="aegis-feedback-enter flex min-h-[180px] flex-col items-center justify-center gap-3 rounded-xl border border-border-subtle bg-surface/60 p-6 text-center"
    >
      <Loader2 className="h-5 w-5 animate-spin text-accent-primary" />
      <p className="font-mono text-xs font-medium text-text-secondary">{label}</p>
      <div aria-hidden="true" className="w-full max-w-[280px] space-y-2">
        <div className="aegis-skeleton h-2 w-3/4 rounded-full" />
        <div className="aegis-skeleton h-2 w-full rounded-full" />
        <div className="aegis-skeleton h-2 w-1/2 rounded-full" />
      </div>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  icon,
  action,
}: {
  title: string;
  description: string;
  icon?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="aegis-feedback-enter flex min-h-[180px] flex-col items-center justify-center gap-2.5 rounded-xl border border-dashed border-border-strong bg-surface/40 p-6 text-center">
      <div className="rounded-lg border border-border-subtle bg-elevated p-2.5 text-text-muted">
        {icon ?? <Inbox className="h-4 w-4" />}
      </div>
      <h3 className="font-display text-sm font-semibold text-text-primary">{title}</h3>
      <p className="max-w-md text-xs leading-relaxed text-text-muted">{description}</p>
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}

export function ErrorState({
  title = "Unable to retrieve data",
  message,
  onRetry,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      role="alert"
      className="aegis-feedback-enter flex flex-col items-start justify-between gap-3 rounded-xl border border-status-unhealthy/40 bg-status-unhealthy/10 p-4 sm:flex-row sm:items-center"
    >
      <div className="flex items-start gap-3">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-status-unhealthy" />
        <div>
          <h3 className="text-xs font-semibold text-text-primary">{title}</h3>
          <p className="mt-0.5 text-xs text-text-secondary">{message}</p>
        </div>
      </div>
      {onRetry ? (
        <Button variant="secondary" size="sm" onClick={onRetry}>
          <RefreshCw className="h-3.5 w-3.5" />
          Retry
        </Button>
      ) : null}
    </div>
  );
}
