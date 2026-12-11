import { Bell, CheckCircle2, AlertTriangle, X } from "lucide-react";

import type { HealthResponse } from "@/lib/api/system";

export interface NotificationDrawerProps {
  open: boolean;
  onClose: () => void;
  health: HealthResponse | null;
  error: string | null;
}

export function NotificationDrawer({
  open,
  onClose,
  health,
  error,
}: NotificationDrawerProps) {
  if (!open) {
    return null;
  }

  return (
    <div
      role="dialog"
      aria-label="System Notifications"
      className="fixed right-4 top-16 z-40 w-80 max-w-[calc(100vw-2rem)] rounded-lg border border-border-strong bg-elevated shadow-2xl"
    >
      <div className="flex items-center justify-between border-b border-border-subtle px-4 py-3">
        <div className="flex items-center gap-2">
          <Bell className="h-3.5 w-3.5 text-accent-primary" />
          <h2 className="text-xs font-semibold text-text-primary">Platform Notifications</h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close notifications"
          className="rounded p-1 text-text-muted hover:bg-interactive hover:text-text-primary"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      <div className="space-y-2.5 p-3 text-xs">
        {error ? (
          <div className="flex items-start gap-2.5 rounded-md border border-status-unhealthy/40 bg-status-unhealthy/10 p-2.5">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-status-unhealthy" />
            <div>
              <p className="font-medium text-text-primary">Backend Connectivity Issue</p>
              <p className="mt-0.5 text-text-secondary">{error}</p>
            </div>
          </div>
        ) : health ? (
          <div className="flex items-start gap-2.5 rounded-md border border-border-subtle bg-surface p-2.5">
            {health.status === "healthy" ? (
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-status-healthy" />
            ) : (
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-status-degraded" />
            )}
            <div>
              <p className="font-medium text-text-primary">
                Service Health: {health.status.toUpperCase()}
              </p>
              <p className="mt-0.5 text-text-secondary">
                PostgreSQL: {health.services.database.status} · Redis:{" "}
                {health.services.redis.status}
              </p>
            </div>
          </div>
        ) : null}

        <div className="rounded-md border border-dashed border-border-strong bg-surface/50 p-3 text-text-muted">
          Security alert notifications (scan findings, KEV alerts, ML anomaly detections)
          will stream here once Phases 3–8 are implemented.
        </div>
      </div>
    </div>
  );
}
