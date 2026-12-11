import { AlertTriangle, Bell, CheckCircle2, GitBranch, Network, ShieldAlert, X } from "lucide-react";
import { Link } from "react-router-dom";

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
      className="fixed right-4 top-16 z-40 w-88 max-w-[calc(100vw-2rem)] rounded-xl border border-border-strong bg-surface shadow-xl"
    >
      <div className="flex items-center justify-between border-b border-border-subtle px-4 py-3">
        <div className="flex items-center gap-2">
          <Bell className="h-3.5 w-3.5 text-accent-primary" />
          <h2 className="text-xs font-semibold text-text-primary">Platform Telemetry & Shortcuts</h2>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close notifications"
          className="rounded-md p-1 text-text-muted hover:bg-elevated hover:text-text-primary"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      <div className="space-y-2.5 p-3.5 text-xs">
        {error ? (
          <div className="flex items-start gap-2.5 rounded-lg border border-status-unhealthy/40 bg-status-unhealthy/10 p-3">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-status-unhealthy" />
            <div>
              <p className="font-semibold text-text-primary">Backend Connectivity Issue</p>
              <p className="mt-0.5 text-text-secondary">{error}</p>
            </div>
          </div>
        ) : health ? (
          <div className="flex items-start gap-2.5 rounded-lg border border-border-subtle bg-elevated/60 p-3">
            {health.status === "healthy" ? (
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-status-healthy" />
            ) : (
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-status-degraded" />
            )}
            <div>
              <p className="font-semibold text-text-primary">
                Service Health: {health.status.toUpperCase()}
              </p>
              <p className="mt-0.5 text-text-secondary">
                PostgreSQL ({health.services.database.status}) · Redis (
                {health.services.redis.status})
              </p>
            </div>
          </div>
        ) : null}

        <div className="space-y-1.5 rounded-lg border border-border-subtle bg-surface p-2.5">
          <div className="px-1 text-[10px] font-semibold uppercase tracking-wider text-text-muted">
            Active Intelligence Workflows
          </div>
          <Link
            to="/attack-paths"
            onClick={onClose}
            className="flex items-center gap-2 rounded-md px-2 py-1.5 text-xs font-medium text-text-secondary hover:bg-elevated hover:text-text-primary"
          >
            <GitBranch className="h-3.5 w-3.5 text-accent-primary" />
            Analyze Candidate Attack Paths
          </Link>
          <Link
            to="/graph"
            onClick={onClose}
            className="flex items-center gap-2 rounded-md px-2 py-1.5 text-xs font-medium text-text-secondary hover:bg-elevated hover:text-text-primary"
          >
            <Network className="h-3.5 w-3.5 text-[#14B8A6]" />
            Inspect Topology Knowledge Graph
          </Link>
          <Link
            to="/vulnerabilities"
            onClick={onClose}
            className="flex items-center gap-2 rounded-md px-2 py-1.5 text-xs font-medium text-text-secondary hover:bg-elevated hover:text-text-primary"
          >
            <ShieldAlert className="h-3.5 w-3.5 text-[#F59E0B]" />
            Review KEV & EPSS Vulnerability Triage
          </Link>
        </div>
      </div>
    </div>
  );
}
