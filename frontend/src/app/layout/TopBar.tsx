import { Bell, ExternalLink, Menu, RefreshCw } from "lucide-react";

import { Button, StatusBadge, type BadgeTone } from "@/design-system/components";
import { getApiBaseUrl } from "@/lib/api/client";
import type { HealthResponse } from "@/lib/api/system";

export interface TopBarProps {
  onOpenMobileMenu: () => void;
  onToggleNotifications: () => void;
  onRefreshHealth: () => void;
  health: HealthResponse | null;
  isLoading: boolean;
  error: string | null;
}

function resolveConnectivityBadge(
  health: HealthResponse | null,
  isLoading: boolean,
  error: string | null,
): { label: string; tone: BadgeTone } {
  if (isLoading && !health) {
    return { label: "Checking API", tone: "info" };
  }
  if (error || !health) {
    return { label: "API Unreachable", tone: "unhealthy" };
  }
  if (health.status === "healthy") {
    return { label: "Backend Connected", tone: "healthy" };
  }
  if (health.status === "degraded") {
    return { label: "Backend Degraded", tone: "degraded" };
  }
  return { label: "Backend Unhealthy", tone: "unhealthy" };
}

export function TopBar({
  onOpenMobileMenu,
  onToggleNotifications,
  onRefreshHealth,
  health,
  isLoading,
  error,
}: TopBarProps) {
  const badge = resolveConnectivityBadge(health, isLoading, error);
  const docsUrl = `${getApiBaseUrl()}/docs`;

  return (
    <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-border-subtle bg-surface px-4 lg:px-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="rounded-md border border-border-subtle bg-elevated p-1.5 text-text-secondary hover:text-text-primary lg:hidden"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div className="hidden items-center gap-2 sm:flex">
          <span className="rounded border border-border-subtle bg-elevated px-2 py-0.5 font-mono text-[11px] text-text-secondary">
            FOUNDATION PREVIEW
          </span>
          <span className="text-xs text-text-muted">Phase 1 · Core Platform Shell</span>
        </div>
      </div>

      <div className="flex items-center gap-2">
        <StatusBadge label={badge.label} tone={badge.tone} withDot />

        <Button
          variant="ghost"
          size="icon"
          onClick={onRefreshHealth}
          aria-label="Refresh backend connectivity"
          title="Refresh backend health"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`} />
        </Button>

        <Button
          variant="ghost"
          size="icon"
          onClick={onToggleNotifications}
          aria-label="Toggle notifications"
          title="Notifications"
        >
          <Bell className="h-3.5 w-3.5" />
        </Button>

        <a
          href={docsUrl}
          target="_blank"
          rel="noreferrer"
          className="hidden items-center gap-1.5 rounded-md border border-border-subtle bg-elevated px-2.5 py-1.5 text-xs font-medium text-text-secondary transition-colors hover:border-border-strong hover:text-text-primary sm:inline-flex"
        >
          <span>OpenAPI</span>
          <ExternalLink className="h-3 w-3" />
        </a>
      </div>
    </header>
  );
}
