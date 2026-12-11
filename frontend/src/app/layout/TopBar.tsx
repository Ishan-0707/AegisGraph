import { Bell, ExternalLink, LogOut, Menu, RefreshCw } from "lucide-react";

import { Button, StatusBadge, type BadgeTone } from "@/design-system/components";
import { useAuth } from "@/features/auth/AuthContext";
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
  const { user, workspaces, activeWorkspace, selectWorkspace, logout } = useAuth();
  const badge = resolveConnectivityBadge(health, isLoading, error);
  const docsUrl = `${getApiBaseUrl()}/docs`;
  const switchableWorkspaces = workspaces.filter((w) => !w.is_archived);

  return (
    <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-chrome-border bg-chrome-surface px-4 text-chrome-text lg:px-6">
      <div className="flex min-w-0 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="rounded-md border border-chrome-border bg-chrome-elevated p-1.5 text-chrome-muted hover:text-chrome-text lg:hidden"
        >
          <Menu className="h-4 w-4" />
        </button>

        {switchableWorkspaces.length > 0 ? (
          <div className="flex items-center gap-2">
            <label htmlFor="workspace-switcher" className="hidden text-[11px] uppercase tracking-wider text-chrome-muted sm:inline">
              Workspace
            </label>
            <select
              id="workspace-switcher"
              aria-label="Active workspace"
              value={activeWorkspace?.id ?? ""}
              onChange={(e) => selectWorkspace(e.target.value)}
              className="max-w-[200px] truncate rounded-md border border-chrome-border bg-chrome-elevated px-2.5 py-1 text-xs font-medium text-chrome-text focus:border-chrome-accent focus:outline-none"
            >
              {switchableWorkspaces.map((ws) => (
                <option key={ws.id} value={ws.id}>
                  {ws.name} ({ws.my_role})
                </option>
              ))}
            </select>
          </div>
        ) : (
          <span className="text-xs text-chrome-muted">No active workspace</span>
        )}
      </div>

      <div className="flex items-center gap-2">
        <StatusBadge label={badge.label} tone={badge.tone} withDot />

        <Button
          variant="ghost"
          size="icon"
          onClick={onRefreshHealth}
          aria-label="Refresh backend connectivity"
          title="Refresh backend health"
          className="text-chrome-muted hover:bg-chrome-elevated hover:text-chrome-text"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`} />
        </Button>

        <Button
          variant="ghost"
          size="icon"
          onClick={onToggleNotifications}
          aria-label="Toggle notifications"
          title="Notifications"
          className="text-chrome-muted hover:bg-chrome-elevated hover:text-chrome-text"
        >
          <Bell className="h-3.5 w-3.5" />
        </Button>

        <a
          href={docsUrl}
          target="_blank"
          rel="noreferrer"
          className="hidden items-center gap-1.5 rounded-md border border-chrome-border bg-chrome-elevated px-2.5 py-1.5 text-xs font-medium text-chrome-text transition-colors hover:border-chrome-accent/50 md:inline-flex"
        >
          <span>OpenAPI</span>
          <ExternalLink className="h-3 w-3" />
        </a>

        {user ? (
          <div className="flex items-center gap-2 border-l border-chrome-border pl-2">
            <span className="hidden max-w-[140px] truncate text-xs text-chrome-muted sm:inline">
              {user.email}
            </span>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => void logout()}
              aria-label="Sign out"
              title="Sign out"
              className="text-chrome-muted hover:bg-chrome-elevated hover:text-chrome-text"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Sign Out</span>
            </Button>
          </div>
        ) : null}
      </div>
    </header>
  );
}
