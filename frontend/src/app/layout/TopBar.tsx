import {
  Bell,
  ChevronDown,
  ExternalLink,
  Layers,
  LogOut,
  Menu,
  RefreshCw,
  ScrollText,
  Search,
  Users,
} from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";

import { Button, StatusBadge, type BadgeTone } from "@/design-system/components";
import { useAuth } from "@/features/auth/AuthContext";
import { getApiBaseUrl } from "@/lib/api/client";
import type { HealthResponse } from "@/lib/api/system";

import { PLATFORM_NAV_ITEMS } from "../navigation";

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

function initialsFromUser(fullName: string | null | undefined, email: string): string {
  const src = (fullName || email).trim();
  const parts = src.split(/\s+/);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return src.slice(0, 2).toUpperCase();
}

export function TopBar({
  onOpenMobileMenu,
  onToggleNotifications,
  onRefreshHealth,
  health,
  isLoading,
  error,
}: TopBarProps) {
  const navigate = useNavigate();
  const { user, workspaces, activeWorkspace, activeRole, selectWorkspace, logout } = useAuth();
  const badge = resolveConnectivityBadge(health, isLoading, error);
  const docsUrl = `${getApiBaseUrl()}/docs`;
  const switchableWorkspaces = workspaces.filter((w) => !w.is_archived);

  const [quickQuery, setQuickQuery] = useState("");
  const [searchFocused, setSearchFocused] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);

  const matchingNavItems = useMemo(() => {
    const q = quickQuery.trim().toLowerCase();
    if (!q) return [];
    return PLATFORM_NAV_ITEMS.filter(
      (item) =>
        item.implemented &&
        (item.label.toLowerCase().includes(q) ||
          item.summary.toLowerCase().includes(q) ||
          item.path.toLowerCase().includes(q)),
    ).slice(0, 5);
  }, [quickQuery]);

  function handleQuickSearchSubmit(e: FormEvent) {
    e.preventDefault();
    const q = quickQuery.trim();
    if (!q) return;
    if (matchingNavItems.length > 0) {
      navigate(matchingNavItems[0].path);
      setQuickQuery("");
      setSearchFocused(false);
      return;
    }
    if (q.toUpperCase().startsWith("CVE-")) {
      navigate(`/vulnerabilities?search=${encodeURIComponent(q)}`);
    } else {
      navigate(`/attack-paths?search=${encodeURIComponent(q)}`);
    }
    setSearchFocused(false);
  }

  return (
    <header className="relative z-30 flex h-15 shrink-0 items-center justify-between gap-3 border-b border-chrome-border bg-chrome-surface px-4 text-chrome-text lg:px-6">
      <div className="flex min-w-0 flex-1 items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="rounded-lg border border-chrome-border bg-chrome-elevated p-1.5 text-chrome-muted hover:text-white lg:hidden"
        >
          <Menu className="h-4 w-4" />
        </button>

        {switchableWorkspaces.length > 0 ? (
          <div className="flex items-center gap-2">
            <label
              htmlFor="workspace-switcher"
              className="hidden text-[10px] font-semibold uppercase tracking-wider text-chrome-muted sm:inline"
            >
              Workspace
            </label>
            <select
              id="workspace-switcher"
              aria-label="Active workspace"
              value={activeWorkspace?.id ?? ""}
              onChange={(e) => selectWorkspace(e.target.value)}
              className="max-w-[210px] truncate rounded-lg border border-chrome-border bg-chrome-elevated px-2.5 py-1.5 text-xs font-medium text-white focus:border-chrome-accent focus:outline-none"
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

        <form
          onSubmit={handleQuickSearchSubmit}
          className="relative hidden max-w-xs flex-1 md:block"
        >
          <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-chrome-muted" />
          <input
            type="search"
            value={quickQuery}
            onFocus={() => setSearchFocused(true)}
            onBlur={() => setTimeout(() => setSearchFocused(false), 150)}
            onChange={(e) => setQuickQuery(e.target.value)}
            placeholder="Jump to page or CVE-..."
            aria-label="Quick navigation and search"
            className="h-8 w-full rounded-lg border border-chrome-border bg-chrome-bg/70 pl-8 pr-3 text-xs text-white placeholder:text-chrome-muted focus:border-chrome-accent focus:bg-chrome-bg focus:outline-none"
          />
          {searchFocused && matchingNavItems.length > 0 ? (
            <div className="absolute left-0 right-0 top-9 z-40 rounded-lg border border-border-strong bg-surface p-1 text-text-primary shadow-xl">
              {matchingNavItems.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onMouseDown={() => {
                    navigate(item.path);
                    setQuickQuery("");
                    setSearchFocused(false);
                  }}
                  className="flex w-full items-center justify-between rounded-md px-2.5 py-1.5 text-left text-xs hover:bg-elevated"
                >
                  <span className="font-medium text-text-primary">{item.label}</span>
                  <span className="font-mono text-[10px] text-text-muted">{item.path}</span>
                </button>
              ))}
            </div>
          ) : null}
        </form>
      </div>

      <div className="flex items-center gap-2">
        <StatusBadge label={badge.label} tone={badge.tone} withDot />

        <Button
          variant="ghost"
          size="icon"
          onClick={onRefreshHealth}
          aria-label="Refresh backend connectivity"
          title="Refresh backend health"
          className="text-chrome-muted hover:bg-chrome-elevated hover:text-white"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${isLoading ? "animate-spin" : ""}`} />
        </Button>

        <Button
          variant="ghost"
          size="icon"
          onClick={onToggleNotifications}
          aria-label="Toggle notifications"
          title="Notifications"
          className="relative text-chrome-muted hover:bg-chrome-elevated hover:text-white"
        >
          <Bell className="h-3.5 w-3.5" />
          {error ? (
            <span
              className="absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full bg-status-unhealthy"
              aria-hidden="true"
            />
          ) : null}
        </Button>

        <a
          href={docsUrl}
          target="_blank"
          rel="noreferrer"
          className="hidden items-center gap-1.5 rounded-lg border border-chrome-border bg-chrome-elevated px-2.5 py-1.5 text-xs font-medium text-white transition-colors hover:border-chrome-accent/60 lg:inline-flex"
        >
          <span>OpenAPI</span>
          <ExternalLink className="h-3 w-3" />
        </a>

        {user ? (
          <div className="relative flex items-center gap-1.5 border-l border-chrome-border pl-2.5">
            <button
              type="button"
              onClick={() => setProfileOpen((prev) => !prev)}
              aria-expanded={profileOpen}
              aria-label="User profile menu"
              className="flex items-center gap-2 rounded-lg border border-chrome-border bg-chrome-elevated px-2 py-1 text-left transition-colors hover:border-chrome-accent/60"
            >
              <span className="flex h-6 w-6 items-center justify-center rounded-md bg-chrome-accent/25 font-mono text-[10px] font-semibold text-white">
                {initialsFromUser(user.full_name, user.email)}
              </span>
              <span className="hidden max-w-[130px] truncate text-xs text-chrome-text sm:inline">
                {user.email}
              </span>
              <ChevronDown className="h-3 w-3 text-chrome-muted" />
            </button>

            <Button
              variant="ghost"
              size="sm"
              onClick={() => void logout()}
              aria-label="Sign out"
              title="Sign out"
              className="text-chrome-muted hover:bg-chrome-elevated hover:text-white"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden xl:inline">Sign Out</span>
            </Button>

            {profileOpen ? (
              <div
                role="menu"
                aria-label="Account menu"
                className="absolute right-0 top-11 z-50 w-64 rounded-xl border border-border-strong bg-surface p-2 text-text-primary shadow-xl"
              >
                <div className="border-b border-border-subtle px-2.5 py-2">
                  <div className="truncate text-xs font-semibold text-text-primary">
                    {user.full_name || "AegisGraph Operator"}
                  </div>
                  <div className="truncate text-[11px] text-text-muted">{user.email}</div>
                  {activeWorkspace ? (
                    <div className="mt-1.5 flex items-center justify-between text-[11px]">
                      <span className="truncate text-text-secondary">{activeWorkspace.name}</span>
                      <StatusBadge label={activeRole ?? "member"} tone="info" />
                    </div>
                  ) : null}
                </div>
                <div className="mt-1 space-y-0.5">
                  <Link
                    to="/workspaces"
                    onClick={() => setProfileOpen(false)}
                    className="flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs text-text-secondary hover:bg-elevated hover:text-text-primary"
                  >
                    <Layers className="h-3.5 w-3.5" />
                    Manage Workspaces
                  </Link>
                  <Link
                    to="/workspaces/members"
                    onClick={() => setProfileOpen(false)}
                    className="flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs text-text-secondary hover:bg-elevated hover:text-text-primary"
                  >
                    <Users className="h-3.5 w-3.5" />
                    Members & RBAC
                  </Link>
                  <Link
                    to="/audit-logs"
                    onClick={() => setProfileOpen(false)}
                    className="flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs text-text-secondary hover:bg-elevated hover:text-text-primary"
                  >
                    <ScrollText className="h-3.5 w-3.5" />
                    Audit Logs
                  </Link>
                </div>
                <div className="mt-1.5 border-t border-border-subtle pt-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      setProfileOpen(false);
                      void logout();
                    }}
                    className="flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs font-medium text-status-unhealthy hover:bg-status-unhealthy/10"
                  >
                    <LogOut className="h-3.5 w-3.5" />
                    Sign out of session
                  </button>
                </div>
              </div>
            ) : null}
          </div>
        ) : null}
      </div>
    </header>
  );
}
