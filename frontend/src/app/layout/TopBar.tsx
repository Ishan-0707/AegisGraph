import {
  Bell,
  CalendarDays,
  ChevronDown,
  Command,
  ExternalLink,
  Menu,
  RefreshCw,
  Search,
} from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";

import { StatusBadge, type BadgeTone } from "@/design-system/components";
import { useAuth } from "@/features/auth/AuthContext";
import { getApiBaseUrl } from "@/lib/api/client";
import type { HealthResponse } from "@/lib/api/system";
import { PLATFORM_NAV_ITEMS } from "../navigation";

export interface TopBarProps {
  onOpenMobileMenu: () => void;
  onToggleNotifications: () => void;
  onOpenCommandPalette: () => void;
  onRefreshHealth: () => void;
  health: HealthResponse | null;
  isLoading: boolean;
  error: string | null;
}

function connectivity(health: HealthResponse | null, loading: boolean, error: string | null): [string, BadgeTone] {
  if (loading && !health) return ["Checking", "info"];
  if (error || !health) return ["Offline", "unhealthy"];
  if (health.status === "healthy") return ["Connected", "healthy"];
  if (health.status === "degraded") return ["Degraded", "degraded"];
  return ["Unavailable", "unhealthy"];
}

function userInitials(name: string | null | undefined, email: string) {
  const words = (name || email).trim().split(/\s+/);
  return words.length > 1 ? `${words[0][0]}${words[1][0]}`.toUpperCase() : words[0].slice(0, 2).toUpperCase();
}

export function TopBar(props: TopBarProps) {
  const navigate = useNavigate();
  const { user, workspaces, activeWorkspace, activeRole, selectWorkspace, logout } = useAuth();
  const [query, setQuery] = useState("");
  const [focused, setFocused] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const usableWorkspaces = workspaces.filter((workspace) => !workspace.is_archived);
  const [connection, connectionTone] = connectivity(props.health, props.isLoading, props.error);

  const matches = useMemo(() => {
    const value = query.trim().toLowerCase();
    if (!value) return [];
    return PLATFORM_NAV_ITEMS.filter((item) => item.implemented &&
      (item.label.toLowerCase().includes(value) || item.summary.toLowerCase().includes(value))).slice(0, 5);
  }, [query]);
  const searchSuggestionsOpen = focused && matches.length > 0;

  function submitSearch(event: FormEvent) {
    event.preventDefault();
    if (matches[0]) navigate(matches[0].path);
    else if (/^CVE-/i.test(query.trim())) navigate(`/vulnerabilities?search=${encodeURIComponent(query.trim())}`);
    else if (query.trim()) navigate(`/assets?q=${encodeURIComponent(query.trim())}`);
    setQuery("");
  }

  return (
    <header className="sticky top-0 z-30 flex min-h-[68px] w-full items-center gap-3 border-b border-chrome-border bg-chrome-surface/95 px-4 backdrop-blur-md sm:px-6 lg:gap-5 lg:px-8">
      <button
        type="button"
        onClick={props.onOpenMobileMenu}
        aria-label="Open navigation menu"
        className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-chrome-border text-chrome-text-muted hover:bg-chrome-elevated lg:hidden"
      >
        <Menu className="h-4 w-4" />
      </button>

      <div className="hidden min-w-[205px] shrink-0 items-center gap-2.5 sm:flex">
        <div className="min-w-0">
          <div className="font-display text-[15px] font-semibold tracking-tight text-chrome-text">AegisGraph</div>
          <div className="text-[10px] tracking-wide text-chrome-text-muted">Cybersecurity Intelligence</div>
        </div>
      </div>

      <form onSubmit={submitSearch} className="relative min-w-[110px] max-w-[500px] flex-1">
        <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-chrome-text-muted" />
        <input
          type="search"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          onFocus={() => setFocused(true)}
          onBlur={() => setTimeout(() => setFocused(false), 120)}
          aria-label="Global search"
          placeholder="Search assets, vulnerabilities, findings..."
          className="h-9 w-full rounded-xl border border-chrome-border bg-chrome-bg/80 pl-9 pr-16 text-xs text-chrome-text placeholder:text-chrome-text-muted focus:border-emerald-400/40 focus:outline-none"
        />
        <button
          type="button"
          onClick={props.onOpenCommandPalette}
          aria-label="Open command palette"
          className="absolute right-2 top-1/2 -translate-y-1/2 rounded-md border border-chrome-border px-1.5 py-0.5 text-[10px] text-chrome-text-muted hover:text-chrome-text"
        >
          <span className="inline-flex items-center gap-1"><Command className="h-3 w-3" /> K</span>
        </button>
        <div
          className="aegis-disclosure absolute left-0 right-0 top-11 z-50 rounded-xl border border-chrome-border bg-chrome-elevated p-1.5 shadow-xl"
          data-open={searchSuggestionsOpen}
          aria-hidden={!searchSuggestionsOpen}
        >
          {matches.map((item) => (
            <button
              key={item.id}
              type="button"
              onMouseDown={() => { navigate(item.path); setQuery(""); }}
              className="flex w-full items-center justify-between rounded-lg px-3 py-2 text-left text-xs text-chrome-text hover:bg-white/[0.06]"
            >
              {item.label}<span className="text-[10px] text-chrome-text-muted">{item.path}</span>
            </button>
          ))}
        </div>
      </form>

      <div className="ml-auto flex shrink-0 items-center gap-2">
        <div className="hidden 2xl:block"><StatusBadge label={connection} tone={connectionTone} withDot /></div>
        <button
          type="button"
          onClick={props.onRefreshHealth}
          aria-label="Refresh backend connectivity"
          title="Refresh backend health"
          className="flex h-9 w-9 items-center justify-center rounded-lg text-chrome-text-muted hover:bg-chrome-elevated hover:text-chrome-text"
        >
          <RefreshCw className={`h-4 w-4 ${props.isLoading ? "animate-spin" : ""}`} />
        </button>
        {usableWorkspaces.length > 0 ? (
          <label className="hidden min-w-0 items-center gap-2 md:flex">
            <span className="sr-only">Active workspace</span>
            <select
              aria-label="Active workspace"
              value={activeWorkspace?.id ?? ""}
              onChange={(event) => selectWorkspace(event.target.value)}
              className="h-9 max-w-[190px] truncate rounded-xl border border-chrome-border bg-chrome-bg/70 px-2.5 text-xs font-medium text-chrome-text focus:border-emerald-400/40 focus:outline-none"
            >
              {usableWorkspaces.map((workspace) => (
                <option key={workspace.id} value={workspace.id}>{workspace.name} · {workspace.my_role}</option>
              ))}
            </select>
          </label>
        ) : null}
        <div className="hidden items-center gap-1.5 rounded-xl border border-chrome-border px-2.5 py-2 text-[11px] text-chrome-text-muted xl:flex">
          <CalendarDays className="h-3.5 w-3.5 text-accent-secondary" />
          {new Intl.DateTimeFormat(undefined, { weekday: "short", month: "short", day: "numeric" }).format(new Date())}
        </div>
        <a
          href={`${getApiBaseUrl()}/docs`}
          target="_blank"
          rel="noreferrer"
          aria-label="Open API documentation"
          title="API documentation"
          className="hidden h-9 w-9 items-center justify-center rounded-lg text-chrome-text-muted hover:bg-chrome-elevated hover:text-chrome-text 2xl:flex"
        >
          <ExternalLink className="h-4 w-4" />
        </a>
        <button
          type="button"
          onClick={props.onToggleNotifications}
          aria-label="Toggle notifications"
          className="relative flex h-9 w-9 items-center justify-center rounded-lg text-chrome-text-muted hover:bg-chrome-elevated hover:text-chrome-text"
        >
          <Bell className="h-4 w-4" />
          {props.error ? <span className="absolute right-2 top-2 h-1.5 w-1.5 rounded-full bg-status-unhealthy" /> : null}
        </button>
        {user ? (
          <div className="relative">
            <button
              type="button"
              onClick={() => setProfileOpen((current) => !current)}
              aria-label="User profile menu"
              aria-expanded={profileOpen}
              title={user.full_name || user.email}
              className="flex h-9 items-center gap-2 rounded-xl border border-chrome-border bg-chrome-bg/70 px-1.5 pr-2.5 text-chrome-text hover:bg-chrome-elevated"
            >
              <span className="flex h-7 w-7 items-center justify-center rounded-full bg-emerald-500/20 text-[10px] font-semibold text-emerald-200">{userInitials(user.full_name, user.email)}</span>
              <span className="hidden max-w-[110px] truncate text-xs sm:block">{user.full_name || user.email}</span>
              <ChevronDown className="hidden h-3 w-3 text-chrome-text-muted sm:block" />
            </button>
            <div
              className="aegis-disclosure absolute right-0 top-11 z-50 w-64 rounded-xl border border-chrome-border bg-chrome-elevated p-2 shadow-xl"
              data-open={profileOpen}
              aria-hidden={!profileOpen}
            >
              <div className="border-b border-chrome-border px-2.5 py-2">
                <div className="truncate text-xs font-semibold text-chrome-text">{user.full_name || "AegisGraph user"}</div>
                <div className="truncate text-[11px] text-chrome-text-muted">{user.email}</div>
                <div className="mt-2 truncate text-[10px] text-emerald-200">{activeWorkspace?.name} · {activeRole ?? "member"}</div>
              </div>
              <button type="button" onClick={() => void logout()} className="mt-1 flex w-full items-center rounded-lg px-2.5 py-2 text-left text-xs text-red-300 hover:bg-red-400/10">Sign out</button>
            </div>
          </div>
        ) : null}
      </div>
    </header>
  );
}
