import { ChevronLeft, ChevronRight, Shield, X } from "lucide-react";
import { NavLink } from "react-router-dom";

import { cn } from "@/lib/utils";

import { PLATFORM_NAV_ITEMS, type NavItem } from "../navigation";

const GROUPS: NavItem["group"][] = ["Platform", "Workspace", "Intelligence", "Operations"];

export interface SidebarProps {
  collapsed: boolean;
  mobileOpen: boolean;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
}

export function Sidebar({
  collapsed,
  mobileOpen,
  onToggleCollapse,
  onCloseMobile,
}: SidebarProps) {
  const renderNavContent = (isCompact: boolean) => (
    <div className="flex h-full flex-col bg-chrome-bg text-chrome-text">
      <div className="flex h-14 items-center justify-between border-b border-chrome-border px-3.5">
        <div className="flex items-center gap-2.5 overflow-hidden">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-chrome-accent/50 bg-chrome-accent/15 text-chrome-accent">
            <Shield className="h-4 w-4" />
          </div>
          {!isCompact ? (
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold tracking-tight text-chrome-text">
                AegisGraph
              </div>
              <div className="truncate font-mono text-[10px] uppercase tracking-wider text-chrome-muted">
                Phase 5 · v0.1
              </div>
            </div>
          ) : null}
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="rounded p-1 text-chrome-muted hover:bg-chrome-elevated hover:text-chrome-text lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav aria-label="Primary navigation" className="flex-1 space-y-5 overflow-y-auto px-2.5 py-4">
        {GROUPS.map((group) => {
          const items = PLATFORM_NAV_ITEMS.filter((item) => item.group === group);
          return (
            <div key={group}>
              {!isCompact ? (
                <div className="mb-1.5 px-2 text-[10px] font-semibold uppercase tracking-widest text-chrome-muted">
                  {group}
                </div>
              ) : null}
              <ul className="space-y-0.5">
                {items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <li key={item.id}>
                      <NavLink
                        to={item.path}
                        end={item.path === "/"}
                        onClick={onCloseMobile}
                        title={isCompact ? item.label : undefined}
                        className={({ isActive }) =>
                          cn(
                            "flex items-center justify-between gap-2 rounded-md px-2.5 py-2 text-xs font-medium transition-colors",
                            isActive
                              ? "border border-chrome-accent/60 bg-chrome-accent/20 text-white"
                              : "border border-transparent text-chrome-muted hover:bg-chrome-elevated hover:text-chrome-text",
                            !item.implemented && "opacity-75",
                          )
                        }
                      >
                        <span className="flex min-w-0 items-center gap-2.5">
                          <Icon className="h-4 w-4 shrink-0" />
                          {!isCompact ? <span className="truncate">{item.label}</span> : null}
                        </span>
                        {!isCompact && !item.implemented ? (
                          <span className="shrink-0 rounded border border-chrome-border bg-chrome-elevated px-1.5 py-0.5 font-mono text-[9px] uppercase text-chrome-muted">
                            P{item.phase}
                          </span>
                        ) : null}
                      </NavLink>
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </nav>

      <div className="hidden border-t border-chrome-border p-2.5 lg:block">
        <button
          type="button"
          onClick={onToggleCollapse}
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          className="flex w-full items-center justify-center gap-2 rounded-md border border-chrome-border bg-chrome-surface px-2.5 py-1.5 text-xs text-chrome-muted transition-colors hover:bg-chrome-elevated hover:text-chrome-text"
        >
          {collapsed ? (
            <ChevronRight className="h-3.5 w-3.5" />
          ) : (
            <>
              <ChevronLeft className="h-3.5 w-3.5" />
              <span>Collapse Rail</span>
            </>
          )}
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop rail */}
      <aside
        className={cn(
          "hidden shrink-0 border-r border-chrome-border bg-chrome-bg lg:block",
          collapsed ? "w-16" : "w-64",
        )}
      >
        {renderNavContent(collapsed)}
      </aside>

      {/* Mobile slide-over drawer */}
      {mobileOpen ? (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-64 border-r border-chrome-border bg-chrome-bg">
            {renderNavContent(false)}
          </aside>
        </div>
      ) : null}
    </>
  );
}
