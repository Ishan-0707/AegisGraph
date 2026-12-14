import { LogOut, Settings, X } from "lucide-react";
import { NavLink } from "react-router-dom";

import { BrandMark } from "@/design-system/components";
import { useAuth } from "@/features/auth/AuthContext";
import { cn } from "@/lib/utils";

import { PLATFORM_NAV_ITEMS } from "../navigation";

export interface SidebarProps {
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function Sidebar({ mobileOpen, onCloseMobile }: SidebarProps) {
  const { logout } = useAuth();

  const rail = (
    <div className="flex h-full flex-col bg-chrome-bg text-chrome-text">
      <div className="flex h-[68px] w-full shrink-0 items-center border-b border-chrome-border px-6">
        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-emerald-300/20 bg-emerald-400/10 text-accent-primary">
          <BrandMark className="h-6 w-6" />
        </div>
        <div className="ml-3 min-w-0 leading-tight">
          <div className="truncate text-sm font-semibold tracking-[-0.01em] text-chrome-text">
            AegisGraph
          </div>
          <div className="mt-0.5 truncate text-[10px] font-medium text-chrome-text-muted">
            Cybersecurity Intelligence
          </div>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="absolute right-3 top-4 rounded-md bg-chrome-elevated p-1.5 lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <nav aria-label="Primary navigation" className="min-h-0 w-full flex-1 space-y-1 overflow-y-auto px-3 py-4">
        {PLATFORM_NAV_ITEMS.map((item, index) => {
          const Icon = item.icon;
          const groupStart = index === 0 || PLATFORM_NAV_ITEMS[index - 1].group !== item.group;
          return (
            <div
              key={item.id}
              className={groupStart && index > 0 ? "mt-3 border-t border-chrome-border pt-3" : ""}
            >
              {groupStart ? (
                <div className="px-3 pb-1 text-[9px] font-semibold uppercase tracking-[0.14em] text-chrome-text-muted/70">
                  {item.group}
                </div>
              ) : null}
              <NavLink
                to={item.path}
                end={item.path === "/"}
                onClick={onCloseMobile}
                title={item.label}
                aria-label={item.label}
                className={({ isActive }) =>
                  cn(
                    "aegis-nav-link group relative flex h-11 w-full items-center justify-start gap-3 rounded-xl px-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-300",
                    isActive
                      ? "bg-emerald-400/15 text-emerald-300 shadow-[0_0_18px_-8px_rgba(67,200,148,.55)]"
                      : "text-chrome-text-muted hover:bg-white/[0.06] hover:text-chrome-text",
                    !item.implemented && "opacity-55",
                  )
                }
              >
                {({ isActive }) => (
                  <>
                    <span
                      aria-hidden="true"
                      className={cn(
                        "aegis-nav-indicator absolute left-0 h-6 w-0.5 origin-center rounded-r bg-emerald-300",
                        isActive && "is-active",
                      )}
                    />
                    <Icon className="h-[18px] w-[18px]" strokeWidth={1.8} />
                    <span className="whitespace-nowrap text-sm font-medium">
                      {item.sidebarLabel}
                    </span>
                  </>
                )}
              </NavLink>
            </div>
          );
        })}
      </nav>

      <div className="flex w-full shrink-0 flex-col gap-1 border-t border-chrome-border px-3 py-3">
        <NavLink
          to="/workspaces/settings"
          title="Workspace settings"
          aria-label="Workspace settings"
          onClick={onCloseMobile}
          className={({ isActive }) => cn("aegis-nav-link group relative flex h-10 w-full items-center justify-start gap-3 rounded-xl px-3 text-chrome-text-muted hover:bg-white/[0.06] hover:text-chrome-text", isActive && "bg-emerald-400/15 text-emerald-300")}
        >
          {({ isActive }) => (
            <>
              <span
                aria-hidden="true"
                className={cn(
                  "aegis-nav-indicator absolute left-0 h-6 w-0.5 rounded-r bg-emerald-300",
                  isActive && "is-active",
                )}
              />
              <Settings className="h-[18px] w-[18px]" strokeWidth={1.8} />
              <span className="whitespace-nowrap text-sm font-medium">Settings</span>
            </>
          )}
        </NavLink>
        <button
          type="button"
          onClick={() => void logout()}
          title="Sign out"
          aria-label="Sign out"
          className="flex h-10 w-full items-center justify-start gap-3 rounded-xl px-3 text-chrome-text-muted hover:bg-red-400/10 hover:text-red-300"
        >
          <LogOut className="h-[18px] w-[18px]" strokeWidth={1.8} />
        </button>
      </div>
    </div>
  );

  return (
    <>
      <aside className="fixed inset-y-0 left-0 z-40 hidden w-[240px] border-r border-chrome-border lg:block">
        {rail}
      </aside>
      <div
        className="aegis-mobile-nav fixed inset-0 z-50 flex lg:hidden"
        data-open={mobileOpen}
        aria-hidden={!mobileOpen}
      >
          <button type="button" className="fixed inset-0 bg-black/70" onClick={onCloseMobile} aria-label="Close navigation backdrop" />
          <aside className="aegis-mobile-nav-panel relative z-10 w-[240px] border-r border-chrome-border">{rail}</aside>
      </div>
    </>
  );
}
