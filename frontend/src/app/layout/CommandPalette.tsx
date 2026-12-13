import { Command, CornerDownLeft, Search, ShieldAlert, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";

import { useAuth } from "@/features/auth/AuthContext";

import { PLATFORM_NAV_ITEMS } from "../navigation";

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
}

export function CommandPalette({ open, onClose }: CommandPaletteProps) {
  const navigate = useNavigate();
  const { workspaces, activeWorkspace, selectWorkspace } = useAuth();
  const [query, setQuery] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) {
      setQuery("");
      return;
    }
    inputRef.current?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  const filteredNav = useMemo(() => {
    const q = query.trim().toLowerCase();
    return PLATFORM_NAV_ITEMS.filter(
      (item) =>
        item.implemented &&
        (!q ||
          item.label.toLowerCase().includes(q) ||
          item.summary.toLowerCase().includes(q) ||
          item.path.toLowerCase().includes(q) ||
          item.group.toLowerCase().includes(q)),
    ).slice(0, 10);
  }, [query]);

  const isCveQuery = /^cve-\d{4}-\d+/i.test(query.trim());

  return (
    <div
      className="aegis-command-overlay fixed inset-0 z-50 flex items-start justify-center bg-black/70 px-4 pt-20 backdrop-blur-sm"
      data-open={open}
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
      aria-hidden={!open}
      onClick={onClose}
    >
      <div
        className="aegis-command-panel aegis-panel w-full max-w-xl overflow-hidden rounded-2xl border border-accent-primary/35 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-border-subtle px-4 py-3">
          <Command className="h-4 w-4 text-accent-primary" />
          <input
            type="text"
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                if (isCveQuery) {
                  navigate(`/vulnerabilities?search=${encodeURIComponent(query.trim())}`);
                  onClose();
                } else if (filteredNav.length > 0) {
                  navigate(filteredNav[0].path);
                  onClose();
                }
              }
            }}
            placeholder="Jump to module, route, or search CVE-YYYY-NNNN..."
            className="flex-1 border-none bg-transparent text-sm text-text-primary focus:outline-none focus:ring-0"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="rounded-md p-1 text-text-muted hover:bg-elevated hover:text-text-primary"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="max-h-96 overflow-y-auto p-2.5">
          {isCveQuery ? (
            <button
              type="button"
              onClick={() => {
                navigate(`/vulnerabilities?search=${encodeURIComponent(query.trim())}`);
                onClose();
              }}
              className="mb-2 flex w-full items-center justify-between rounded-xl border border-severity-high/35 bg-severity-high/10 px-3 py-2.5 text-left text-xs text-text-primary hover:bg-severity-high/20"
            >
              <span className="inline-flex items-center gap-2 font-medium">
                <ShieldAlert className="h-4 w-4 text-severity-high" />
                Search Vulnerability Intelligence for{" "}
                <span className="font-mono font-semibold text-amber-300">{query.trim().toUpperCase()}</span>
              </span>
              <CornerDownLeft className="h-3.5 w-3.5 text-text-muted" />
            </button>
          ) : null}

          <div className="px-2 py-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-text-muted">
            Modules &amp; Workbenches
          </div>
          <div className="space-y-0.5">
            {filteredNav.length === 0 ? (
              <div className="flex items-center gap-2 px-3 py-4 text-xs text-text-muted">
                <Search className="h-3.5 w-3.5" />
                No matching platform module found.
              </div>
            ) : (
              filteredNav.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      navigate(item.path);
                      onClose();
                    }}
                    className="flex w-full items-center justify-between rounded-xl px-3 py-2 text-left transition-colors hover:bg-interactive/80"
                  >
                    <div className="flex min-w-0 items-center gap-3">
                      <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-border-subtle bg-elevated text-accent-primary">
                        <Icon className="h-3.5 w-3.5" />
                      </span>
                      <div className="min-w-0">
                        <div className="truncate text-xs font-semibold text-text-primary">
                          {item.label}
                        </div>
                        <div className="truncate text-[11px] text-text-muted">{item.summary}</div>
                      </div>
                    </div>
                    <span className="ml-2 shrink-0 rounded border border-border-subtle bg-elevated px-1.5 py-0.5 font-mono text-[10px] text-text-muted">
                      {item.path}
                    </span>
                  </button>
                );
              })
            )}
          </div>

          {workspaces.filter((w) => !w.is_archived).length > 1 ? (
            <div className="mt-3 border-t border-border-subtle pt-2.5">
              <div className="px-2 py-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-text-muted">
                Switch Workspace Tenant
              </div>
              <div className="flex flex-wrap gap-1.5 px-2 pt-1">
                {workspaces
                  .filter((w) => !w.is_archived)
                  .map((ws) => (
                    <button
                      key={ws.id}
                      type="button"
                      onClick={() => {
                        selectWorkspace(ws.id);
                        onClose();
                      }}
                      className={`rounded-lg border px-2.5 py-1 text-xs transition-colors ${
                        ws.id === activeWorkspace?.id
                          ? "border-accent-primary/50 bg-accent-primary/15 text-cyan-200"
                          : "border-border-subtle bg-elevated text-text-secondary hover:border-border-strong"
                      }`}
                    >
                      {ws.name}
                    </button>
                  ))}
              </div>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
