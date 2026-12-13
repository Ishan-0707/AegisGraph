import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

export interface TabItem {
  id: string;
  label: string;
  count?: number;
  icon?: ReactNode;
}

export interface TabsProps {
  tabs: TabItem[];
  activeTab: string;
  onChange: (tabId: string) => void;
  className?: string;
}

export function Tabs({ tabs, activeTab, onChange, className }: TabsProps) {
  return (
    <div
      role="tablist"
      className={cn(
        "inline-flex flex-wrap items-center gap-1 rounded-xl border border-border-subtle bg-elevated/80 p-1",
        className,
      )}
    >
      {tabs.map((tab) => {
        const selected = tab.id === activeTab;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={selected}
            onClick={() => onChange(tab.id)}
            className={cn(
              "aegis-tab inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium",
              selected
                ? "border border-accent-primary/35 bg-interactive text-white shadow-[0_0_16px_-6px_rgba(34,211,238,0.45)]"
                : "border border-transparent text-text-muted hover:bg-surface/80 hover:text-text-primary",
            )}
          >
            {tab.icon}
            <span>{tab.label}</span>
            {typeof tab.count === "number" ? (
              <span
                className={cn(
                  "rounded-md px-1.5 py-0.5 font-mono text-[10px] tabular-nums",
                  selected
                    ? "bg-accent-primary/20 text-cyan-300"
                    : "bg-surface text-text-muted",
                )}
              >
                {tab.count}
              </span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}
