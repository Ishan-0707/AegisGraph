import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

import { EmptyState, ErrorState, LoadingState } from "./StateViews";

export interface DataTableColumn<T> {
  key: string;
  header: string;
  className?: string;
  render: (row: T) => ReactNode;
}

export interface DataTableProps<T> {
  columns: DataTableColumn<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  isLoading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  onRowClick?: (row: T) => void;
  activeRowKey?: string | null;
  emptyTitle?: string;
  emptyDescription?: string;
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  isLoading = false,
  error = null,
  onRetry,
  onRowClick,
  activeRowKey = null,
  emptyTitle = "No records available",
  emptyDescription = "No entries match the current view.",
}: DataTableProps<T>) {
  if (isLoading) {
    return <LoadingState label="Loading table records..." />;
  }

  if (error) {
    return <ErrorState message={error} onRetry={onRetry} />;
  }

  if (rows.length === 0) {
    return <EmptyState title={emptyTitle} description={emptyDescription} />;
  }

  return (
    <div className="overflow-x-auto rounded-xl border border-border-subtle bg-surface/90">
      <table className="w-full border-collapse text-left text-xs">
        <thead className="border-b border-border-subtle bg-elevated/95 text-[10px] font-semibold uppercase tracking-[0.12em] text-text-muted">
          <tr>
            {columns.map((col) => (
              <th key={col.key} className={cn("px-4 py-3 font-semibold", col.className)}>
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-border-subtle">
          {rows.map((row) => {
            const key = rowKey(row);
            const isActive = activeRowKey !== null && key === activeRowKey;
            return (
              <tr
                key={key}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                className={cn(
                  "transition-colors duration-100",
                  onRowClick && "cursor-pointer",
                  isActive
                    ? "bg-accent-primary/10 ring-1 ring-inset ring-accent-primary/30"
                    : "hover:bg-elevated/70",
                )}
              >
                {columns.map((col) => (
                  <td key={col.key} className={cn("px-4 py-3 text-text-secondary", col.className)}>
                    {col.render(row)}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
