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
    <div className="overflow-x-auto rounded-md border border-border-subtle">
      <table className="w-full border-collapse text-left text-xs">
        <thead className="border-b border-border-subtle bg-elevated/80 text-[11px] uppercase tracking-wider text-text-muted">
          <tr>
            {columns.map((col) => (
              <th key={col.key} className={cn("px-3.5 py-2.5 font-medium", col.className)}>
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-border-subtle bg-surface">
          {rows.map((row) => (
            <tr
              key={rowKey(row)}
              className="transition-colors hover:bg-elevated/60"
            >
              {columns.map((col) => (
                <td key={col.key} className={cn("px-3.5 py-2.5 text-text-secondary", col.className)}>
                  {col.render(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
