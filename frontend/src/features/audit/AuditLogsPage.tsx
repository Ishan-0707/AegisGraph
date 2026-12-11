import { ShieldOff } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import {
  Button,
  DataTable,
  EmptyState,
  PageHeader,
  StatusBadge,
  SurfaceCard,
  type DataTableColumn,
} from "@/design-system/components";
import { fetchAuditLogs, type AuditLog, type AuditLogListResponse } from "@/lib/api/audit";

import { useAuth } from "../auth/AuthContext";

const COLUMNS: DataTableColumn<AuditLog>[] = [
  {
    key: "timestamp",
    header: "Timestamp (UTC)",
    className: "font-mono text-[11px] whitespace-nowrap",
    render: (row) => row.created_at,
  },
  {
    key: "action",
    header: "Action",
    className: "font-mono text-text-primary",
    render: (row) => row.action,
  },
  {
    key: "outcome",
    header: "Outcome",
    render: (row) => (
      <StatusBadge
        label={row.outcome}
        tone={
          row.outcome === "success"
            ? "healthy"
            : row.outcome === "denied"
              ? "degraded"
              : "unhealthy"
        }
        withDot
      />
    ),
  },
  {
    key: "actor",
    header: "Actor",
    render: (row) => row.actor_email || row.actor_user_id || "system",
  },
  {
    key: "resource",
    header: "Resource",
    className: "font-mono text-[11px]",
    render: (row) => `${row.resource_type}${row.resource_id ? `:${row.resource_id.slice(0, 8)}` : ""}`,
  },
  {
    key: "metadata",
    header: "Sanitized Metadata",
    className: "max-w-xs truncate font-mono text-[11px] text-text-muted",
    render: (row) => JSON.stringify(row.metadata_json),
  },
];

export function AuditLogsPage() {
  const { activeWorkspace, activeRole } = useAuth();

  const [data, setData] = useState<AuditLogListResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [actionFilter, setActionFilter] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [page, setPage] = useState(1);

  const canViewAudit = activeRole === "owner" || activeRole === "admin";

  const load = useCallback(async () => {
    if (!activeWorkspace || !canViewAudit) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetchAuditLogs(activeWorkspace.id, {
        action: actionFilter.trim() || undefined,
        outcome: outcomeFilter || undefined,
        page,
        page_size: 20,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load audit trail.");
    } finally {
      setLoading(false);
    }
  }, [actionFilter, activeWorkspace, canViewAudit, outcomeFilter, page]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Workspace Selected"
        description="Select a workspace to inspect its security audit trail."
      />
    );
  }

  if (!canViewAudit) {
    return (
      <div>
        <PageHeader
          title="Security Audit Logs"
          description={`Administrative and security event trail for ${activeWorkspace.name}.`}
          breadcrumbs={[
            { label: "AegisGraph", to: "/" },
            { label: "Audit Logs" },
          ]}
          badge={{ label: `Role: ${activeRole ?? "unknown"}`, tone: "degraded" }}
        />
        <SurfaceCard>
          <EmptyState
            icon={<ShieldOff className="h-4 w-4" />}
            title="Audit Trail Access Restricted"
            description="Audit log inspection requires Owner or Admin permissions in the active workspace. Analysts and Viewers cannot read workspace audit trails."
          />
        </SurfaceCard>
      </div>
    );
  }

  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  return (
    <div>
      <PageHeader
        title="Security Audit Logs"
        description={`Immutable security, authentication, RBAC, and asset event trail for ${activeWorkspace.name}.`}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Audit Logs" },
        ]}
        badge={{ label: "Owner / Admin Only", tone: "info" }}
      />

      <SurfaceCard
        title="Event Stream"
        subtitle={data ? `${data.total} recorded event${data.total === 1 ? "" : "s"}` : "Loading..."}
      >
        <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
          <input
            type="search"
            aria-label="Filter by action"
            value={actionFilter}
            onChange={(e) => {
              setActionFilter(e.target.value);
              setPage(1);
            }}
            placeholder="Filter action (e.g. asset.created, member.added)..."
            className="rounded-md border border-border-strong bg-elevated px-3 py-1.5 text-xs text-text-primary placeholder:text-text-muted focus:border-accent-primary focus:outline-none sm:col-span-2"
          />

          <select
            aria-label="Filter by outcome"
            value={outcomeFilter}
            onChange={(e) => {
              setOutcomeFilter(e.target.value);
              setPage(1);
            }}
            className="rounded-md border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          >
            <option value="">All Outcomes</option>
            <option value="success">Success</option>
            <option value="denied">Denied</option>
            <option value="failure">Failure</option>
          </select>
        </div>

        <DataTable
          columns={COLUMNS}
          rows={data?.items ?? []}
          rowKey={(r) => r.id}
          isLoading={loading}
          error={error}
          onRetry={() => void load()}
          emptyTitle="No Audit Events"
          emptyDescription="No events match your current filters."
        />

        {data && data.total > 0 ? (
          <div className="mt-4 flex items-center justify-between text-xs text-text-secondary">
            <span>
              Page {data.page} of {totalPages}
            </span>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </Button>
            </div>
          </div>
        ) : null}
      </SurfaceCard>
    </div>
  );
}
