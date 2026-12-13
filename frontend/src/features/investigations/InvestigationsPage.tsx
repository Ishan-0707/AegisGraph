import { useCallback, useEffect, useState } from "react";
import { FileSearch, FolderOpen, Plus, RefreshCw, ShieldAlert } from "lucide-react";
import { Link } from "react-router-dom";

import {
  Button,
  DataTable,
  ErrorState,
  LoadingState,
  MetricCard,
  PageHeader,
  StatusBadge,
  SurfaceCard,
  type BadgeTone,
  type DataTableColumn,
} from "@/design-system/components";
import { useAuth } from "@/features/auth/AuthContext";
import { ApiClientError } from "@/lib/api/client";
import {
  createInvestigation,
  fetchInvestigationOverview,
  fetchInvestigations,
  type InvestigationItem,
  type InvestigationOverviewResponse,
  type InvestigationPriority,
  type InvestigationSeverity,
} from "@/lib/api/investigations";

function sevTone(s: string): BadgeTone {
  if (s === "critical") return "critical";
  if (s === "high") return "high";
  if (s === "medium") return "medium";
  if (s === "low") return "low";
  return "neutral";
}

function statusTone(s: string): BadgeTone {
  if (s === "resolved" || s === "closed") return "healthy";
  if (s === "contained") return "info";
  if (s === "in_progress") return "medium";
  return "high";
}

export function InvestigationsPage() {
  const { activeWorkspace } = useAuth();
  const wsId = activeWorkspace?.id ?? "";
  const canManage = ["owner", "admin", "analyst"].includes(activeWorkspace?.my_role ?? "");

  const [overview, setOverview] = useState<InvestigationOverviewResponse | null>(null);
  const [items, setItems] = useState<InvestigationItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [search, setSearch] = useState("");

  // Create form
  const [showCreate, setShowCreate] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState<InvestigationSeverity>("high");
  const [priority, setPriority] = useState<InvestigationPriority>("p2");
  const [creating, setCreating] = useState(false);

  const loadData = useCallback(async () => {
    if (!wsId) return;
    setLoading(true);
    setError(null);
    try {
      const [ov, listRes] = await Promise.all([
        fetchInvestigationOverview(wsId),
        fetchInvestigations(wsId, {
          status: statusFilter || undefined,
          severity: severityFilter || undefined,
          search: search || undefined,
        }),
      ]);
      setOverview(ov);
      setItems(listRes.items);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load investigations.");
    } finally {
      setLoading(false);
    }
  }, [wsId, statusFilter, severityFilter, search]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!wsId || !canManage || title.trim().length < 3) return;
    setCreating(true);
    try {
      await createInvestigation(wsId, {
        title: title.trim(),
        description: description.trim(),
        severity,
        priority,
      });
      setTitle("");
      setDescription("");
      setShowCreate(false);
      await loadData();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to create investigation.");
    } finally {
      setCreating(false);
    }
  };

  const columns: DataTableColumn<InvestigationItem>[] = [
    {
      key: "title",
      header: "Investigation Case",
      className: "font-medium text-text-primary",
      render: (row) => (
        <Link to={`/investigations/${row.id}`} className="block hover:text-brand-600">
          <div className="font-semibold">{row.title}</div>
          <div className="line-clamp-1 text-xs text-text-muted">{row.description}</div>
        </Link>
      ),
    },
    {
      key: "severity",
      header: "Severity",
      render: (row) => <StatusBadge label={row.severity} tone={sevTone(row.severity)} />,
    },
    {
      key: "priority",
      header: "Priority",
      render: (row) => <span className="font-mono text-xs uppercase">{row.priority}</span>,
    },
    {
      key: "status",
      header: "Status",
      render: (row) => <StatusBadge label={row.status.replace("_", " ")} tone={statusTone(row.status)} />,
    },
    {
      key: "updated_at",
      header: "Updated",
      render: (row) => (
        <span className="text-xs text-text-muted">
          {new Date(row.updated_at).toLocaleDateString()}
        </span>
      ),
    },
    {
      key: "action",
      header: "",
      render: (row) => (
        <Link
          to={`/investigations/${row.id}`}
          className="text-xs font-medium text-brand-600 hover:underline"
        >
          Open Case →
        </Link>
      ),
    },
  ];

  if (loading && !overview) {
    return <LoadingState label="Loading workspace investigations..." />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Investigations"
        description="Case management linking canonical assets, vulnerabilities, attack paths, ML detections, simulations, and cryptographic evidence."
        actions={
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" onClick={() => void loadData()}>
              <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
              Refresh
            </Button>
            {canManage && (
              <Button size="sm" onClick={() => setShowCreate((v) => !v)}>
                <Plus className="mr-1.5 h-3.5 w-3.5" />
                Open Investigation
              </Button>
            )}
          </div>
        }
      />

      {error && <ErrorState title="Investigations Error" message={error} />}

      {overview && (
        <div className="grid gap-4 md:grid-cols-4">
          <MetricCard
            label="Total Cases"
            value={String(overview.total)}
            icon={<FolderOpen className="h-4 w-4" />}
          />
          <MetricCard
            label="Open / Active"
            value={String((overview.by_status.open ?? 0) + (overview.by_status.in_progress ?? 0))}
            icon={<FileSearch className="h-4 w-4" />}
          />
          <MetricCard
            label="Critical Severity"
            value={String(overview.by_severity.critical ?? 0)}
            icon={<ShieldAlert className="h-4 w-4" />}
          />
          <MetricCard
            label="Contained / Resolved"
            value={String(
              (overview.by_status.contained ?? 0) +
                (overview.by_status.resolved ?? 0) +
                (overview.by_status.closed ?? 0),
            )}
            icon={<FileSearch className="h-4 w-4" />}
          />
        </div>
      )}

      {showCreate && canManage && (
        <SurfaceCard title="Open New Investigation Case">
          <form onSubmit={(e) => void handleCreate(e)} className="grid gap-4 md:grid-cols-2">
            <div className="md:col-span-2">
              <label className="mb-1 block text-xs font-medium text-text-secondary">Title</label>
              <input
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. INC-2026-04: External KEV Exposure on Ledger Service"
                className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
              />
            </div>
            <div className="md:col-span-2">
              <label className="mb-1 block text-xs font-medium text-text-secondary">
                Scope & Summary
              </label>
              <textarea
                rows={3}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-text-secondary">Severity</label>
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value as InvestigationSeverity)}
                className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-text-secondary">Priority</label>
              <select
                value={priority}
                onChange={(e) => setPriority(e.target.value as InvestigationPriority)}
                className="w-full rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
              >
                <option value="p1">Immediate</option>
                <option value="p2">High</option>
                <option value="p3">Standard</option>
                <option value="p4">Low</option>
              </select>
            </div>
            <div className="flex gap-2 md:col-span-2">
              <Button type="submit" disabled={creating}>
                {creating ? "Opening..." : "Create Investigation"}
              </Button>
              <Button type="button" variant="secondary" onClick={() => setShowCreate(false)}>
                Cancel
              </Button>
            </div>
          </form>
        </SurfaceCard>
      )}

      <SurfaceCard
        title="Investigation Explorer"
        subtitle="Filter active and historical investigations across the workspace."
      >
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search investigation title..."
            className="w-64 rounded-md border border-border-subtle bg-elevated px-3 py-1.5 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
          />
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-md border border-border-subtle px-3 py-1.5 text-sm"
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="in_progress">In Progress</option>
            <option value="contained">Contained</option>
            <option value="resolved">Resolved</option>
            <option value="closed">Closed</option>
          </select>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-md border border-border-subtle px-3 py-1.5 text-sm"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>

        <DataTable
          columns={columns}
          rows={items}
          rowKey={(r) => r.id}
          emptyTitle="No Investigations Found"
          emptyDescription="Open a new investigation case to track findings, simulations, evidence, and response decisions."
        />
      </SurfaceCard>
    </div>
  );
}
