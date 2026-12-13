import { AlertTriangle, Archive, Boxes, Edit3, Plus, Search, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import {
  Button,
  DataTable,
  EmptyState,
  ErrorState,
  MetricCard,
  PageHeader,
  StatusBadge,
  SurfaceCard,
  type BadgeTone,
  type DataTableColumn,
} from "@/design-system/components";
import {
  ASSET_ENVIRONMENT_LABELS,
  ASSET_TYPE_LABELS,
  createAsset,
  deleteOrArchiveAsset,
  fetchAssets,
  updateAsset,
  type Asset,
  type AssetCriticality,
  type AssetEnvironment,
  type AssetListResponse,
  type AssetPayload,
  type AssetType,
} from "@/lib/api/assets";

import { useAuth } from "../auth/AuthContext";
import { AssetFormModal } from "./AssetFormModal";

function criticalityTone(c: AssetCriticality): BadgeTone {
  return c;
}

export function AssetsPage() {
  const { activeWorkspace, activeRole, refreshWorkspaces } = useAuth();
  const [searchParams] = useSearchParams();
  const urlSearch = searchParams.get("q") ?? "";

  const [data, setData] = useState<AssetListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState(urlSearch);
  const [assetType, setAssetType] = useState<AssetType | "">("");
  const [environment, setEnvironment] = useState<AssetEnvironment | "">("");
  const [criticality, setCriticality] = useState<AssetCriticality | "">("");
  const [includeArchived, setIncludeArchived] = useState(false);
  const [page, setPage] = useState(1);

  const [modalOpen, setModalOpen] = useState(false);
  const [editingAsset, setEditingAsset] = useState<Asset | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    setSearch(urlSearch);
    setPage(1);
  }, [urlSearch]);

  const canWrite = activeRole === "owner" || activeRole === "admin" || activeRole === "analyst";

  const load = useCallback(async () => {
    if (!activeWorkspace) return;
    setLoading(true);
    setError(null);
    try {
      const res = await fetchAssets(activeWorkspace.id, {
        q: search.trim() || undefined,
        asset_type: assetType,
        environment,
        criticality,
        include_archived: includeArchived,
        page,
        page_size: 10,
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load workspace assets.");
    } finally {
      setLoading(false);
    }
  }, [activeWorkspace, assetType, criticality, environment, includeArchived, page, search]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Active Workspace"
        description="Select or create a workspace to manage registered security assets."
      />
    );
  }

  const handleSaveAsset = async (payload: AssetPayload) => {
    if (editingAsset) {
      await updateAsset(activeWorkspace.id, editingAsset.id, payload);
    } else {
      await createAsset(activeWorkspace.id, payload);
    }
    await Promise.all([load(), refreshWorkspaces(activeWorkspace.id)]);
  };

  const handleArchiveOrDelete = async (asset: Asset, permanent: boolean) => {
    setActionError(null);
    try {
      await deleteOrArchiveAsset(activeWorkspace.id, asset.id, permanent);
      await Promise.all([load(), refreshWorkspaces(activeWorkspace.id)]);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Unable to update asset.");
    }
  };

  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  const columns: DataTableColumn<Asset>[] = [
    {
      key: "name",
      header: "Asset",
      render: (a) => (
        <div>
          <Link
            to={`/assets/${a.id}`}
            className="font-medium text-text-primary hover:text-accent-primary hover:underline"
          >
            {a.name}
          </Link>
          <div className="font-mono text-[11px] text-text-muted">
            {a.hostname || a.ip_address || "No host/IP assigned"}
          </div>
        </div>
      ),
    },
    {
      key: "category",
      header: "Category",
      render: (a) => (
        <StatusBadge label={ASSET_TYPE_LABELS[a.asset_type]} tone="neutral" />
      ),
    },
    {
      key: "environment",
      header: "Environment",
      render: (a) => (
        <span className="font-mono text-[11px] uppercase text-text-secondary">
          {ASSET_ENVIRONMENT_LABELS[a.environment]}
        </span>
      ),
    },
    {
      key: "criticality",
      header: "Criticality",
      render: (a) => (
        <StatusBadge label={a.criticality} tone={criticalityTone(a.criticality)} withDot />
      ),
    },
    {
      key: "owner",
      header: "Business Owner",
      render: (a) => a.business_owner || "—",
    },
    {
      key: "actions",
      header: "Actions",
      className: "text-right",
      render: (a) =>
        canWrite ? (
          <div className="inline-flex items-center gap-1.5">
            <Button
              size="sm"
              variant="ghost"
              aria-label={`Edit ${a.name}`}
              onClick={() => {
                setEditingAsset(a);
                setModalOpen(true);
              }}
            >
              <Edit3 className="h-3.5 w-3.5" />
            </Button>
            {!a.is_archived ? (
              <Button
                size="sm"
                variant="ghost"
                aria-label={`Archive ${a.name}`}
                onClick={() => void handleArchiveOrDelete(a, false)}
                title="Archive asset"
              >
                <Archive className="h-3.5 w-3.5" />
              </Button>
            ) : (
              <Button
                size="sm"
                variant="danger"
                aria-label={`Delete ${a.name}`}
                onClick={() => void handleArchiveOrDelete(a, true)}
                title="Delete asset permanently"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            )}
          </div>
        ) : (
          <span className="text-[11px] text-text-muted">Read-only</span>
        ),
    },
  ];

  const summary = data?.summary;

  return (
    <div>
      <PageHeader
        title="Asset Inventory"
        description={`Manually registered security assets in ${activeWorkspace.name}.`}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Asset Inventory" },
        ]}
        badge={{ label: `Role: ${activeRole ?? "viewer"}`, tone: "info" }}
        actions={
          canWrite ? (
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setEditingAsset(null);
                setModalOpen(true);
              }}
            >
              <Plus className="h-3.5 w-3.5" />
              Register Asset
            </Button>
          ) : null
        }
      />

      {actionError ? (
        <div className="mb-4">
          <ErrorState title="Asset Operation Failed" message={actionError} />
        </div>
      ) : null}

      <section className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <MetricCard
          label="Active Assets"
          value={String(summary?.total_active ?? 0)}
          detail={`Scoped to ${activeWorkspace.name}`}
          icon={<Boxes className="h-4 w-4" />}
        />
        <MetricCard
          label="Critical Assets"
          value={String(summary?.by_criticality?.critical ?? 0)}
          statusLabel={(summary?.by_criticality?.critical ?? 0) > 0 ? "critical" : "none"}
          statusTone={(summary?.by_criticality?.critical ?? 0) > 0 ? "critical" : "neutral"}
          detail={`${summary?.by_criticality?.high ?? 0} high criticality`}
          icon={<AlertTriangle className="h-4 w-4" />}
        />
        <MetricCard
          label="Production Assets"
          value={String(summary?.by_environment?.production ?? 0)}
          detail={`${summary?.by_environment?.staging ?? 0} staging · ${summary?.by_environment?.development ?? 0} dev`}
        />
        <MetricCard
          label="Archived Assets"
          value={String(summary?.total_archived ?? 0)}
          detail="Retained outside active inventory"
        />
      </section>

      <SurfaceCard
        title="Registered Assets"
        subtitle={data ? `${data.total} matching asset${data.total === 1 ? "" : "s"}` : "Loading..."}
      >
        <div className="mb-4 grid grid-cols-1 gap-3 md:grid-cols-5">
          <div className="relative md:col-span-2">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-text-muted" />
            <input
              type="search"
              aria-label="Search assets"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search name, hostname, IP, or owner..."
              className="w-full rounded-md border border-border-strong bg-elevated py-1.5 pl-8 pr-3 text-xs text-text-primary placeholder:text-text-muted focus:border-accent-primary focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter by category"
            value={assetType}
            onChange={(e) => {
              setAssetType(e.target.value as AssetType | "");
              setPage(1);
            }}
            className="rounded-md border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          >
            <option value="">All Categories</option>
            {(Object.keys(ASSET_TYPE_LABELS) as AssetType[]).map((t) => (
              <option key={t} value={t}>
                {ASSET_TYPE_LABELS[t]}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by environment"
            value={environment}
            onChange={(e) => {
              setEnvironment(e.target.value as AssetEnvironment | "");
              setPage(1);
            }}
            className="rounded-md border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          >
            <option value="">All Environments</option>
            {(Object.keys(ASSET_ENVIRONMENT_LABELS) as AssetEnvironment[]).map((env) => (
              <option key={env} value={env}>
                {ASSET_ENVIRONMENT_LABELS[env]}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by criticality"
            value={criticality}
            onChange={(e) => {
              setCriticality(e.target.value as AssetCriticality | "");
              setPage(1);
            }}
            className="rounded-md border border-border-strong bg-elevated px-2.5 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          >
            <option value="">All Criticalities</option>
            <option value="critical">CRITICAL</option>
            <option value="high">HIGH</option>
            <option value="medium">MEDIUM</option>
            <option value="low">LOW</option>
          </select>
        </div>

        <div className="mb-3 flex items-center justify-between text-xs text-text-secondary">
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={includeArchived}
              onChange={(e) => {
                setIncludeArchived(e.target.checked);
                setPage(1);
              }}
              className="rounded border-border-strong bg-elevated accent-accent-primary"
            />
            Include archived assets
          </label>
        </div>

        <DataTable
          columns={columns}
          rows={data?.items ?? []}
          rowKey={(a) => a.id}
          isLoading={loading}
          error={error}
          onRetry={() => void load()}
          emptyTitle="No Registered Assets"
          emptyDescription="Register servers, databases, repositories, cloud resources, or applications in this workspace."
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

      <AssetFormModal
        open={modalOpen}
        initialAsset={editingAsset}
        onClose={() => setModalOpen(false)}
        onSubmit={handleSaveAsset}
      />
    </div>
  );
}
