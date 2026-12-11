import { Archive, ArrowLeft, Edit3, RotateCcw, Trash2 } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import {
  Button,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  StatusBadge,
  SurfaceCard,
} from "@/design-system/components";
import {
  ASSET_ENVIRONMENT_LABELS,
  ASSET_TYPE_LABELS,
  deleteOrArchiveAsset,
  fetchAssetDetail,
  updateAsset,
  type Asset,
  type AssetPayload,
} from "@/lib/api/assets";

import { useAuth } from "../auth/AuthContext";
import { AssetFormModal } from "./AssetFormModal";

export function AssetDetailPage() {
  const { assetId } = useParams<{ assetId: string }>();
  const navigate = useNavigate();
  const { activeWorkspace, activeRole, refreshWorkspaces } = useAuth();

  const [asset, setAsset] = useState<Asset | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [editOpen, setEditOpen] = useState(false);

  const canWrite = activeRole === "owner" || activeRole === "admin" || activeRole === "analyst";

  const load = useCallback(async () => {
    if (!activeWorkspace || !assetId) return;
    setLoading(true);
    setError(null);
    try {
      const detail = await fetchAssetDetail(activeWorkspace.id, assetId);
      setAsset(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Asset could not be retrieved.");
    } finally {
      setLoading(false);
    }
  }, [activeWorkspace, assetId]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Workspace Selected"
        description="Select a workspace to inspect asset details."
      />
    );
  }

  const handleUpdate = async (payload: AssetPayload) => {
    if (!asset) return;
    const updated = await updateAsset(activeWorkspace.id, asset.id, payload);
    setAsset(updated);
    await refreshWorkspaces(activeWorkspace.id);
  };

  const handleArchiveToggle = async () => {
    if (!asset) return;
    const updated = await updateAsset(activeWorkspace.id, asset.id, {
      is_archived: !asset.is_archived,
    });
    setAsset(updated);
    await refreshWorkspaces(activeWorkspace.id);
  };

  const handlePermanentDelete = async () => {
    if (!asset) return;
    await deleteOrArchiveAsset(activeWorkspace.id, asset.id, true);
    await refreshWorkspaces(activeWorkspace.id);
    navigate("/assets", { replace: true });
  };

  return (
    <div>
      <PageHeader
        title={asset?.name ?? "Asset Detail"}
        description={asset?.description || "Workspace-scoped asset metadata and boundary attributes."}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Asset Inventory", to: "/assets" },
          { label: asset?.name ?? "Detail" },
        ]}
        badge={
          asset
            ? { label: asset.criticality, tone: asset.criticality }
            : undefined
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Link
              to="/assets"
              className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border-strong bg-elevated px-3 text-xs font-medium text-text-primary hover:bg-interactive"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Back
            </Link>
            {canWrite && asset ? (
              <>
                <Button size="sm" variant="primary" onClick={() => setEditOpen(true)}>
                  <Edit3 className="h-3.5 w-3.5" />
                  Edit
                </Button>
                <Button size="sm" variant="secondary" onClick={() => void handleArchiveToggle()}>
                  {asset.is_archived ? (
                    <>
                      <RotateCcw className="h-3.5 w-3.5" />
                      Restore
                    </>
                  ) : (
                    <>
                      <Archive className="h-3.5 w-3.5" />
                      Archive
                    </>
                  )}
                </Button>
                <Button size="sm" variant="danger" onClick={() => void handlePermanentDelete()}>
                  <Trash2 className="h-3.5 w-3.5" />
                  Delete
                </Button>
              </>
            ) : null}
          </div>
        }
      />

      {loading ? (
        <LoadingState label="Loading asset details..." />
      ) : error ? (
        <ErrorState title="Asset Unavailable" message={error} onRetry={() => void load()} />
      ) : asset ? (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <SurfaceCard title="Technical Identifiers" subtitle={`Asset ID: ${asset.id}`}>
            <dl className="divide-y divide-border-subtle text-xs">
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Category</dt>
                <dd>
                  <StatusBadge label={ASSET_TYPE_LABELS[asset.asset_type]} tone="neutral" />
                </dd>
              </div>
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Hostname / Identifier</dt>
                <dd className="font-mono text-text-primary">{asset.hostname || "—"}</dd>
              </div>
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">IP Address</dt>
                <dd className="font-mono text-text-primary">{asset.ip_address || "—"}</dd>
              </div>
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Operating System</dt>
                <dd className="text-text-primary">{asset.operating_system || "—"}</dd>
              </div>
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Status</dt>
                <dd>
                  <StatusBadge
                    label={asset.is_archived ? "Archived" : "Active"}
                    tone={asset.is_archived ? "degraded" : "healthy"}
                    withDot
                  />
                </dd>
              </div>
            </dl>
          </SurfaceCard>

          <SurfaceCard title="Governance & Ownership" subtitle="Workspace classification & tags">
            <dl className="divide-y divide-border-subtle text-xs">
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Environment</dt>
                <dd className="font-mono uppercase text-text-primary">
                  {ASSET_ENVIRONMENT_LABELS[asset.environment]}
                </dd>
              </div>
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Criticality</dt>
                <dd>
                  <StatusBadge label={asset.criticality} tone={asset.criticality} withDot />
                </dd>
              </div>
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Business Owner</dt>
                <dd className="text-text-primary">{asset.business_owner || "—"}</dd>
              </div>
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Created</dt>
                <dd className="font-mono text-text-muted">{asset.created_at}</dd>
              </div>
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Last Updated</dt>
                <dd className="font-mono text-text-muted">{asset.updated_at}</dd>
              </div>
              <div className="pt-3">
                <dt className="mb-2 text-text-secondary">Tags</dt>
                <dd className="flex flex-wrap gap-1.5">
                  {asset.tags.length > 0 ? (
                    asset.tags.map((tag) => (
                      <StatusBadge key={tag} label={tag} tone="info" />
                    ))
                  ) : (
                    <span className="text-text-muted">No tags assigned</span>
                  )}
                </dd>
              </div>
            </dl>
          </SurfaceCard>
        </div>
      ) : null}

      <AssetFormModal
        open={editOpen}
        initialAsset={asset}
        onClose={() => setEditOpen(false)}
        onSubmit={handleUpdate}
      />
    </div>
  );
}
