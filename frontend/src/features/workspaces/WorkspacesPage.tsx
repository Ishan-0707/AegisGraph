import { Archive, Check, FolderPlus, Layers, Settings, Users } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";

import {
  Button,
  EmptyState,
  ErrorState,
  PageHeader,
  StatusBadge,
  SurfaceCard,
} from "@/design-system/components";
import { createWorkspace, deleteOrArchiveWorkspace } from "@/lib/api/workspaces";

import { useAuth } from "../auth/AuthContext";

export function WorkspacesPage() {
  const {
    workspaces,
    activeWorkspace,
    selectWorkspace,
    makeDefaultWorkspace,
    refreshWorkspaces,
  } = useAuth();

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [setAsDefault, setSetAsDefault] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    setSubmitting(true);
    try {
      const created = await createWorkspace({
        name: name.trim(),
        description: description.trim() || undefined,
        set_as_default: setAsDefault,
      });
      await refreshWorkspaces(created.id);
      setName("");
      setDescription("");
      setSuccess(`Workspace "${created.name}" created.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create workspace.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleSetDefault = async (wsId: string) => {
    setError(null);
    setSuccess(null);
    try {
      await makeDefaultWorkspace(wsId);
      setSuccess("Default workspace updated.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to update default workspace.");
    }
  };

  const handleArchive = async (wsId: string, wsName: string) => {
    setError(null);
    setSuccess(null);
    try {
      await deleteOrArchiveWorkspace(wsId, false);
      await refreshWorkspaces();
      setSuccess(`Workspace "${wsName}" archived.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to archive workspace.");
    }
  };

  return (
    <div>
      <PageHeader
        title="Workspaces"
        description="Manage isolated security tenant boundaries, switch active workspace context, and configure your default workspace."
        breadcrumbs={[{ label: "AegisGraph", to: "/" }, { label: "Workspaces" }]}
        badge={{ label: `${workspaces.filter((w) => !w.is_archived).length} Active`, tone: "info" }}
      />

      {error ? (
        <div className="mb-4">
          <ErrorState title="Workspace Operation Failed" message={error} />
        </div>
      ) : null}

      {success ? (
        <div className="mb-4 rounded-lg border border-status-healthy/40 bg-status-healthy/10 px-4 py-2.5 text-xs text-status-healthy">
          {success}
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <SurfaceCard
          title="Create Workspace"
          subtitle="Provision a new tenant boundary (you become Owner)"
          className="lg:col-span-1"
        >
          <form onSubmit={handleCreate} className="space-y-3.5">
            <div>
              <label htmlFor="ws-name" className="mb-1 block text-xs font-medium text-text-secondary">
                Workspace Name
              </label>
              <input
                id="ws-name"
                type="text"
                required
                minLength={2}
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Cloud Production"
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary placeholder:text-text-muted focus:border-accent-primary focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="ws-desc" className="mb-1 block text-xs font-medium text-text-secondary">
                Description
              </label>
              <textarea
                id="ws-desc"
                rows={3}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Production Kubernetes & SaaS perimeter assets"
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary placeholder:text-text-muted focus:border-accent-primary focus:outline-none"
              />
            </div>

            <label className="flex items-center gap-2 text-xs text-text-secondary">
              <input
                type="checkbox"
                checked={setAsDefault}
                onChange={(e) => setSetAsDefault(e.target.checked)}
                className="rounded border-border-strong bg-elevated accent-accent-primary"
              />
              Set as default workspace on sign-in
            </label>

            <Button type="submit" variant="primary" className="w-full" disabled={submitting}>
              <FolderPlus className="h-3.5 w-3.5" />
              {submitting ? "Creating..." : "Create Workspace"}
            </Button>
          </form>
        </SurfaceCard>

        <SurfaceCard
          title="Your Workspaces"
          subtitle="Select an active workspace or jump to settings & RBAC members"
          className="lg:col-span-2"
        >
          {workspaces.length === 0 ? (
            <EmptyState
              icon={<Layers className="h-4 w-4" />}
              title="No Workspaces Found"
              description="Create your first security workspace to register and isolate assets."
            />
          ) : (
            <div className="space-y-3">
              {workspaces.map((ws) => {
                const isActive = activeWorkspace?.id === ws.id;
                return (
                  <div
                    key={ws.id}
                    className={`rounded-lg border p-4 transition-colors ${
                      isActive
                        ? "border-accent-primary/50 bg-elevated"
                        : "border-border-subtle bg-surface hover:border-border-strong"
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-text-primary">{ws.name}</span>
                          <StatusBadge label={ws.my_role} tone="info" />
                          {ws.is_default ? <StatusBadge label="Default" tone="healthy" /> : null}
                          {ws.is_archived ? <StatusBadge label="Archived" tone="degraded" /> : null}
                        </div>
                        <p className="font-mono text-[11px] text-text-muted">
                          {ws.slug} · {ws.member_count} members · {ws.asset_count} active assets
                        </p>
                        {ws.description ? (
                          <p className="text-xs text-text-secondary">{ws.description}</p>
                        ) : null}
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        {!isActive ? (
                          <Button
                            size="sm"
                            variant="primary"
                            onClick={() => selectWorkspace(ws.id)}
                          >
                            <Check className="h-3.5 w-3.5" />
                            Switch
                          </Button>
                        ) : (
                          <StatusBadge label="Active Context" tone="healthy" withDot />
                        )}

                        {!ws.is_default && !ws.is_archived ? (
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => void handleSetDefault(ws.id)}
                          >
                            Set Default
                          </Button>
                        ) : null}

                        <Link
                          to="/workspaces/members"
                          onClick={() => selectWorkspace(ws.id)}
                          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border-strong bg-elevated px-2.5 text-xs font-medium text-text-primary hover:bg-interactive"
                        >
                          <Users className="h-3.5 w-3.5" />
                          Members
                        </Link>

                        <Link
                          to="/workspaces/settings"
                          onClick={() => selectWorkspace(ws.id)}
                          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border-strong bg-elevated px-2.5 text-xs font-medium text-text-primary hover:bg-interactive"
                        >
                          <Settings className="h-3.5 w-3.5" />
                          Settings
                        </Link>

                        {ws.my_role === "owner" && !ws.is_archived ? (
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => void handleArchive(ws.id, ws.name)}
                            title="Archive workspace"
                          >
                            <Archive className="h-3.5 w-3.5" />
                            Archive
                          </Button>
                        ) : null}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </SurfaceCard>
      </div>
    </div>
  );
}
