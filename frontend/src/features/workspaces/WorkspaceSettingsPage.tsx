import { Archive, Save, Trash2 } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";

import {
  Button,
  EmptyState,
  ErrorState,
  PageHeader,
  StatusBadge,
  SurfaceCard,
} from "@/design-system/components";
import { deleteOrArchiveWorkspace, updateWorkspace } from "@/lib/api/workspaces";

import { useAuth } from "../auth/AuthContext";

export function WorkspaceSettingsPage() {
  const { activeWorkspace, activeRole, refreshWorkspaces, makeDefaultWorkspace } = useAuth();

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  useEffect(() => {
    if (activeWorkspace) {
      setName(activeWorkspace.name);
      setDescription(activeWorkspace.description ?? "");
      setError(null);
      setSuccess(null);
    }
  }, [activeWorkspace]);

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Workspace Selected"
        description="Select or create a workspace before managing settings."
      />
    );
  }

  const canEdit = activeRole === "owner" || activeRole === "admin";
  const isOwner = activeRole === "owner";

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    if (!canEdit) return;
    setSaving(true);
    setError(null);
    setSuccess(null);
    try {
      await updateWorkspace(activeWorkspace.id, {
        name: name.trim(),
        description: description.trim(),
      });
      await refreshWorkspaces(activeWorkspace.id);
      setSuccess("Workspace settings saved.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save workspace settings.");
    } finally {
      setSaving(false);
    }
  };

  const handleToggleArchive = async () => {
    setError(null);
    setSuccess(null);
    try {
      if (activeWorkspace.is_archived) {
        await updateWorkspace(activeWorkspace.id, { is_archived: false });
        await refreshWorkspaces(activeWorkspace.id);
        setSuccess("Workspace restored.");
      } else {
        await deleteOrArchiveWorkspace(activeWorkspace.id, false);
        await refreshWorkspaces();
        setSuccess("Workspace archived.");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to change archive state.");
    }
  };

  const handlePermanentDelete = async () => {
    setError(null);
    setSuccess(null);
    try {
      await deleteOrArchiveWorkspace(activeWorkspace.id, true);
      await refreshWorkspaces();
      setSuccess("Archived workspace permanently deleted.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete workspace.");
    }
  };

  return (
    <div>
      <PageHeader
        title="Workspace Settings"
        description={`Configuration and lifecycle controls for ${activeWorkspace.name}.`}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Workspaces", to: "/workspaces" },
          { label: "Settings" },
        ]}
        badge={{ label: `Role: ${activeRole ?? "unknown"}`, tone: "info" }}
      />

      {error ? (
        <div className="mb-4">
          <ErrorState title="Settings Error" message={error} />
        </div>
      ) : null}

      {success ? (
        <div className="mb-4 rounded-lg border border-status-healthy/40 bg-status-healthy/10 px-4 py-2.5 text-xs text-status-healthy">
          {success}
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <SurfaceCard
          title="General Metadata"
          subtitle={canEdit ? "Owners and Admins may update workspace details" : "Read-only for Analyst/Viewer roles"}
          className="lg:col-span-2"
        >
          <form onSubmit={handleSave} className="space-y-4">
            <div>
              <label htmlFor="settings-ws-name" className="mb-1 block text-xs font-medium text-text-secondary">
                Workspace Name
              </label>
              <input
                id="settings-ws-name"
                type="text"
                required
                minLength={2}
                disabled={!canEdit}
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary disabled:opacity-60 focus:border-accent-primary focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="settings-ws-desc" className="mb-1 block text-xs font-medium text-text-secondary">
                Description
              </label>
              <textarea
                id="settings-ws-desc"
                rows={4}
                disabled={!canEdit}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary disabled:opacity-60 focus:border-accent-primary focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <Button type="submit" variant="primary" disabled={!canEdit || saving}>
                <Save className="h-3.5 w-3.5" />
                {saving ? "Saving..." : "Save Changes"}
              </Button>
              {!activeWorkspace.is_default && !activeWorkspace.is_archived ? (
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => void makeDefaultWorkspace(activeWorkspace.id)}
                >
                  Set as Default Workspace
                </Button>
              ) : null}
            </div>
          </form>
        </SurfaceCard>

        <SurfaceCard title="Lifecycle & Safeguards" subtitle="Owner-controlled retention actions">
          <div className="space-y-4 text-xs text-text-secondary">
            <div className="flex items-center justify-between">
              <span>Slug</span>
              <span className="font-mono text-text-primary">{activeWorkspace.slug}</span>
            </div>
            <div className="flex items-center justify-between">
              <span>Status</span>
              <StatusBadge
                label={activeWorkspace.is_archived ? "Archived" : "Active"}
                tone={activeWorkspace.is_archived ? "degraded" : "healthy"}
                withDot
              />
            </div>

            {isOwner ? (
              <div className="space-y-2.5 border-t border-border-subtle pt-4">
                <Button
                  type="button"
                  variant="secondary"
                  className="w-full"
                  onClick={() => void handleToggleArchive()}
                >
                  <Archive className="h-3.5 w-3.5" />
                  {activeWorkspace.is_archived ? "Restore Workspace" : "Archive Workspace"}
                </Button>

                {activeWorkspace.is_archived ? (
                  <Button
                    type="button"
                    variant="danger"
                    className="w-full"
                    onClick={() => void handlePermanentDelete()}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Delete Permanently
                  </Button>
                ) : (
                  <p className="text-[11px] text-text-muted">
                    Workspaces must be archived before permanent deletion. Your only active workspace cannot be archived.
                  </p>
                )}
              </div>
            ) : (
              <p className="border-t border-border-subtle pt-4 text-[11px] text-text-muted">
                Only workspace Owners can archive or delete a workspace.
              </p>
            )}
          </div>
        </SurfaceCard>
      </div>
    </div>
  );
}
