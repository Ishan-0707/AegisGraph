import { Trash2, UserPlus } from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";

import {
  Button,
  DataTable,
  EmptyState,
  ErrorState,
  PageHeader,
  StatusBadge,
  SurfaceCard,
  type DataTableColumn,
} from "@/design-system/components";
import {
  addWorkspaceMember,
  fetchWorkspaceMembers,
  removeWorkspaceMember,
  updateWorkspaceMemberRole,
  type WorkspaceMember,
  type WorkspaceRole,
} from "@/lib/api/workspaces";

import { useAuth } from "../auth/AuthContext";

const ROLE_OPTIONS: WorkspaceRole[] = ["owner", "admin", "analyst", "viewer"];

export function WorkspaceMembersPage() {
  const { activeWorkspace, activeRole, user, refreshWorkspaces } = useAuth();

  const [members, setMembers] = useState<WorkspaceMember[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<WorkspaceRole>("analyst");
  const [submitting, setSubmitting] = useState(false);

  const canManage = activeRole === "owner" || activeRole === "admin";
  const isOwner = activeRole === "owner";

  const loadMembers = useCallback(async () => {
    if (!activeWorkspace) return;
    setLoading(true);
    setError(null);
    try {
      const data = await fetchWorkspaceMembers(activeWorkspace.id);
      setMembers(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to load workspace members.");
    } finally {
      setLoading(false);
    }
  }, [activeWorkspace]);

  useEffect(() => {
    void loadMembers();
  }, [loadMembers]);

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Workspace Selected"
        description="Select a workspace to manage members and role assignments."
      />
    );
  }

  const handleAddMember = async (e: FormEvent) => {
    e.preventDefault();
    setActionError(null);
    setSubmitting(true);
    try {
      await addWorkspaceMember(activeWorkspace.id, {
        email: email.trim(),
        role,
      });
      setEmail("");
      await Promise.all([loadMembers(), refreshWorkspaces(activeWorkspace.id)]);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to add member.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleRoleChange = async (memberId: string, nextRole: WorkspaceRole) => {
    setActionError(null);
    try {
      await updateWorkspaceMemberRole(activeWorkspace.id, memberId, nextRole);
      await Promise.all([loadMembers(), refreshWorkspaces(activeWorkspace.id)]);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to update role.");
    }
  };

  const handleRemove = async (memberId: string) => {
    setActionError(null);
    try {
      await removeWorkspaceMember(activeWorkspace.id, memberId);
      await Promise.all([loadMembers(), refreshWorkspaces(activeWorkspace.id)]);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to remove member.");
    }
  };

  const columns: DataTableColumn<WorkspaceMember>[] = [
    {
      key: "member",
      header: "Member",
      render: (m) => (
        <div>
          <div className="font-medium text-text-primary">
            {m.full_name}
            {m.user_id === user?.id ? (
              <span className="ml-2 font-mono text-[10px] text-accent-primary">(YOU)</span>
            ) : null}
          </div>
          <div className="font-mono text-[11px] text-text-muted">{m.email}</div>
        </div>
      ),
    },
    {
      key: "role",
      header: "RBAC Role",
      render: (m) => {
        const editable = canManage && (isOwner || m.role !== "owner");
        if (!editable) {
          return <StatusBadge label={m.role} tone={m.role === "owner" ? "info" : "neutral"} />;
        }
        return (
          <select
            aria-label={`Role for ${m.email}`}
            value={m.role}
            onChange={(e) => void handleRoleChange(m.id, e.target.value as WorkspaceRole)}
            className="rounded-md border border-border-strong bg-elevated px-2.5 py-1 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
          >
            {ROLE_OPTIONS.filter((opt) => isOwner || opt !== "owner").map((opt) => (
              <option key={opt} value={opt}>
                {opt.toUpperCase()}
              </option>
            ))}
          </select>
        );
      },
    },
    {
      key: "actions",
      header: "Actions",
      className: "w-28 text-right",
      render: (m) => {
        const removable = canManage && (isOwner || m.role !== "owner");
        return removable ? (
          <Button
            size="sm"
            variant="danger"
            onClick={() => void handleRemove(m.id)}
            aria-label={`Remove ${m.email}`}
          >
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        ) : (
          <span className="text-[11px] text-text-muted">—</span>
        );
      },
    },
  ];

  return (
    <div>
      <PageHeader
        title="Members & Role Assignment"
        description={`Workspace RBAC memberships for ${activeWorkspace.name}. Last-owner removal and demotion are blocked by the backend.`}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Workspaces", to: "/workspaces" },
          { label: "Members" },
        ]}
        badge={{ label: `Your Role: ${activeRole ?? "unknown"}`, tone: "info" }}
      />

      {actionError ? (
        <div className="mb-4">
          <ErrorState title="Membership Action Rejected" message={actionError} />
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <SurfaceCard
          title="Add Member"
          subtitle={canManage ? "Assign a registered user to this workspace" : "Requires Owner or Admin role"}
        >
          <form onSubmit={handleAddMember} className="space-y-3.5">
            <div>
              <label htmlFor="member-email" className="mb-1 block text-xs font-medium text-text-secondary">
                User Email
              </label>
              <input
                id="member-email"
                type="email"
                required
                disabled={!canManage}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@organization.io"
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary disabled:opacity-60 focus:border-accent-primary focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="member-role" className="mb-1 block text-xs font-medium text-text-secondary">
                Workspace Role
              </label>
              <select
                id="member-role"
                disabled={!canManage}
                value={role}
                onChange={(e) => setRole(e.target.value as WorkspaceRole)}
                className="w-full rounded-md border border-border-strong bg-elevated px-3 py-2 text-xs text-text-primary disabled:opacity-60 focus:border-accent-primary focus:outline-none"
              >
                {ROLE_OPTIONS.filter((opt) => isOwner || opt !== "owner").map((opt) => (
                  <option key={opt} value={opt}>
                    {opt.toUpperCase()}
                  </option>
                ))}
              </select>
            </div>

            <Button type="submit" variant="primary" className="w-full" disabled={!canManage || submitting}>
              <UserPlus className="h-3.5 w-3.5" />
              {submitting ? "Adding..." : "Add Workspace Member"}
            </Button>
          </form>
        </SurfaceCard>

        <SurfaceCard
          title="Workspace Roster"
          subtitle={`${members.length} member${members.length === 1 ? "" : "s"}`}
          className="lg:col-span-2"
        >
          <DataTable
            columns={columns}
            rows={members}
            rowKey={(m) => m.id}
            isLoading={loading}
            error={error}
            onRetry={() => void loadMembers()}
            emptyTitle="No Members"
            emptyDescription="Add team members to collaborate in this workspace."
          />
        </SurfaceCard>
      </div>
    </div>
  );
}
