import { useCallback, useEffect, useState } from "react";
import { ArrowLeft, Bot, Link2, MessageSquarePlus, Save, Trash2 } from "lucide-react";
import { Link, useParams } from "react-router-dom";

import {
  Button,
  EmptyState,
  ErrorState,
  LoadingState,
  PageHeader,
  StatusBadge,
  SurfaceCard,
} from "@/design-system/components";
import { useAuth } from "@/features/auth/AuthContext";
import { ApiClientError } from "@/lib/api/client";
import {
  addInvestigationNote,
  fetchInvestigationDetail,
  fetchInvestigationOverview,
  generateInvestigationAiSummary,
  linkInvestigationEntity,
  unlinkInvestigationEntity,
  updateInvestigation,
  type InvestigationDetailItem,
  type InvestigationOverviewResponse,
  type InvestigationStatus,
  type LinkEntityType,
} from "@/lib/api/investigations";

export function InvestigationDetailPage() {
  const { investigationId = "" } = useParams();
  const { activeWorkspace } = useAuth();
  const wsId = activeWorkspace?.id ?? "";
  const canManage = ["owner", "admin", "analyst"].includes(activeWorkspace?.my_role ?? "");

  const [detail, setDetail] = useState<InvestigationDetailItem | null>(null);
  const [overview, setOverview] = useState<InvestigationOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [statusInput, setStatusInput] = useState<InvestigationStatus>("open");
  const [conclusionInput, setConclusionInput] = useState("");
  const [remediationInput, setRemediationInput] = useState("");
  const [noteInput, setNoteInput] = useState("");

  const [linkType, setLinkType] = useState<LinkEntityType>("vulnerability");
  const [linkEntityId, setLinkEntityId] = useState("");
  const [aiSummary, setAiSummary] = useState<string | null>(null);

  const loadDetail = useCallback(async () => {
    if (!wsId || !investigationId) return;
    setLoading(true);
    setError(null);
    try {
      const [det, ov] = await Promise.all([
        fetchInvestigationDetail(wsId, investigationId),
        fetchInvestigationOverview(wsId),
      ]);
      setDetail(det);
      setOverview(ov);
      setStatusInput(det.status);
      setConclusionInput(det.conclusion ?? "");
      setRemediationInput(det.remediation_decision ?? "");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to load investigation detail.");
    } finally {
      setLoading(false);
    }
  }, [wsId, investigationId]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  const handleSaveLifecycle = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!wsId || !detail || !canManage) return;
    setBusy(true);
    try {
      const updated = await updateInvestigation(wsId, detail.id, {
        status: statusInput,
        conclusion: conclusionInput,
        remediation_decision: remediationInput,
      });
      setDetail(updated);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update case.");
    } finally {
      setBusy(false);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!wsId || !detail || !canManage || noteInput.trim().length < 2) return;
    setBusy(true);
    try {
      const updated = await addInvestigationNote(wsId, detail.id, noteInput.trim());
      setNoteInput("");
      setDetail(updated);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to post analyst note.");
    } finally {
      setBusy(false);
    }
  };

  const handleLinkEntity = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!wsId || !detail || !canManage || !linkEntityId) return;
    setBusy(true);
    try {
      const updated = await linkInvestigationEntity(wsId, detail.id, linkType, linkEntityId);
      setLinkEntityId("");
      setDetail(updated);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to link entity.");
    } finally {
      setBusy(false);
    }
  };

  const handleUnlink = async (linkId: string) => {
    if (!wsId || !detail || !canManage) return;
    setBusy(true);
    try {
      const updated = await unlinkInvestigationEntity(wsId, detail.id, linkId);
      setDetail(updated);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to unlink record.");
    } finally {
      setBusy(false);
    }
  };

  const handleAiSummary = async () => {
    if (!wsId || !detail || !canManage) return;
    setBusy(true);
    try {
      const res = await generateInvestigationAiSummary(wsId, detail.id);
      setAiSummary(res.summary);
      await loadDetail();
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "AI Analyst summary failed.");
    } finally {
      setBusy(false);
    }
  };

  if (loading && !detail) {
    return <LoadingState label="Loading investigation case..." />;
  }
  if (!detail) {
    return <ErrorState title="Investigation Unavailable" message={error ?? "Case not found."} />;
  }

  const candidateOptions = overview?.linkable_entities?.[linkType] ?? [];

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-2 text-xs text-text-muted">
        <Link to="/investigations" className="inline-flex items-center gap-1 hover:text-brand-600">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Investigations
        </Link>
      </div>

      <PageHeader
        title={detail.title}
        description={detail.description || "Security investigation case workspace."}
        actions={
          <div className="flex items-center gap-2">
            <StatusBadge label={detail.severity} tone={detail.severity === "critical" ? "critical" : "high"} />
            <StatusBadge label={detail.status.replace("_", " ")} tone="info" />
            {canManage && (
              <Button size="sm" onClick={() => void handleAiSummary()} disabled={busy}>
                <Bot className="mr-1.5 h-3.5 w-3.5" />
                AI Analyst Brief
              </Button>
            )}
          </div>
        }
      />

      {error && <ErrorState title="Case Error" message={error} />}

      {aiSummary && (
        <SurfaceCard
          title="AI Security Analyst Investigation Summary"
          subtitle="Grounded strictly in linked workspace evidence and clearly separating simulated counterfactuals."
        >
          <pre className="whitespace-pre-wrap font-sans text-sm leading-relaxed text-text-primary">
            {aiSummary}
          </pre>
        </SurfaceCard>
      )}

      <div className="grid gap-6 lg:grid-cols-12">
        {/* Left: Lifecycle & Decisions + Linking */}
        <div className="space-y-6 lg:col-span-5">
          <SurfaceCard title="Lifecycle & Remediation Decision">
            <form onSubmit={(e) => void handleSaveLifecycle(e)} className="space-y-3">
              <div>
                <label className="mb-1 block text-xs font-medium text-text-secondary">Status</label>
                <select
                  disabled={!canManage}
                  value={statusInput}
                  onChange={(e) => setStatusInput(e.target.value as InvestigationStatus)}
                  className="w-full rounded-md border border-border-subtle px-3 py-2 text-sm"
                >
                  <option value="open">Open</option>
                  <option value="in_progress">In Progress</option>
                  <option value="contained">Contained</option>
                  <option value="resolved">Resolved</option>
                  <option value="closed">Closed</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-text-secondary">
                  Remediation Decision
                </label>
                <textarea
                  rows={2}
                  disabled={!canManage}
                  value={remediationInput}
                  onChange={(e) => setRemediationInput(e.target.value)}
                  className="w-full rounded-md border border-border-subtle px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-text-secondary">
                  Conclusion
                </label>
                <textarea
                  rows={2}
                  disabled={!canManage}
                  value={conclusionInput}
                  onChange={(e) => setConclusionInput(e.target.value)}
                  className="w-full rounded-md border border-border-subtle px-3 py-2 text-sm"
                />
              </div>
              {canManage && (
                <Button type="submit" size="sm" disabled={busy}>
                  <Save className="mr-1.5 h-3.5 w-3.5" /> Save Case State
                </Button>
              )}
            </form>
          </SurfaceCard>

          <SurfaceCard
            title={`Linked Intelligence (${detail.links.length})`}
            subtitle="Canonical references preserving source provenance without entity duplication."
          >
            <div className="space-y-2">
              {detail.links.length === 0 ? (
                <EmptyState
                  title="No Records Linked"
                  description="Attach assets, CVEs, attack paths, ML detections, simulations, or evidence below."
                />
              ) : (
                detail.links.map((lnk) => (
                  <div
                    key={lnk.id}
                    className="flex items-start justify-between gap-2 rounded-md border border-border-subtle p-2.5 text-xs"
                  >
                    <div>
                      <div className="flex items-center gap-1.5">
                        <StatusBadge
                          label={lnk.entity_type}
                          tone={lnk.entity_type === "simulation" ? "medium" : "info"}
                        />
                        <span className="font-semibold text-text-primary">{lnk.display_label}</span>
                      </div>
                      <p className="mt-1 text-text-muted">{lnk.provenance_summary}</p>
                    </div>
                    {canManage && (
                      <button
                        type="button"
                        onClick={() => void handleUnlink(lnk.id)}
                        className="text-text-muted hover:text-rose-400"
                        title="Unlink reference"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                ))
              )}

              {canManage && (
                <form
                  onSubmit={(e) => void handleLinkEntity(e)}
                  className="mt-3 space-y-2 border-t border-border-subtle pt-3"
                >
                  <div className="grid grid-cols-2 gap-2">
                    <select
                      value={linkType}
                      onChange={(e) => {
                        setLinkType(e.target.value as LinkEntityType);
                        setLinkEntityId("");
                      }}
                      className="rounded-md border border-border-subtle bg-elevated px-2 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
                    >
                      <option value="vulnerability">Vulnerability</option>
                      <option value="asset">Asset</option>
                      <option value="attack_path">Attack Path</option>
                      <option value="detection">ML Detection</option>
                      <option value="correlation">Correlation</option>
                      <option value="simulation">Simulation</option>
                      <option value="evidence">Evidence</option>
                    </select>
                    <select
                      value={linkEntityId}
                      onChange={(e) => setLinkEntityId(e.target.value)}
                      className="rounded-md border border-border-subtle bg-elevated px-2 py-1.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
                    >
                      <option value="">Select record...</option>
                      {candidateOptions.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <Button type="submit" size="sm" variant="secondary" disabled={busy || !linkEntityId}>
                    <Link2 className="mr-1.5 h-3.5 w-3.5" /> Attach Reference
                  </Button>
                </form>
              )}
            </div>
          </SurfaceCard>
        </div>

        {/* Right: Immutable Timeline & Notes */}
        <SurfaceCard
          title="Case Timeline & Analyst Notes"
          subtitle={`Evidence items attached: ${detail.evidence_count}`}
          className="lg:col-span-7"
        >
          {canManage && (
            <form onSubmit={(e) => void handleAddNote(e)} className="mb-4 flex gap-2">
              <input
                type="text"
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                placeholder="Record analyst finding or containment observation..."
                className="flex-1 rounded-md border border-border-subtle bg-elevated px-3 py-2 text-sm text-text-primary focus:border-accent-primary focus:outline-none"
              />
              <Button type="submit" size="sm" disabled={busy || noteInput.trim().length < 2}>
                <MessageSquarePlus className="mr-1.5 h-3.5 w-3.5" />
                Add Note
              </Button>
            </form>
          )}

          <div className="space-y-3">
            {detail.activities.map((act) => (
              <div
                key={act.id}
                className="rounded-lg border border-border-subtle bg-elevated/70 p-3 text-xs"
              >
                <div className="flex items-center justify-between text-text-muted">
                  <span className="font-mono font-semibold uppercase text-cyan-400">
                    {act.activity_type}
                  </span>
                  <span>
                    {act.actor_email ?? "system"} · {new Date(act.created_at).toLocaleString()}
                  </span>
                </div>
                <p className="mt-1.5 whitespace-pre-wrap text-sm text-text-primary">
                  {act.summary}
                </p>
              </div>
            ))}
          </div>
        </SurfaceCard>
      </div>
    </div>
  );
}
