import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  Bot,
  Ban,
  Database,
  Download,
  MessageSquarePlus,
  Send,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";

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
import {
  createAnalystSession,
  fetchAnalystSessionDetail,
  fetchAnalystSessions,
  fetchKnowledgeStatus,
  getExportSessionUrl,
  reindexKnowledgeBase,
  streamAnalystQuestionApi,
  type AnalystCitation,
  type AnalystSessionDetail,
  type AnalystSessionItem,
  type KnowledgeStatusResponse,
} from "@/lib/api/aiAnalyst";
import { ApiClientError } from "@/lib/api/client";

const STARTER_PROMPTS = [
  "Which assets face the highest combined vulnerability and ML risk in this workspace?",
  "Explain the critical attack paths and which chokepoint remediations reduce risk most.",
  "Are there any CISA KEV vulnerabilities or suspicious behavioral bursts I should triage first?",
];

export function AiAnalystPage() {
  const { activeWorkspace } = useAuth();
  const wsId = activeWorkspace?.id ?? "";
  const canAsk = ["owner", "admin", "analyst"].includes(activeWorkspace?.my_role ?? "");
  const [searchParams] = useSearchParams();

  const [statusInfo, setStatusInfo] = useState<KnowledgeStatusResponse | null>(null);
  const [sessions, setSessions] = useState<AnalystSessionItem[]>([]);
  const [activeSession, setActiveSession] = useState<AnalystSessionDetail | null>(null);
  const [inspectedCitations, setInspectedCitations] = useState<AnalystCitation[]>([]);

  const [question, setQuestion] = useState("");
  const [isLoading, setIsLoading] = useState(true);
  const [isAsking, setIsAsking] = useState(false);
  const [isReindexing, setIsReindexing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [streamedContent, setStreamedContent] = useState("");
  const abortRef = useRef<AbortController | null>(null);

  const loadWorkspaceAnalyst = useCallback(async () => {
    if (!wsId) return;
    setIsLoading(true);
    setError(null);
    try {
      const [stRes, sessList] = await Promise.all([
        fetchKnowledgeStatus(wsId),
        fetchAnalystSessions(wsId),
      ]);
      setStatusInfo(stRes);
      setSessions(sessList);

      const focusType = searchParams.get("focus_type");
      const focusId = searchParams.get("focus_id");
      if (focusType && focusId && canAsk) {
        const existingFocus = sessList.find(
          (s) => s.focus_entity_type === focusType && s.focus_entity_id === focusId,
        );
        if (existingFocus) {
          const detail = await fetchAnalystSessionDetail(wsId, existingFocus.id);
          setActiveSession(detail);
          const lastAsst = [...detail.messages].reverse().find((m) => m.role === "assistant");
          setInspectedCitations(lastAsst?.citations_json ?? []);
          return;
        }
      }

      if (sessList.length > 0) {
        const detail = await fetchAnalystSessionDetail(wsId, sessList[0].id);
        setActiveSession(detail);
        const lastAsst = [...detail.messages].reverse().find((m) => m.role === "assistant");
        setInspectedCitations(lastAsst?.citations_json ?? []);
      } else {
        setActiveSession(null);
        setInspectedCitations([]);
      }
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to load AI Security Analyst",
      );
    } finally {
      setIsLoading(false);
    }
  }, [wsId, canAsk, searchParams]);

  useEffect(() => {
    void loadWorkspaceAnalyst();
  }, [loadWorkspaceAnalyst]);

  async function handleSelectSession(sessionId: string) {
    if (!wsId) return;
    try {
      const detail = await fetchAnalystSessionDetail(wsId, sessionId);
      setActiveSession(detail);
      const lastAsst = [...detail.messages].reverse().find((m) => m.role === "assistant");
      setInspectedCitations(lastAsst?.citations_json ?? []);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to load investigation session",
      );
    }
  }

  async function handleNewSession() {
    if (!wsId || !canAsk) return;
    setError(null);
    try {
      const focusType = searchParams.get("focus_type");
      const focusId = searchParams.get("focus_id");
      const created = await createAnalystSession(wsId, {
        title: `Investigation · ${new Date().toLocaleTimeString()}`,
        focus_entity_type: focusType,
        focus_entity_id: focusId,
      });
      setSessions((prev) => [created, ...prev]);
      setActiveSession({ ...created, messages: [] });
      setInspectedCitations([]);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to create analyst session",
      );
    }
  }

  async function handleReindex() {
    if (!wsId || !canAsk) return;
    setIsReindexing(true);
    setError(null);
    setNotice(null);
    try {
      const res = await reindexKnowledgeBase(wsId);
      setNotice(
        `Indexed ${res.documents_indexed} workspace evidence record(s) with ${res.embedding_model}.` +
          (res.sanitized_injection_count > 0
            ? ` Neutralized ${res.sanitized_injection_count} injection-flagged snippet(s).`
            : ""),
      );
      const st = await fetchKnowledgeStatus(wsId);
      setStatusInfo(st);
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Failed to reindex RAG knowledge store",
      );
    } finally {
      setIsReindexing(false);
    }
  }

  async function submitQuestion(text: string) {
    const trimmed = text.trim();
    if (!wsId || !trimmed || !canAsk) return;
    setIsAsking(true);
    setError(null);
    setStreamedContent("");
    try {
      let targetSessionId = activeSession?.id;
      if (!targetSessionId) {
        const focusType = searchParams.get("focus_type");
        const focusId = searchParams.get("focus_id");
        const created = await createAnalystSession(wsId, {
          title: trimmed.slice(0, 80),
          focus_entity_type: focusType,
          focus_entity_id: focusId,
        });
        setSessions((prev) => [created, ...prev]);
        targetSessionId = created.id;
      }
      const controller = new AbortController();
      abortRef.current = controller;
      await streamAnalystQuestionApi(
        wsId,
        targetSessionId,
        { question: trimmed },
        {
          signal: controller.signal,
          onEvent: (event, data) => {
            if (event === "token") {
              const payload = data as { delta?: string };
              if (payload.delta) {
                setStreamedContent((prev) => prev + payload.delta);
              }
            } else if (event === "citations") {
              setInspectedCitations(data as AnalystCitation[]);
            } else if (event === "error") {
              const payload = data as { message?: string };
              setError(payload.message ?? "Analyst streaming failed.");
            } else if (event === "done") {
              setQuestion("");
            }
          },
        },
      );
      abortRef.current = null;
      const updatedDetail = await fetchAnalystSessionDetail(wsId, targetSessionId);
      setActiveSession(updatedDetail);
      setStreamedContent("");
      const st = await fetchKnowledgeStatus(wsId);
      setStatusInfo(st);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        setNotice("Analyst response cancelled.");
      } else {
        setError(err instanceof ApiClientError ? err.message : "Failed to query AI Analyst");
      }
    } finally {
      setIsAsking(false);
    }
  }

  function handleFormSubmit(e: FormEvent) {
    e.preventDefault();
    void submitQuestion(question);
  }

  if (!wsId) {
    return (
      <EmptyState
        title="No Workspace Selected"
        description="Select a workspace to launch grounded AI Security Analyst investigations."
      />
    );
  }

  return (
    <div className="space-y-5">
      <PageHeader
        title="AI Security Analyst"
        description="Workspace-isolated pgvector RAG over allMiniLM-L6-v2 embeddings and provider-abstracted OpenRouter synthesis with strict source citations."
        breadcrumbs={[{ label: "AegisGraph" }, { label: "AI Security Analyst" }]}
        badge={{
          label: statusInfo?.llm_configured
            ? `Provider: ${statusInfo.llm_provider}`
            : "Extractive Grounded Mode",
          tone: statusInfo?.llm_configured ? "healthy" : "info",
        }}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void handleReindex()}
              disabled={isReindexing || !canAsk}
            >
              <Database className="h-3.5 w-3.5" />
              {isReindexing ? "Indexing..." : "Reindex Knowledge Base"}
            </Button>
            {activeSession && (
              <a
                href={getExportSessionUrl(wsId, activeSession.id)}
                target="_blank"
                rel="noreferrer"
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-border-strong bg-surface px-3 text-xs font-medium text-text-primary hover:bg-elevated"
              >
                <Download className="h-3.5 w-3.5" />
                Export Markdown
              </a>
            )}
            <Button
              variant="primary"
              size="sm"
              onClick={() => void handleNewSession()}
              disabled={!canAsk}
            >
              <MessageSquarePlus className="h-3.5 w-3.5" />
              New Investigation
            </Button>
          </div>
        }
      />

      {notice && (
        <div className="rounded-lg border border-accent-primary/30 bg-accent-primary/5 px-4 py-2 text-xs text-text-primary">
          {notice}
        </div>
      )}
      {error && (
        <ErrorState title="Analyst Error" message={error} onRetry={() => void loadWorkspaceAnalyst()} />
      )}

      {isLoading ? (
        <LoadingState label="Initializing pgvector RAG & AI Analyst workspace..." />
      ) : (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Left: Sessions History */}
          <SurfaceCard
            title={`Investigations (${sessions.length})`}
            subtitle="Workspace conversation threads"
            className="lg:col-span-3"
          >
            {sessions.length === 0 ? (
              <p className="text-xs text-text-muted">
                Ask any security question or click New Investigation to start a persistent thread.
              </p>
            ) : (
              <ul className="space-y-2">
                {sessions.map((s) => {
                  const isCurrent = activeSession?.id === s.id;
                  return (
                    <li key={s.id}>
                      <button
                        type="button"
                        onClick={() => void handleSelectSession(s.id)}
                        className={`w-full rounded-lg border p-2.5 text-left transition-colors ${
                          isCurrent
                            ? "border-accent-primary bg-accent-primary/8"
                            : "border-border-subtle bg-elevated/40 hover:bg-elevated"
                        }`}
                      >
                        <p className="truncate text-xs font-semibold text-text-primary">{s.title}</p>
                        {s.summary_text && (
                          <p className="mt-1 line-clamp-2 text-[11px] text-text-secondary">
                            {s.summary_text}
                          </p>
                        )}
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </SurfaceCard>

          {/* Center: Grounded Conversation */}
          <SurfaceCard
            title={activeSession ? activeSession.title : "New Grounded Investigation"}
            subtitle="Retrieved records are wrapped as untrusted data; speculative CVE/ATT&CK hallucinations are audited and blocked."
            className="lg:col-span-5"
          >
            <div className="space-y-4">
              <div className="max-h-[430px] space-y-3 overflow-y-auto pr-1">
                {!activeSession || activeSession.messages.length === 0 ? (
                  <div className="space-y-3 rounded-xl border border-border-subtle bg-elevated/40 p-4">
                    <div className="flex items-center gap-2 text-xs font-semibold text-text-primary">
                      <Bot className="h-4 w-4 text-accent-primary" />
                      <span>Starter Investigation Prompts</span>
                    </div>
                    <div className="space-y-2">
                      {STARTER_PROMPTS.map((prompt) => (
                        <button
                          key={prompt}
                          type="button"
                          disabled={!canAsk || isAsking}
                          onClick={() => void submitQuestion(prompt)}
                          className="block w-full rounded-lg border border-border-subtle bg-surface px-3 py-2 text-left text-xs text-text-secondary hover:border-accent-primary hover:text-text-primary"
                        >
                          {prompt}
                        </button>
                      ))}
                    </div>
                  </div>
                ) : (
                  activeSession.messages.map((msg) => (
                    <div
                      key={msg.id}
                      className={`rounded-xl border p-3.5 text-xs ${
                        msg.role === "user"
                          ? "border-accent-primary/30 bg-accent-primary/5"
                          : "border-border-subtle bg-surface"
                      }`}
                    >
                      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-text-primary">
                          {msg.role === "user" ? "Security Analyst" : "AegisGraph AI Analyst"}
                        </span>
                        {msg.role === "assistant" && (
                          <div className="flex flex-wrap items-center gap-1.5">
                            <StatusBadge
                              label={msg.response_mode.replace("_", " ")}
                              tone={
                                msg.response_mode === "llm"
                                  ? "healthy"
                                  : msg.response_mode === "insufficient_evidence"
                                    ? "medium"
                                    : "info"
                              }
                            />
                            {msg.grounding_summary_json?.grounding_passed === true && (
                              <StatusBadge label="Citations Audited" tone="healthy" />
                            )}
                          </div>
                        )}
                      </div>

                      <div className="whitespace-pre-wrap leading-relaxed text-text-secondary">
                        {msg.content}
                      </div>

                      {msg.role === "assistant" && msg.citations_json.length > 0 && (
                        <div className="mt-3 flex flex-wrap gap-1.5 border-t border-border-subtle pt-2.5">
                          {msg.citations_json.map((c) => (
                            <button
                              key={c.citation_id}
                              type="button"
                              onClick={() => setInspectedCitations(msg.citations_json)}
                              className="rounded border border-accent-primary/30 bg-accent-primary/10 px-2 py-0.5 font-mono text-[11px] font-medium text-accent-primary hover:bg-accent-primary/15"
                            >
                              [{c.citation_id}]
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  ))
                )}
                {streamedContent && (
                  <div className="rounded-xl border border-accent-primary/30 bg-surface p-3.5 text-xs">
                    <div className="mb-2 font-semibold text-text-primary">AegisGraph AI Analyst</div>
                    <div className="whitespace-pre-wrap leading-relaxed text-text-secondary">
                      {streamedContent}
                    </div>
                  </div>
                )}
              </div>

              <form onSubmit={handleFormSubmit} className="space-y-2 border-t border-border-subtle pt-3">
                <label htmlFor="analyst-question-input" className="sr-only">
                  Ask AI Security Analyst
                </label>
                <textarea
                  id="analyst-question-input"
                  rows={3}
                  value={question}
                  disabled={!canAsk || isAsking}
                  onChange={(e) => setQuestion(e.target.value)}
                  placeholder={
                    canAsk
                      ? "Ask about workspace exposure, KEV vulnerabilities, attack paths, ML anomalies, or remediation priorities..."
                      : "Read-only viewer role: contact a workspace Admin to ask new analyst queries."
                  }
                  className="w-full rounded-lg border border-border-subtle bg-elevated p-2.5 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
                />
                <div className="flex items-center justify-between">
                  <span className="text-[11px] text-text-muted">
                    {statusInfo
                      ? `${statusInfo.total_indexed_chunks} pgvector chunk(s) · ${statusInfo.embedding_model}`
                      : ""}
                  </span>
                  <div className="flex items-center gap-2">
                    {isAsking && (
                      <Button
                        type="button"
                        variant="secondary"
                        size="sm"
                        onClick={() => abortRef.current?.abort()}
                      >
                        <Ban className="h-3.5 w-3.5" />
                        Cancel
                      </Button>
                    )}
                    <Button type="submit" variant="primary" size="sm" disabled={!canAsk || isAsking}>
                      <Send className="h-3.5 w-3.5" />
                      {isAsking ? "Investigating..." : "Ask Analyst"}
                    </Button>
                  </div>
                </div>
              </form>
            </div>
          </SurfaceCard>

          {/* Right: Cited Evidence & RAG Inspector */}
          <SurfaceCard
            title="Retrieved Evidence & Grounding"
            subtitle="Verified facts vs inferred signals cited for the active response"
            className="lg:col-span-4"
            action={
              <span className="inline-flex items-center gap-1 font-mono text-[11px] text-text-muted">
                <ShieldCheck className="h-3.5 w-3.5 text-healthy" />
                Tenant Isolated
              </span>
            }
          >
            {inspectedCitations.length === 0 ? (
              <EmptyState
                title="No Citations Selected"
                description="Ask a question to inspect the exact pgvector chunks, relevance scores, and linked platform entities."
              />
            ) : (
              <ul className="max-h-[500px] space-y-3 overflow-y-auto pr-1 text-xs">
                {inspectedCitations.map((cit) => (
                  <li
                    key={cit.citation_id}
                    className="rounded-xl border border-border-subtle bg-elevated/40 p-3 space-y-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1.5">
                      <span className="font-mono font-semibold text-accent-primary">
                        [{cit.citation_id}]
                      </span>
                      <div className="flex items-center gap-1">
                        <StatusBadge
                          label={cit.is_verified_fact ? "Verified Record" : "Inferred / ML"}
                          tone={cit.is_verified_fact ? "healthy" : "medium"}
                        />
                        <StatusBadge
                          label={`${(cit.relevance_score * 100).toFixed(0)}% match`}
                          tone="info"
                        />
                      </div>
                    </div>
                    <p className="font-semibold text-text-primary">{cit.title}</p>
                    <p className="text-[11px] leading-relaxed text-text-secondary">{cit.snippet}</p>
                    <div className="flex items-center justify-between pt-1">
                      <span className="inline-flex items-center gap-1 font-mono text-[10px] text-text-muted">
                        <Sparkles className="h-3 w-3" />
                        {cit.source_type}
                        {cit.injection_sanitized ? " · Injection sanitized" : ""}
                      </span>
                      {cit.route_path && (
                        <Link
                          to={cit.route_path}
                          className="text-[11px] font-medium text-accent-primary hover:underline"
                        >
                          Open Record →
                        </Link>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </SurfaceCard>
        </div>
      )}
    </div>
  );
}
