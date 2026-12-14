import { ArrowLeft, Bot } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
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
import { fetchFindingDetail, type SecurityFinding } from "@/lib/api/ingestion";

import { useAuth } from "../auth/AuthContext";

export function FindingDetailPage() {
  const { findingId } = useParams<{ findingId: string }>();
  const { activeWorkspace } = useAuth();

  const [finding, setFinding] = useState<SecurityFinding | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!activeWorkspace || !findingId) return;
    setLoading(true);
    setError(null);
    try {
      setFinding(await fetchFindingDetail(activeWorkspace.id, findingId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to retrieve finding.");
    } finally {
      setLoading(false);
    }
  }, [activeWorkspace, findingId]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!activeWorkspace) {
    return (
      <EmptyState
        title="No Workspace Selected"
        description="Select a workspace to view finding details."
      />
    );
  }

  return (
    <div>
      <PageHeader
        title={finding?.title ?? "Finding Detail"}
        description={finding?.description || "Normalized security finding and original scanner provenance."}
        breadcrumbs={[
          { label: "AegisGraph", to: "/" },
          { label: "Security Findings", to: "/findings" },
          { label: finding?.rule_id || "Detail" },
        ]}
        badge={
          finding
            ? { label: finding.severity, tone: finding.severity === "info" ? "info" : finding.severity }
            : undefined
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {findingId && (
              <Link to={`/analyst?focus_type=finding&focus_id=${findingId}`}>
                <Button size="sm" variant="primary">
                  <Bot className="h-3.5 w-3.5" />
                  Explain with AI
                </Button>
              </Link>
            )}
            <Link
              to="/findings"
              className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border-strong bg-elevated px-3 text-xs font-medium text-text-primary hover:bg-interactive"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Back to Findings
            </Link>
          </div>
        }
      />

      {loading ? (
        <LoadingState label="Loading finding evidence..." />
      ) : error ? (
        <ErrorState title="Finding Unavailable" message={error} onRetry={() => void load()} />
      ) : finding ? (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <SurfaceCard title="Location & Identifiers" subtitle={`Fingerprint: ${finding.fingerprint.slice(0, 16)}`}>
            <dl className="divide-y divide-border-subtle text-xs">
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Source Scanner</dt>
                <dd>
                  <StatusBadge label={finding.source_scanner} tone="neutral" />
                </dd>
              </div>
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Rule / Advisory ID</dt>
                <dd className="font-mono text-text-primary">{finding.rule_id || "—"}</dd>
              </div>
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">File / Line</dt>
                <dd className="font-mono text-text-primary">
                  {finding.file_path
                    ? `${finding.file_path}${finding.line_start ? `:${finding.line_start}` : ""}`
                    : "—"}
                </dd>
              </div>
              <div className="flex justify-between py-2.5">
                <dt className="text-text-secondary">Package / Fixed</dt>
                <dd className="font-mono text-text-primary">
                  {finding.package_name
                    ? `${finding.package_name}@${finding.package_version ?? "*"}${
                        finding.fixed_version ? ` → ${finding.fixed_version}` : ""
                      }`
                    : "—"}
                </dd>
              </div>
              <div className="pt-3">
                <dt className="mb-1.5 text-text-secondary">Identifiers (CVE / CWE)</dt>
                <dd className="flex flex-wrap gap-1.5">
                  {[...finding.cve_ids, ...finding.cwe_ids].length > 0 ? (
                    [...finding.cve_ids, ...finding.cwe_ids].map((id) => (
                      <StatusBadge key={id} label={id} tone="info" />
                    ))
                  ) : (
                    <span className="text-text-muted">None reported by scanner</span>
                  )}
                </dd>
              </div>
            </dl>
          </SurfaceCard>

          <SurfaceCard title="Evidence & Remediation" subtitle={`Detected ${finding.detected_at}`}>
            <div className="space-y-4 text-xs">
              <div>
                <h3 className="mb-1 font-medium text-text-secondary">Remediation Guidance</h3>
                <p className="rounded-md border border-border-subtle bg-elevated/60 p-3 text-text-primary">
                  {finding.remediation || "No automated remediation guidance supplied by the scanner."}
                </p>
              </div>
              <div>
                <h3 className="mb-1 font-medium text-text-secondary">Evidence Payload</h3>
                <pre className="max-h-48 overflow-auto rounded-md border border-border-subtle bg-canvas p-3 font-mono text-[11px] text-text-secondary">
                  {JSON.stringify(finding.evidence_json, null, 2)}
                </pre>
              </div>
              <div>
                <h3 className="mb-1 font-medium text-text-secondary">Raw Source Provenance</h3>
                <pre className="max-h-36 overflow-auto rounded-md border border-border-subtle bg-canvas p-3 font-mono text-[11px] text-text-muted">
                  {JSON.stringify(finding.raw_source_ref, null, 2)}
                </pre>
              </div>
            </div>
          </SurfaceCard>
        </div>
      ) : null}
    </div>
  );
}
