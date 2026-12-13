import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/app/App";

const SESSION_ANALYST = {
  access_token: "analyst-token",
  token_type: "bearer",
  expires_in: 900,
  user: {
    id: "u-analyst",
    email: "analyst@aegis.io",
    full_name: "Sam Analyst",
    is_active: true,
    default_workspace_id: "ws-1",
    created_at: "2026-12-11T17:00:00Z",
  },
};

const WORKSPACE_ANALYST = [
  {
    id: "ws-1",
    name: "AppSec Lab",
    slug: "appsec-lab-111",
    description: "Ingestion workspace",
    is_archived: false,
    archived_at: null,
    created_by: "u-owner",
    created_at: "2026-12-11T17:00:00Z",
    updated_at: "2026-12-11T17:00:00Z",
    my_role: "analyst",
    is_default: true,
    member_count: 2,
    asset_count: 1,
  },
];

const SCANNERS_STATUS = {
  worker_online: true,
  checked_at: "2026-12-11T17:05:00Z",
  source: "worker_cache",
  scanners: [
    { name: "semgrep", available: true, version: "1.189.0", binary_path: "/usr/local/bin/semgrep", capabilities: ["sast"], error: null },
    { name: "osv-scanner", available: true, version: "2.7.1", binary_path: "/usr/local/bin/osv-scanner", capabilities: ["dependencies"], error: null },
    { name: "trivy", available: true, version: "0.77.0", binary_path: "/usr/local/bin/trivy", capabilities: ["filesystem"], error: null },
  ],
};

const FINDINGS_PAGE = {
  items: [
    {
      id: "fnd-1",
      workspace_id: "ws-1",
      scan_job_id: "scan-1",
      scanner_execution_id: "ex-1",
      asset_id: null,
      artifact_id: "art-1",
      source_scanner: "semgrep",
      rule_id: "aegisgraph.python.subprocess-shell-true",
      title: "Subprocess invoked with shell=True",
      description: "Command injection risk",
      severity: "high",
      file_path: "app.py",
      line_start: 4,
      line_end: 4,
      package_name: null,
      package_version: null,
      fixed_version: null,
      cve_ids: [],
      cwe_ids: ["CWE-78"],
      evidence_json: { snippet: "subprocess.run(cmd, shell=True)" },
      remediation: "Use shell=False",
      raw_source_ref: { format: "semgrep_json", result_index: 0 },
      fingerprint: "abc123def456",
      detected_at: "2026-12-11T17:06:00Z",
      created_at: "2026-12-11T17:06:00Z",
    },
  ],
  total: 1,
  page: 1,
  page_size: 15,
  summary: {
    total: 1,
    by_severity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
    by_scanner: { semgrep: 1, "osv-scanner": 0, trivy: 0 },
  },
};

describe("Phase 3 Security Scans & Findings UI", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    sessionStorage.clear();
    window.history.pushState({}, "", "/");
  });

  it("displays scanner readiness, launches repository scan, and renders findings detail", async () => {
    const scansList: Array<Record<string, unknown>> = [];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/refresh")) {
        return Promise.resolve(
          new Response(JSON.stringify(SESSION_ANALYST), { status: 200, headers: { "content-type": "application/json" } }),
        );
      }
      if (url.endsWith("/api/v1/workspaces?include_archived=true")) {
        return Promise.resolve(
          new Response(JSON.stringify(WORKSPACE_ANALYST), { status: 200, headers: { "content-type": "application/json" } }),
        );
      }
      if (url.endsWith("/scanners")) {
        return Promise.resolve(
          new Response(JSON.stringify(SCANNERS_STATUS), { status: 200, headers: { "content-type": "application/json" } }),
        );
      }
      if (url.includes("/assets?")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              items: [],
              total: 0,
              page: 1,
              page_size: 100,
              summary: { workspace_id: "ws-1", total_active: 0, total_archived: 0, by_category: {}, by_criticality: {}, by_environment: {} },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/artifacts/repository")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              id: "art-1",
              workspace_id: "ws-1",
              asset_id: null,
              uploaded_by: "u-analyst",
              source_type: "repository",
              original_filename: null,
              repository_url: "https://github.com/Ishan-0707/AgesisGraph.git",
              git_ref: "main",
              content_type: null,
              sha256: null,
              size_bytes: null,
              sbom_format: null,
              validation_status: "validated",
              validation_error: null,
              metadata_json: {},
              created_at: "2026-12-11T17:05:00Z",
            }),
            { status: 201, headers: { "content-type": "application/json" } },
          ),
        );
      }
      if (url.endsWith("/scans") && init?.method === "POST") {
        const created = {
          id: "scan-1",
          workspace_id: "ws-1",
          asset_id: null,
          artifact_id: "art-1",
          created_by: "u-analyst",
          celery_task_id: "task-1",
          scanners_requested: ["semgrep", "osv-scanner", "trivy"],
          status: "completed",
          total_findings: 1,
          error_message: null,
          started_at: "2026-12-11T17:05:01Z",
          completed_at: "2026-12-11T17:05:03Z",
          duration_ms: 2000,
          created_at: "2026-12-11T17:05:00Z",
          updated_at: "2026-12-11T17:05:03Z",
          executions: [
            {
              id: "ex-1",
              scan_job_id: "scan-1",
              scanner_name: "semgrep",
              scanner_version: "1.189.0",
              status: "succeeded",
              exit_code: 0,
              command_summary: "semgrep scan",
              stdout_excerpt: null,
              stderr_excerpt: null,
              findings_count: 1,
              error_message: null,
              duration_ms: 1200,
              started_at: null,
              completed_at: null,
            },
          ],
          artifact: null,
        };
        scansList.push(created);
        return Promise.resolve(
          new Response(JSON.stringify(created), { status: 202, headers: { "content-type": "application/json" } }),
        );
      }
      if (url.includes("/scans?")) {
        return Promise.resolve(
          new Response(JSON.stringify({ items: scansList, total: scansList.length, page: 1, page_size: 10 }), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.endsWith("/findings/fnd-1")) {
        return Promise.resolve(
          new Response(JSON.stringify(FINDINGS_PAGE.items[0]), { status: 200, headers: { "content-type": "application/json" } }),
        );
      }
      if (url.includes("/findings")) {
        return Promise.resolve(
          new Response(JSON.stringify(FINDINGS_PAGE), { status: 200, headers: { "content-type": "application/json" } }),
        );
      }
      if (url.endsWith("/api/v1/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "healthy",
              timestamp: "2026-12-11T17:05:00Z",
              version: "0.1.0",
              environment: "development",
              services: {
                database: { status: "healthy", latency_ms: 1.5, pgvector_enabled: true, pgvector_version: "1.0.0", error: null },
                redis: { status: 200, latency_ms: 1.0, error: null },
              },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            name: "AegisGraph",
            version: "0.1.0",
            environment: "development",
            api_version: "v1",
            current_phase: 3,
            phase_name: "Security Ingestion & Assessment Engine",
            timestamp: "2026-12-11T17:05:00Z",
            runtime: { python_version: "3.12.16", fastapi_version: "0.167.0", sqlalchemy_version: "2.1.10" },
            services: {
              database: { status: "healthy", latency_ms: 1.5, pgvector_enabled: true, pgvector_version: "1.0.0", error: null },
              redis: { status: "healthy", latency_ms: 1.0, error: null },
            },
            modules: [],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      );
    });

    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Security Overview" })).toBeInTheDocument();
    });

    await user.click(screen.getByRole("link", { name: /^Security Scans$/i }));
    await waitFor(() => {
      expect(screen.getByText("1.189.0")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /https repo/i }));
    await user.type(
      screen.getByLabelText("Authorized HTTPS Repository URL"),
      "https://github.com/Ishan-0707/AgesisGraph.git",
    );
    await user.click(screen.getByRole("button", { name: /run security scan/i }));

    await waitFor(() => {
      expect(screen.getByText(/Scan Execution Telemetry/i)).toBeInTheDocument();
    });

    await user.click(screen.getByRole("link", { name: /security findings/i }));
    await waitFor(() => {
      expect(screen.getByText("Subprocess invoked with shell=True")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("link", { name: "Subprocess invoked with shell=True" }));
    await waitFor(() => {
      expect(screen.getByText("Use shell=False")).toBeInTheDocument();
    });
  });
});
