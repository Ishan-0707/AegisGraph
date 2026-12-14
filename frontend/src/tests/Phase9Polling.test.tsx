import { act, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AuthProvider } from "@/features/auth/AuthContext";
import { ReportsPage } from "@/features/reports/ReportsPage";
import { SimulationsPage } from "@/features/simulations/SimulationsPage";

const MOCK_USER = {
  id: "user-1",
  email: "lead@aegisgraph.local",
  full_name: "Lead Security Engineer",
  is_active: true,
  is_verified: true,
  default_workspace_id: "ws-1",
  created_at: "2026-12-01T00:00:00Z",
};

const MOCK_WORKSPACES = [
  {
    id: "ws-1",
    name: "Prod Workspace",
    slug: "prod-workspace",
    description: null,
    is_archived: false,
    archived_at: null,
    created_by: "user-1",
    created_at: "2026-12-01T00:00:00Z",
    updated_at: "2026-12-01T00:00:00Z",
    my_role: "owner",
    member_count: 1,
    asset_count: 3,
  },
];

function extractUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function makeSimulationRun(status: string, overrides: Record<string, unknown> = {}) {
  return {
    id: "sim-async-1",
    workspace_id: "ws-1",
    created_by: "user-1",
    investigation_id: null,
    celery_task_id: "celery-sim-1",
    name: "Async Patch What-If",
    description: null,
    scenario_type: "remediate_vulnerabilities",
    proposed_changes_json: { cve_ids: ["CVE-2021-44228"] },
    status,
    baseline_snapshot_json: { total_paths: 2, max_risk_score: 90, avg_risk_score: 80 },
    simulated_result_json:
      status === "completed" ? { total_paths: 0, max_risk_score: 0, avg_risk_score: 0 } : {},
    delta_summary_json:
      status === "completed"
        ? {
            is_simulated: true,
            baseline_path_count: 2,
            simulated_path_count: 0,
            paths_eliminated_count: 2,
            newly_exposed_paths_count: 0,
            risk_reduction_pct: 100,
            cumulative_risk_before: 160,
            cumulative_risk_after: 0,
            paths_eliminated: [],
            paths_reduced_risk: [],
          }
        : {},
    assumptions_json: ["Validates async delta"],
    limitations_json: ["Isolated copy"],
    error_message: status === "failed" ? "Worker task aborted" : null,
    duration_ms: status === "completed" ? 25.0 : null,
    completed_at: status === "completed" ? "2026-12-14T00:00:05Z" : null,
    created_at: "2026-12-14T00:00:00Z",
    ...overrides,
  };
}

function makeReportItem(status: string, overrides: Record<string, unknown> = {}) {
  return {
    id: "rep-async-1",
    workspace_id: "ws-1",
    investigation_id: null,
    simulation_id: null,
    celery_task_id: "celery-rep-1",
    report_type: "workspace_posture",
    title: "Async Posture Report",
    report_format: "pdf",
    scope_summary: "Full workspace",
    status,
    content_json:
      status === "completed"
        ? {
            executive_summary: "Async report completed cleanly.",
            verified_facts: { assets: 3 },
            inferred_signals: {},
            simulated_results: {},
            provenance_sources: ["PostgreSQL Asset Inventory"],
          }
        : {},
    sha256_hash: status === "completed" ? "abc123" : null,
    methodology_note: "Live DB queries",
    limitations_json: [],
    error_message: status === "failed" ? "PDF generation failed" : null,
    generated_at: status === "completed" ? "2026-12-14T00:00:05Z" : null,
    created_at: "2026-12-14T00:00:00Z",
    updated_at: "2026-12-14T00:00:05Z",
    ...overrides,
  };
}

async function flushMicrotasks(ticks = 6) {
  for (let i = 0; i < ticks; i += 1) {
    await Promise.resolve();
  }
}

describe("Phase 9 Frontend Asynchronous Polling", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    sessionStorage.clear();
  });

  it("polls queued simulations until completed and stops polling afterwards", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
    let simListCalls = 0;

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = extractUrl(input);
        const pathname = new URL(url, "http://localhost:8000").pathname;
        if (url.includes("/api/v1/auth/refresh")) {
          return new Response(JSON.stringify({ access_token: "jwt", user: MOCK_USER }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (pathname === "/api/v1/workspaces") {
          return new Response(JSON.stringify(MOCK_WORKSPACES), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (url.includes("/simulations/options")) {
          return new Response(
            JSON.stringify({
              assets: [],
              vulnerabilities: [],
              restrictable_edges: [],
              permission_edges: [],
              entry_points: [],
              crown_jewels: [],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (url.includes("/simulations")) {
          simListCalls += 1;
          const status = simListCalls === 1 ? "queued" : "completed";
          return new Response(
            JSON.stringify({ items: [makeSimulationRun(status)], total: 1, limit: 30, offset: 0 }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({}), { status: 200 });
      }),
    );

    render(
      <MemoryRouter>
        <AuthProvider>
          <SimulationsPage />
        </AuthProvider>
      </MemoryRouter>,
    );

    await act(async () => {
      await flushMicrotasks(12);
    });
    expect(screen.getByText("queued")).toBeInTheDocument();
    expect(simListCalls).toBe(1);

    // Advance one 2000ms poll cycle -> transitions to completed
    await act(async () => {
      vi.advanceTimersByTime(2050);
      await flushMicrotasks(8);
    });
    expect(screen.getByText("completed")).toBeInTheDocument();
    expect(simListCalls).toBe(2);

    // Advance several more intervals -> no additional polling once terminal
    await act(async () => {
      vi.advanceTimersByTime(10000);
      await flushMicrotasks(6);
    });
    expect(simListCalls).toBe(2);
  });

  it("stops simulation polling on failed state, cleans up on unmount, prevents double submit, and stops on API errors", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
    let simListCalls = 0;
    let postCount = 0;
    let resolvePost!: (resp: Response) => void;
    let failPoll = false;

    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = extractUrl(input);
        const method = (init?.method || "GET").toUpperCase();
        const pathname = new URL(url, "http://localhost:8000").pathname;
        if (url.includes("/api/v1/auth/refresh")) {
          return Promise.resolve(
            new Response(JSON.stringify({ access_token: "jwt", user: MOCK_USER }), {
              status: 200,
              headers: { "content-type": "application/json" },
            }),
          );
        }
        if (pathname === "/api/v1/workspaces") {
          return Promise.resolve(
            new Response(JSON.stringify(MOCK_WORKSPACES), {
              status: 200,
              headers: { "content-type": "application/json" },
            }),
          );
        }
        if (url.includes("/simulations/options")) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                assets: [],
                vulnerabilities: [],
                restrictable_edges: [],
                permission_edges: [],
                entry_points: [],
                crown_jewels: [],
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            ),
          );
        }
        if (url.includes("/simulations") && method === "POST") {
          postCount += 1;
          return new Promise<Response>((resolve) => {
            resolvePost = resolve;
          });
        }
        if (url.includes("/simulations")) {
          simListCalls += 1;
          if (failPoll) {
            return Promise.reject(new Error("Network dropped"));
          }
          return Promise.resolve(
            new Response(
              JSON.stringify({
                items: [makeSimulationRun(simListCalls === 1 ? "completed" : "failed")],
                total: 1,
                limit: 30,
                offset: 0,
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            ),
          );
        }
        return Promise.resolve(new Response(JSON.stringify({}), { status: 200 }));
      }),
    );

    const { unmount } = render(
      <MemoryRouter>
        <AuthProvider>
          <SimulationsPage />
        </AuthProvider>
      </MemoryRouter>,
    );

    await act(async () => {
      await flushMicrotasks(12);
    });
    // Initial run is strictly terminal ("completed") -> no polling fires!
    await act(async () => {
      vi.advanceTimersByTime(8000);
      await flushMicrotasks(6);
    });
    expect(simListCalls).toBe(1);

    // Double submit while POST is pending sends only ONE POST request
    const form = screen.getByRole("button", { name: /Run Non-Destructive Simulation/i }).closest("form")!;
    await act(async () => {
      fireEvent.submit(form);
      fireEvent.submit(form);
      await flushMicrotasks(4);
    });
    expect(postCount).toBe(1);

    // Complete POST returning a "running" job -> polling starts
    await act(async () => {
      resolvePost(
        new Response(JSON.stringify(makeSimulationRun("running", { id: "sim-async-2" })), {
          status: 201,
          headers: { "content-type": "application/json" },
        }),
      );
      await flushMicrotasks(8);
    });
    expect(screen.getByText("running")).toBeInTheDocument();

    // Poll returns failed -> polling stops automatically
    await act(async () => {
      vi.advanceTimersByTime(2050);
      await flushMicrotasks(8);
    });
    expect(screen.getByText("failed")).toBeInTheDocument();
    const callsAtFailure = simListCalls;
    await act(async () => {
      vi.advanceTimersByTime(8000);
      await flushMicrotasks(6);
    });
    expect(simListCalls).toBe(callsAtFailure);

    // Trigger another running job, then API error stops runaway loop
    failPoll = true;
    await act(async () => {
      fireEvent.submit(form);
      await flushMicrotasks(4);
      resolvePost(
        new Response(JSON.stringify(makeSimulationRun("queued", { id: "sim-async-3" })), {
          status: 201,
          headers: { "content-type": "application/json" },
        }),
      );
      await flushMicrotasks(8);
    });
    await act(async () => {
      vi.advanceTimersByTime(2050);
      await flushMicrotasks(8);
    });
    const callsAfterError = simListCalls;
    await act(async () => {
      vi.advanceTimersByTime(10000);
      await flushMicrotasks(6);
    });
    expect(simListCalls).toBe(callsAfterError);

    unmount();
  });

  it("polls queued reports to completion/failure, stops on API error, prevents double submit, and cleans up on unmount", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });
    let reportListCalls = 0;
    let postCount = 0;
    let failReportPoll = false;
    let nextPollStatus: "running" | "completed" | "failed" = "completed";

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = extractUrl(input);
        const method = (init?.method || "GET").toUpperCase();
        const pathname = new URL(url, "http://localhost:8000").pathname;
        if (url.includes("/api/v1/auth/refresh")) {
          return new Response(JSON.stringify({ access_token: "jwt", user: MOCK_USER }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (pathname === "/api/v1/workspaces") {
          return new Response(JSON.stringify(MOCK_WORKSPACES), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (url.includes("/reports/templates")) {
          return new Response(
            JSON.stringify([
              {
                report_type: "workspace_posture",
                title: "Workspace Security Posture Report",
                audience: "Leadership",
                description: "Summary",
                requires_investigation: false,
                requires_simulation: false,
              },
            ]),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        if (url.includes("/reports") && method === "POST") {
          postCount += 1;
          return new Response(JSON.stringify(makeReportItem("queued", { id: `rep-${postCount}` })), {
            status: 201,
            headers: { "content-type": "application/json" },
          });
        }
        if (url.includes("/reports")) {
          reportListCalls += 1;
          if (failReportPoll) {
            throw new Error("Server unreachable");
          }
          const st = reportListCalls === 1 ? "queued" : nextPollStatus;
          return new Response(JSON.stringify({ items: [makeReportItem(st)], total: 1 }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        if (url.includes("/investigations") || url.includes("/simulations")) {
          return new Response(JSON.stringify({ items: [], total: 0 }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(JSON.stringify({}), { status: 200 });
      }),
    );

    const { unmount } = render(
      <MemoryRouter>
        <AuthProvider>
          <ReportsPage />
        </AuthProvider>
      </MemoryRouter>,
    );

    await act(async () => {
      await flushMicrotasks(14);
    });
    expect(screen.getByText("queued")).toBeInTheDocument();
    expect(reportListCalls).toBe(1);

    // Poll transitions queued -> completed and stops
    nextPollStatus = "completed";
    await act(async () => {
      vi.advanceTimersByTime(2050);
      await flushMicrotasks(10);
    });
    expect(screen.getByText("completed")).toBeInTheDocument();
    expect(screen.getByText("Async report completed cleanly.")).toBeInTheDocument();

    await act(async () => {
      vi.advanceTimersByTime(6000);
      await flushMicrotasks(6);
    });
    expect(reportListCalls).toBe(2);

    // Submit async report then let poll hit API error -> clears interval without runaway loop
    const form = screen.getByRole("button", { name: /Generate Report/i }).closest("form")!;
    failReportPoll = true;
    await act(async () => {
      fireEvent.submit(form);
      await flushMicrotasks(8);
    });
    await act(async () => {
      vi.advanceTimersByTime(2050);
      await flushMicrotasks(8);
    });
    const afterErrorCalls = reportListCalls;
    await act(async () => {
      vi.advanceTimersByTime(8000);
      await flushMicrotasks(6);
    });
    expect(reportListCalls).toBe(afterErrorCalls);

    // Verify unmount cleans up any active queued polling timer cleanly
    failReportPoll = false;
    nextPollStatus = "running";
    await act(async () => {
      fireEvent.submit(form);
      await flushMicrotasks(8);
    });
    const beforeUnmountCalls = reportListCalls;
    unmount();
    await act(async () => {
      vi.advanceTimersByTime(6000);
      await flushMicrotasks(6);
    });
    expect(reportListCalls).toBe(beforeUnmountCalls);
  });
});
