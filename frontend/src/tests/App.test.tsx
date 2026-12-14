import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/app/App";
import { PLATFORM_NAV_ITEMS } from "@/app/navigation";
import type { HealthResponse, SystemInfoResponse } from "@/lib/api/system";

const MOCK_HEALTH: HealthResponse = {
  status: "healthy",
  timestamp: "2026-12-11T16:30:00Z",
  version: "0.1.0",
  environment: "development",
  services: {
    database: {
      status: "healthy",
      latency_ms: 2.4,
      pgvector_enabled: true,
      pgvector_version: "1.0.0",
      error: null,
    },
    redis: {
      status: "healthy",
      latency_ms: 1.1,
      error: null,
    },
  },
};

const MOCK_INFO: SystemInfoResponse = {
  name: "AegisGraph",
  version: "0.1.0",
  environment: "development",
  api_version: "v1",
  current_phase: 2,
  phase_name: "Authentication, Workspaces & Asset Management",
  timestamp: "2026-12-11T16:30:00Z",
  runtime: {
    python_version: "3.12.16",
    fastapi_version: "0.167.0",
    sqlalchemy_version: "2.1.10",
  },
  services: MOCK_HEALTH.services,
  modules: [
    {
      phase: 1,
      key: "foundation",
      name: "Project Foundation & Design System",
      status: "active",
    },
    {
      phase: 2,
      key: "auth_assets",
      name: "Authentication, Workspaces & Asset Management",
      status: "active",
    },
    {
      phase: 3,
      key: "ingestion",
      name: "Security Ingestion & Assessment Engine",
      status: "active",
    },
    {
      phase: 4,
      key: "vuln_intel",
      name: "Vulnerability & Threat Intelligence",
      status: "active",
    },
    {
      phase: 5,
      key: "graph",
      name: "Graph Infrastructure & Relationship Intelligence",
      status: "active",
    },
    {
      phase: 6,
      key: "attack_paths",
      name: "Attack Path Analysis & Risk Engine",
      status: "not_implemented",
    },
  ],
};

const MOCK_SESSION = {
  access_token: "test-access-token",
  token_type: "bearer",
  expires_in: 900,
  user: {
    id: "u-1",
    email: "owner@aegis.local",
    full_name: "Alex Owner",
    is_active: true,
    default_workspace_id: "ws-1",
    created_at: "2026-12-11T16:00:00Z",
  },
};

const MOCK_WORKSPACES = [
  {
    id: "ws-1",
    name: "Core Production",
    slug: "core-prod-abc123",
    description: "Primary workspace",
    is_archived: false,
    archived_at: null,
    created_by: "u-1",
    created_at: "2026-12-11T16:00:00Z",
    updated_at: "2026-12-11T16:00:00Z",
    my_role: "owner",
    is_default: true,
    member_count: 1,
    asset_count: 3,
  },
];

function mockAuthenticatedSession({ failHealth = false } = {}) {
  return vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
    const url = String(input);
    if (url.endsWith("/api/v1/auth/refresh")) {
      return Promise.resolve(
        new Response(JSON.stringify(MOCK_SESSION), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      );
    }
    if (url.includes("/api/v1/workspaces")) {
      return Promise.resolve(
        new Response(JSON.stringify(MOCK_WORKSPACES), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      );
    }
    if (failHealth) {
      return Promise.reject(new Error("ECONNREFUSED"));
    }
    if (url.endsWith("/api/v1/health")) {
      return Promise.resolve(
        new Response(JSON.stringify(MOCK_HEALTH), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      );
    }
    return Promise.resolve(
      new Response(JSON.stringify(MOCK_INFO), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
  });
}

describe("AegisGraph App Foundation & Auth Guard", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    sessionStorage.clear();
    window.history.pushState({}, "", "/");
  });

  it("redirects unauthenticated visitors to /login", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({ error: { code: "refresh_token_missing", message: "Missing" } }),
        { status: 401, headers: { "content-type": "application/json" } },
      ),
    );

    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("Sign in to AegisGraph")).toBeInTheDocument();
    });
  });

  it("renders the security overview with unavailable source notice and no theme switcher", async () => {
    const fetchMock = mockAuthenticatedSession();
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Security Overview" })).toBeInTheDocument();
    });
    await waitFor(() => {
      expect(screen.getByText(/Some activity sources could not be loaded/)).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: "Refresh data" })).toBeInTheDocument();
    const healthRequestCount = fetchMock.mock.calls.filter(([input]) =>
      String(input).endsWith("/api/v1/health"),
    ).length;
    await user.click(screen.getByRole("button", { name: "Refresh backend connectivity" }));
    await waitFor(() => {
      expect(
        fetchMock.mock.calls.filter(([input]) => String(input).endsWith("/api/v1/health")).length,
      ).toBeGreaterThan(healthRequestCount);
    });
    expect(screen.getAllByText("AegisGraph").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Cybersecurity Intelligence").length).toBeGreaterThanOrEqual(1);
    expect(document.querySelector("aside")?.textContent).toContain("AegisGraph");
    expect(document.querySelector("header")?.textContent).not.toContain("AegisGraph");
    expect(document.querySelector("header")?.textContent).not.toContain("Cybersecurity Intelligence");
    expect(document.querySelector('header [data-testid="aegis-brand-mark"]')).toBeNull();
    expect(screen.queryByRole("button", { name: /theme|light/i })).not.toBeInTheDocument();
  });

  it("shows one-word sidebar labels with distinct icons and existing route targets", async () => {
    mockAuthenticatedSession();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Security Overview" })).toBeInTheDocument();
    });

    const expectedSidebarLabels = [
      ["Overview", "Overview", "/"],
      ["System", "System & Runtime", "/system/health"],
      ["Hardening", "Platform Hardening", "/system/hardening"],
      ["Assets", "Asset Inventory", "/assets"],
      ["Workspaces", "Workspaces", "/workspaces"],
      ["Members", "Members & RBAC", "/workspaces/members"],
      ["Settings", "Workspace Settings", "/workspaces/settings"],
      ["Audit", "Audit Logs", "/audit-logs"],
      ["Scans", "Security Scans", "/scans"],
      ["Findings", "Security Findings", "/findings"],
      ["Vulnerabilities", "Vulnerability Intel", "/vulnerabilities"],
      ["Graph", "Security Graph", "/graph"],
      ["Attacks", "Attack Paths", "/attack-paths"],
      ["Threats", "Threat Correlation", "/intelligence"],
      ["Analytics", "ML Threat Analytics", "/ml-analytics"],
      ["Analyst", "AI Security Analyst", "/analyst"],
      ["Simulator", "What-If Simulator", "/simulations"],
      ["Investigations", "Investigations", "/investigations"],
      ["Evidence", "Evidence Vault", "/evidence"],
      ["Reports", "Security Reports", "/reports"],
    ] as const;

    expect(new Set(PLATFORM_NAV_ITEMS.map((item) => item.icon)).size).toBe(PLATFORM_NAV_ITEMS.length);
    for (const [label, fullLabel, route] of expectedSidebarLabels) {
      const links = screen.getAllByRole("link", { name: new RegExp(`^${fullLabel}$`, "i") });
      expect(
        links.some((link) => link.getAttribute("href") === route && link.textContent?.trim() === label),
      ).toBe(true);
    }
  });

  it("renders error state and unreachable indicator when backend health fails", async () => {
    mockAuthenticatedSession({ failHealth: true });
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Platform health unavailable")).toBeInTheDocument();
    });
    expect(screen.getByRole("alert")).toHaveTextContent("ECONNREFUSED");
  });

  it("navigates to unavailable capability placeholder without fabricating data", async () => {
    mockAuthenticatedSession();
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Security Overview" })).toBeInTheDocument();
    });

    await user.click(screen.getByRole("link", { name: /platform hardening/i }));
    expect(screen.getByText("Platform Hardening Is Unavailable")).toBeInTheDocument();
    expect(screen.getByText("Unavailable")).toBeInTheDocument();
  });
});
