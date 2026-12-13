import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/app/App";

const SESSION_VIEWER = {
  access_token: "viewer-token",
  token_type: "bearer",
  expires_in: 900,
  user: {
    id: "u-viewer",
    email: "viewer@aegis.local",
    full_name: "Vera Viewer",
    is_active: true,
    default_workspace_id: "ws-1",
    created_at: "2026-12-11T16:00:00Z",
  },
};

const WORKSPACE_VIEWER = [
  {
    id: "ws-1",
    name: "Prod Perimeter",
    slug: "prod-perimeter-123456",
    description: "Read-only workspace",
    is_archived: false,
    archived_at: null,
    created_by: "u-owner",
    created_at: "2026-12-11T16:00:00Z",
    updated_at: "2026-12-11T16:00:00Z",
    my_role: "viewer",
    is_default: true,
    member_count: 2,
    asset_count: 1,
  },
];

const ASSETS_LIST = {
  items: [
    {
      id: "asset-1",
      workspace_id: "ws-1",
      name: "edge-waf-01",
      asset_type: "network_device",
      description: "Primary ingress firewall",
      hostname: "waf-01.prod.internal",
      ip_address: "10.0.0.10",
      operating_system: "Hardened Linux",
      environment: "production",
      criticality: "critical",
      business_owner: "NetSec",
      tags: ["perimeter"],
      is_archived: false,
      archived_at: null,
      created_by: "u-owner",
      created_at: "2026-12-11T16:00:00Z",
      updated_at: "2026-12-11T16:00:00Z",
    },
  ],
  total: 1,
  page: 1,
  page_size: 10,
  summary: {
    workspace_id: "ws-1",
    total_active: 1,
    total_archived: 0,
    by_category: { network_device: 1 },
    by_criticality: { critical: 1, high: 0, medium: 0, low: 0 },
    by_environment: { production: 1, staging: 0, development: 0 },
  },
};

describe("Phase 2 Auth, RBAC, Assets, and Audit UI Flows", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    sessionStorage.clear();
    window.history.pushState({}, "", "/");
  });

  it("allows login and renders workspace asset inventory", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/refresh")) {
        return Promise.resolve(
          new Response(JSON.stringify({ error: { code: "refresh_token_missing", message: "No cookie" } }), {
            status: 401,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.endsWith("/api/v1/auth/login")) {
        return Promise.resolve(
          new Response(JSON.stringify(SESSION_VIEWER), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/assets")) {
        return Promise.resolve(
          new Response(JSON.stringify(ASSETS_LIST), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.includes("/api/v1/workspaces")) {
        return Promise.resolve(
          new Response(JSON.stringify(WORKSPACE_VIEWER), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }
      if (url.endsWith("/api/v1/health")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              status: "healthy",
              timestamp: "2026-12-11T16:30:00Z",
              version: "0.1.0",
              environment: "development",
              services: {
                database: { status: "healthy", latency_ms: 1.5, pgvector_enabled: true, pgvector_version: "1.0.0", error: null },
                redis: { status: "healthy", latency_ms: 1.0, error: null },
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
            current_phase: 2,
            phase_name: "Authentication, Workspaces & Asset Management",
            timestamp: "2026-12-11T16:30:00Z",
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
      expect(screen.getByText("Sign in to AegisGraph")).toBeInTheDocument();
    });

    await user.type(screen.getByLabelText("Work Email"), "viewer@aegis.local");
    await user.type(screen.getByLabelText("Password"), "StrongPass#2026");
    await user.click(screen.getByRole("button", { name: /sign in/i }));

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Security Overview" })).toBeInTheDocument();
    });

    // Navigate to Asset Inventory; Viewer sees assets but no Register Asset button
    await user.click(screen.getByRole("link", { name: /asset inventory/i }));
    await waitFor(() => {
      expect(screen.getByText("edge-waf-01")).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: /register asset/i })).not.toBeInTheDocument();

    await user.type(screen.getByRole("searchbox", { name: "Global search" }), "edge-waf-01");
    await user.keyboard("{Enter}");
    await waitFor(() => {
      expect(screen.getByRole("searchbox", { name: "Search assets" })).toHaveValue("edge-waf-01");
    });

    // Navigate to Audit Logs; Viewer sees restricted access state
    await user.click(screen.getByRole("link", { name: /audit logs/i }));
    expect(screen.getByText("Audit Trail Access Restricted")).toBeInTheDocument();
  });
});
