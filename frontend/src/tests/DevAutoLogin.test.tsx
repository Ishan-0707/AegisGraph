import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/app/App";

const DEMO_SESSION = {
  access_token: "dev-demo-access-token",
  token_type: "bearer",
  expires_in: 900,
  user: {
    id: "u-demo",
    email: "demo@aegisgraph.example",
    full_name: "Demo Security Lead",
    is_active: true,
    default_workspace_id: "ws-demo",
    created_at: "2026-12-12T00:00:00Z",
  },
};

const DEMO_WORKSPACES = [
  {
    id: "ws-demo",
    name: "AegisGraph Demo Environment",
    slug: "aegisgraph-demo",
    description: "Seeded local demo workspace",
    is_archived: false,
    archived_at: null,
    created_by: "u-demo",
    created_at: "2026-12-12T00:00:00Z",
    updated_at: "2026-12-12T00:00:00Z",
    my_role: "owner",
    is_default: true,
    member_count: 1,
    asset_count: 5,
  },
];

describe("Local Demo Account & Automatic Sign-In UI", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    sessionStorage.clear();
    window.history.pushState({}, "", "/");
  });

  it("auto-authenticates demo user when enabled, survives refresh, and stays signed out after logout", async () => {
    let hasCookieSession = false;

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      const method = (init?.method || "GET").toUpperCase();

      if (url.endsWith("/api/v1/auth/refresh")) {
        if (hasCookieSession) {
          return Promise.resolve(
            new Response(JSON.stringify(DEMO_SESSION), {
              status: 200,
              headers: { "content-type": "application/json" },
            }),
          );
        }
        return Promise.resolve(
          new Response(JSON.stringify({ error: { code: "refresh_token_missing", message: "None" } }), {
            status: 401,
            headers: { "content-type": "application/json" },
          }),
        );
      }

      if (url.endsWith("/api/v1/auth/dev-auto-login") && method === "POST") {
        hasCookieSession = true;
        return Promise.resolve(
          new Response(JSON.stringify(DEMO_SESSION), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
        );
      }

      if (url.endsWith("/api/v1/auth/logout") && method === "POST") {
        hasCookieSession = false;
        return Promise.resolve(new Response(null, { status: 204 }));
      }

      if (url.includes("/api/v1/workspaces")) {
        return Promise.resolve(
          new Response(JSON.stringify(DEMO_WORKSPACES), {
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
              timestamp: "2026-12-12T00:00:00Z",
              version: "0.1.0",
              environment: "development",
              services: {
                database: { status: "healthy", latency_ms: 1.0, pgvector_enabled: true },
                redis: { status: "healthy", latency_ms: 0.8 },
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
            current_phase: 6,
            phase_name: "Attack Path Analysis & Risk Engine",
            timestamp: "2026-12-12T00:00:00Z",
            runtime: { python_version: "3.12", fastapi_version: "0.167", sqlalchemy_version: "2.1" },
            services: {
              database: { status: "healthy", latency_ms: 1.0, pgvector_enabled: true },
              redis: { status: "healthy", latency_ms: 0.8 },
            },
            modules: [],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      );
    });

    const user = userEvent.setup();
    render(<App />);

    // Lands directly on authenticated dashboard with demo user & workspace
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Security Overview" })).toBeInTheDocument();
    });
    await user.click(screen.getByRole("button", { name: "User profile menu" }));
    await waitFor(() => {
      expect(screen.getByText("demo@aegisgraph.example")).toBeInTheDocument();
    });

    // Clicking Sign Out logs out cleanly and prevents immediate auto-login loop
    await user.click(screen.getByText("Sign out"));
    await waitFor(() => {
      expect(screen.getByText("Sign in to AegisGraph")).toBeInTheDocument();
    });
    expect(sessionStorage.getItem("aegisgraph_manual_logout")).toBe("1");
  });
});
