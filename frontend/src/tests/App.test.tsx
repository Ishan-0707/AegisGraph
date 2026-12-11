import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";

import { App } from "@/app/App";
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
      pgvector_version: "0.8.0",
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
  current_phase: 1,
  phase_name: "Project Foundation & Design System",
  timestamp: "2026-12-11T16:30:00Z",
  runtime: {
    python_version: "3.12.8",
    fastapi_version: "0.115.0",
    sqlalchemy_version: "2.0.36",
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
      status: "not_implemented",
    },
  ],
};

function mockFetchSuccess() {
  return vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
    const url = String(input);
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

describe("AegisGraph App Foundation", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.history.pushState({}, "", "/");
  });

  it("renders Foundation Preview with live backend health and no theme switcher", async () => {
    mockFetchSuccess();
    render(<App />);

    expect(screen.getByText("AegisGraph Foundation Preview")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText("Backend Connected")).toBeInTheDocument();
    });
    expect(screen.getByText("v0.8.0")).toBeInTheDocument();
    expect(screen.getByText("Project Foundation & Design System")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /theme|light/i })).not.toBeInTheDocument();
  });

  it("renders error state and unreachable indicator when backend fails", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("ECONNREFUSED"));
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Backend Health Check Failed")).toBeInTheDocument();
    });
    expect(screen.getByText("API Unreachable")).toBeInTheDocument();
  });

  it("navigates to future phase placeholder without fabricating data", async () => {
    mockFetchSuccess();
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByText("Backend Connected")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("link", { name: /assets & crown jewels/i }));
    expect(
      screen.getByText("Assets & Crown Jewels Is Not Yet Implemented"),
    ).toBeInTheDocument();
    expect(screen.getByText("Scheduled · Phase 2")).toBeInTheDocument();
  });
});
