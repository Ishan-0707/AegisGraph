import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiClientError, apiRequest } from "@/lib/api/client";

describe("apiRequest", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("parses JSON response on 200 OK", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ status: "healthy" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );

    const res = await apiRequest<{ status: string }>("/api/v1/health");
    expect(res.status).toBe(200);
    expect(res.data.status).toBe("healthy");
  });

  it("allows 503 health diagnostics payload when configured", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ status: "degraded" }), {
        status: 503,
        headers: { "content-type": "application/json" },
      }),
    );

    const res = await apiRequest<{ status: string }>("/api/v1/health", {
      allowStatuses: [503],
    });
    expect(res.status).toBe(503);
    expect(res.data.status).toBe("degraded");
  });

  it("throws ApiClientError with backend error details on failure", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          error: {
            code: "validation_error",
            message: "Invalid input",
            request_id: "req-123",
          },
        }),
        {
          status: 422,
          headers: { "content-type": "application/json" },
        },
      ),
    );

    await expect(apiRequest("/api/v1/system/info")).rejects.toMatchObject({
      name: "ApiClientError",
      status: 422,
      code: "validation_error",
      message: "Invalid input",
      requestId: "req-123",
    } satisfies Partial<ApiClientError>);
  });

  it("throws network_error when fetch rejects", async () => {
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("Connection refused"));

    await expect(apiRequest("/api/v1/health")).rejects.toMatchObject({
      status: 0,
      code: "network_error",
      message: "Connection refused",
    });
  });
});
