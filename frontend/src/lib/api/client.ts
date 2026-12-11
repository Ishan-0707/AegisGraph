export interface ApiErrorPayload {
  error?: {
    code?: string;
    message?: string;
    details?: unknown;
    request_id?: string;
  };
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId?: string;
  readonly details?: unknown;

  constructor(
    message: string,
    options: {
      status: number;
      code?: string;
      requestId?: string;
      details?: unknown;
    },
  ) {
    super(message);
    this.name = "ApiClientError";
    this.status = options.status;
    this.code = options.code ?? "api_error";
    this.requestId = options.requestId;
    this.details = options.details;
  }
}

export function getApiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL as string | undefined;
  return (configured && configured.trim().length > 0
    ? configured.trim()
    : "http://localhost:8000"
  ).replace(/\/+$/, "");
}

export interface RequestOptions extends RequestInit {
  allowStatuses?: number[];
  timeoutMs?: number;
}

export async function apiRequest<T>(
  path: string,
  options: RequestOptions = {},
): Promise<{ status: number; data: T }> {
  const { allowStatuses = [], timeoutMs = 8000, headers, ...fetchInit } = options;
  const url = `${getApiBaseUrl()}${path.startsWith("/") ? path : `/${path}`}`;

  const controller = new AbortController();
  const timeoutHandle = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      ...fetchInit,
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        ...headers,
      },
    });

    const isAllowed = response.ok || allowStatuses.includes(response.status);
    const contentType = response.headers.get("content-type") ?? "";
    const isJson = contentType.includes("application/json");
    const parsed = isJson ? ((await response.json()) as unknown) : null;

    if (!isAllowed) {
      const errPayload = parsed as ApiErrorPayload | null;
      throw new ApiClientError(
        errPayload?.error?.message ?? `Request failed with status ${response.status}`,
        {
          status: response.status,
          code: errPayload?.error?.code ?? `http_${response.status}`,
          requestId: errPayload?.error?.request_id,
          details: errPayload?.error?.details,
        },
      );
    }

    return { status: response.status, data: parsed as T };
  } catch (err) {
    if (err instanceof ApiClientError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiClientError("Backend request timed out.", {
        status: 0,
        code: "request_timeout",
      });
    }
    throw new ApiClientError(
      err instanceof Error ? err.message : "Unable to reach backend service.",
      {
        status: 0,
        code: "network_error",
      },
    );
  } finally {
    clearTimeout(timeoutHandle);
  }
}
