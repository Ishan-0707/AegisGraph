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

let accessTokenProvider: (() => string | null) | null = null;
let refreshHandler: (() => Promise<string | null>) | null = null;

export function registerAuthHandlers(handlers: {
  getAccessToken: () => string | null;
  refreshAccessToken: () => Promise<string | null>;
}): void {
  accessTokenProvider = handlers.getAccessToken;
  refreshHandler = handlers.refreshAccessToken;
}

export interface RequestOptions extends RequestInit {
  allowStatuses?: number[];
  timeoutMs?: number;
  skipAuth?: boolean;
  skipRefreshRetry?: boolean;
  json?: unknown;
}

export async function streamApiRequest(
  path: string,
  options: {
    method?: string;
    json?: unknown;
    timeoutMs?: number;
    signal?: AbortSignal;
    onEvent: (event: string, data: unknown) => void;
  },
): Promise<void> {
  const {
    method = "POST",
    json,
    timeoutMs = 45000,
    signal,
    onEvent,
  } = options;
  const execute = async (tokenOverride?: string | null) => {
    const headers = new Headers({ Accept: "text/event-stream", "Content-Type": "application/json" });
    const token = tokenOverride ?? accessTokenProvider?.() ?? null;
    if (token) headers.set("Authorization", `Bearer ${token}`);
    return fetch(`${getApiBaseUrl()}${path.startsWith("/") ? path : `/${path}`}`, {
      method,
      credentials: "include",
      signal,
      headers,
      body: json !== undefined ? JSON.stringify(json) : undefined,
    });
  };

  let response = await execute();
  if (response.status === 401 && refreshHandler) {
    const renewed = await refreshHandler();
    if (renewed) response = await execute(renewed);
  }
  if (!response.ok || !response.body) {
    throw new ApiClientError(
      `Streaming request failed with status ${response.status}.`,
      { status: response.status, code: `http_${response.status}` },
    );
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let timedOut = false;
  const timeout = window.setTimeout(() => timedOut = true, timeoutMs);

  try {
    while (true) {
      if (timedOut) throw new ApiClientError("Streaming request timed out.", { status: 0, code: "request_timeout" });
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let separator = buffer.indexOf("\n\n");
      while (separator >= 0) {
        const frame = buffer.slice(0, separator);
        buffer = buffer.slice(separator + 2);
        let event = "message";
        let data = "";
        for (const line of frame.split("\n")) {
          if (line.startsWith("event:")) event = line.slice(6).trim();
          if (line.startsWith("data:")) data += `${line.slice(5).trim()}\n`;
        }
        if (data) {
          try {
            onEvent(event, JSON.parse(data.trim()));
          } catch {
            onEvent(event, data.trim());
          }
        }
        separator = buffer.indexOf("\n\n");
      }
    }
  } finally {
    window.clearTimeout(timeout);
  }
}

export async function apiRequest<T>(
  path: string,
  options: RequestOptions = {},
): Promise<{ status: number; data: T }> {
  const {
    allowStatuses = [],
    timeoutMs = 8000,
    headers,
    skipAuth = false,
    skipRefreshRetry = false,
    json,
    body,
    ...fetchInit
  } = options;
  const url = `${getApiBaseUrl()}${path.startsWith("/") ? path : `/${path}`}`;

  const execute = async (tokenOverride?: string | null) => {
    const controller = new AbortController();
    const timeoutHandle = setTimeout(() => controller.abort(), timeoutMs);
    const mergedHeaders = new Headers(headers);
    mergedHeaders.set("Accept", "application/json");
    if (json !== undefined && !mergedHeaders.has("Content-Type")) {
      mergedHeaders.set("Content-Type", "application/json");
    }
    const token = tokenOverride ?? (skipAuth ? null : accessTokenProvider?.() ?? null);
    if (token && !mergedHeaders.has("Authorization")) {
      mergedHeaders.set("Authorization", `Bearer ${token}`);
    }

    try {
      return await fetch(url, {
        ...fetchInit,
        credentials: "include",
        signal: controller.signal,
        headers: mergedHeaders,
        body: json !== undefined ? JSON.stringify(json) : body,
      });
    } finally {
      clearTimeout(timeoutHandle);
    }
  };

  try {
    let response = await execute();

    if (
      response.status === 401 &&
      !skipAuth &&
      !skipRefreshRetry &&
      refreshHandler &&
      !path.startsWith("/api/v1/auth/refresh") &&
      !path.startsWith("/api/v1/auth/login") &&
      !path.startsWith("/api/v1/auth/register")
    ) {
      const renewedToken = await refreshHandler();
      if (renewedToken) {
        response = await execute(renewedToken);
      }
    }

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
  }
}

export async function apiDownloadBlob(
  path: string,
  timeoutMs = 20000,
): Promise<{ blob: Blob; filename: string }> {
  const url = `${getApiBaseUrl()}${path.startsWith("/") ? path : `/${path}`}`;
  const runFetch = async (tokenOverride?: string | null) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const headers = new Headers();
    const token = tokenOverride ?? accessTokenProvider?.() ?? null;
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
    try {
      return await fetch(url, { credentials: "include", signal: controller.signal, headers });
    } finally {
      clearTimeout(timer);
    }
  };

  let response = await runFetch();
  if (response.status === 401 && refreshHandler) {
    const renewed = await refreshHandler();
    if (renewed) {
      response = await runFetch(renewed);
    }
  }
  if (!response.ok) {
    throw new ApiClientError(`Download failed with status ${response.status}`, {
      status: response.status,
      code: `http_${response.status}`,
    });
  }
  const disp = response.headers.get("content-disposition") ?? "";
  const match = /filename="([^"]+)"/.exec(disp);
  return {
    blob: await response.blob(),
    filename: match?.[1] ?? "aegisgraph-download",
  };
}
