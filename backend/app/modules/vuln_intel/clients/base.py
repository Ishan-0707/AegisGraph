"""Shared async HTTP transport, retry/backoff, and error sanitization for intel clients."""

import asyncio
from typing import Any

import httpx


def sanitize_provider_message(message: str, secrets: tuple[str | None, ...] = ()) -> str:
    """Strip any sensitive credentials and bound error length."""
    cleaned = message
    for secret in secrets:
        if secret and len(secret) >= 4:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    if len(cleaned) > 400:
        return cleaned[:400] + "..."
    return cleaned


class ProviderClientError(Exception):
    """Normalized exception raised when a threat-intel provider fails."""

    def __init__(
        self,
        *,
        provider: str,
        message: str,
        status_code: int | None = None,
        rate_limited: bool = False,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.message = message
        self.status_code = status_code
        self.rate_limited = rate_limited
        self.retryable = retryable


class AsyncIntelHttpClient:
    """Centralized async HTTP client with timeouts, retries, and Retry-After respect."""

    def __init__(
        self,
        *,
        provider: str,
        timeout_seconds: float = 20.0,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.5,
        secrets_to_mask: tuple[str | None, ...] = (),
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.provider = provider
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.backoff_base_seconds = backoff_base_seconds
        self.secrets_to_mask = secrets_to_mask
        self.transport = transport

    async def get_json(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        allow_404: bool = False,
    ) -> tuple[int, Any | None]:
        """Execute GET request returning (status_code, decoded_json_or_none)."""
        req_headers = {
            "Accept": "application/json",
            "User-Agent": "AegisGraph-ThreatIntel/0.1",
            **(headers or {}),
        }
        attempt = 0
        last_error: ProviderClientError | None = None

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout_seconds),
            follow_redirects=True,
            transport=self.transport,
        ) as client:
            while attempt <= self.max_retries:
                try:
                    response = await client.get(url, params=params, headers=req_headers)
                except httpx.TimeoutException as exc:
                    last_error = ProviderClientError(
                        provider=self.provider,
                        message=sanitize_provider_message(
                            f"{self.provider} request timed out after {self.timeout_seconds}s.",
                            self.secrets_to_mask,
                        ),
                        retryable=True,
                    )
                    if attempt < self.max_retries:
                        await asyncio.sleep(self.backoff_base_seconds * (2**attempt))
                        attempt += 1
                        continue
                    raise last_error from exc
                except httpx.HTTPError as exc:
                    last_error = ProviderClientError(
                        provider=self.provider,
                        message=sanitize_provider_message(
                            f"{self.provider} HTTP transport error: {exc}",
                            self.secrets_to_mask,
                        ),
                        retryable=True,
                    )
                    if attempt < self.max_retries:
                        await asyncio.sleep(self.backoff_base_seconds * (2**attempt))
                        attempt += 1
                        continue
                    raise last_error from exc

                if allow_404 and response.status_code == 404:
                    return 404, None

                if response.status_code in (429, 502, 503, 504):
                    retry_after_raw = response.headers.get("Retry-After")
                    delay = self.backoff_base_seconds * (2**attempt)
                    if retry_after_raw and retry_after_raw.isdigit():
                        delay = min(float(retry_after_raw), 10.0)
                    last_error = ProviderClientError(
                        provider=self.provider,
                        message=f"{self.provider} returned HTTP {response.status_code}.",
                        status_code=response.status_code,
                        rate_limited=(response.status_code == 429),
                        retryable=True,
                    )
                    if attempt < self.max_retries:
                        await asyncio.sleep(delay)
                        attempt += 1
                        continue
                    raise last_error

                if response.status_code >= 400:
                    raise ProviderClientError(
                        provider=self.provider,
                        message=sanitize_provider_message(
                            f"{self.provider} returned HTTP {response.status_code}.",
                            self.secrets_to_mask,
                        ),
                        status_code=response.status_code,
                        rate_limited=(response.status_code == 429),
                        retryable=False,
                    )

                try:
                    return response.status_code, response.json()
                except ValueError as exc:
                    raise ProviderClientError(
                        provider=self.provider,
                        message=f"{self.provider} returned invalid JSON payload.",
                        status_code=response.status_code,
                        retryable=False,
                    ) from exc

        assert last_error is not None
        raise last_error
