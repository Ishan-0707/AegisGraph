"""Provider-abstracted LLM client (OpenRouter default) with rate limits and timeouts."""

import asyncio
import json
import time
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any

import httpx
import redis

from app.core.config import Settings
from app.modules.ai_analyst.sanitizer import sanitize_untrusted_text


class LLMProviderError(RuntimeError):
    """Safe provider error guaranteed to omit credentials."""

    def __init__(self, provider: str, message: str, *, status_code: int | None = None) -> None:
        cleaned, _ = sanitize_untrusted_text(message, max_len=400)
        super().__init__(cleaned)
        self.provider = provider
        self.status_code = status_code


@dataclass(slots=True)
class LLMResult:
    content: str
    provider_name: str
    model_name: str
    latency_ms: int
    token_usage: dict[str, Any] = field(default_factory=dict)


class BaseLLMProvider(ABC):
    """Abstract interface allowing seamless switching across OpenRouter/OpenAI-compatible hosts."""

    provider_name: str
    model_name: str

    @abstractmethod
    def is_configured(self) -> bool:
        """Return True if non-empty credentials and endpoint are available."""

    @abstractmethod
    async def generate(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> LLMResult:
        """Generate complete assistant response text."""

    @abstractmethod
    async def stream_generate(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> AsyncIterator[str]:
        """Yield incremental text tokens when streaming is supported."""


class OpenAICompatibleProvider(BaseLLMProvider):
    """Async httpx client supporting OpenRouter and OpenAI-compatible chat endpoints."""

    def __init__(
        self,
        *,
        provider_name: str,
        base_url: str,
        api_key: str | None,
        model_name: str,
        timeout_seconds: int = 30,
        max_retries: int = 1,
        extra_headers: dict[str, str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.provider_name = provider_name
        self.base_url = base_url.rstrip("/")
        self._api_key = (api_key or "").strip()
        self.model_name = model_name
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.extra_headers = extra_headers or {}
        self._transport = transport

    def is_configured(self) -> bool:
        return bool(self._api_key and self.base_url)

    def _headers(self) -> dict[str, str]:
        hdrs = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        hdrs.update(self.extra_headers)
        return hdrs

    async def generate(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> LLMResult:
        if not self.is_configured():
            raise LLMProviderError(
                self.provider_name,
                f"Provider '{self.provider_name}' is not configured with an API key.",
            )

        url = f"{self.base_url}/chat/completions"
        payload = {
            "model": self.model_name,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        started = time.perf_counter()

        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            transport=self._transport,
        ) as client:
            last_exc: Exception | None = None
            for attempt in range(self.max_retries + 1):
                try:
                    resp = await client.post(url, json=payload, headers=self._headers())
                except (httpx.TimeoutException, httpx.TransportError) as exc:
                    last_exc = exc
                    if attempt < self.max_retries:
                        await asyncio.sleep(0.5 * (attempt + 1))
                        continue
                    raise LLMProviderError(
                        self.provider_name,
                        f"Network/timeout calling {self.provider_name}: {type(exc).__name__}",
                    ) from exc

                if resp.status_code in (429, 502, 503, 504) and attempt < self.max_retries:
                    await asyncio.sleep(0.6 * (attempt + 1))
                    continue

                if resp.status_code >= 400:
                    raise LLMProviderError(
                        self.provider_name,
                        f"{self.provider_name} returned HTTP {resp.status_code}.",
                        status_code=resp.status_code,
                    )

                try:
                    data = resp.json()
                    choices = data.get("choices") or []
                    msg = (choices[0].get("message") or {}) if choices else {}
                    text = str(msg.get("content") or "").strip()
                except Exception as exc:  # noqa: BLE001
                    raise LLMProviderError(
                        self.provider_name,
                        f"Malformed response payload from {self.provider_name}.",
                    ) from exc

                if not text:
                    raise LLMProviderError(
                        self.provider_name,
                        f"{self.provider_name} returned an empty response.",
                    )

                usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
                return LLMResult(
                    content=text,
                    provider_name=self.provider_name,
                    model_name=str(data.get("model") or self.model_name),
                    latency_ms=round((time.perf_counter() - started) * 1000),
                    token_usage={
                        "prompt_tokens": usage.get("prompt_tokens"),
                        "completion_tokens": usage.get("completion_tokens"),
                        "total_tokens": usage.get("total_tokens"),
                    },
                )

        raise LLMProviderError(
            self.provider_name,
            f"Provider call failed: {type(last_exc).__name__ if last_exc else 'unknown'}",
        )

    async def stream_generate(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> AsyncIterator[str]:
        if not self.is_configured():
            raise LLMProviderError(
                self.provider_name,
                f"Provider '{self.provider_name}' is not configured with an API key.",
            )

        url = f"{self.base_url}/chat/completions"
        payload = {
            "model": self.model_name,
            "messages": messages,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "stream": True,
        }
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            transport=self._transport,
        ) as client:
            async with client.stream("POST", url, json=payload, headers=self._headers()) as resp:
                if resp.status_code >= 400:
                    raise LLMProviderError(
                        self.provider_name,
                        f"{self.provider_name} streaming returned HTTP {resp.status_code}.",
                        status_code=resp.status_code,
                    )
                async for line in resp.aiter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    raw_data = line[5:].strip()
                    if raw_data == "[DONE]":
                        break
                    try:
                        chunk = json.loads(raw_data)
                    except json.JSONDecodeError:
                        continue
                    choices = chunk.get("choices") or []
                    if not choices:
                        continue
                    delta = choices[0].get("delta") or {}
                    token = delta.get("content")
                    if token:
                        yield str(token)


def build_llm_provider(
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> BaseLLMProvider:
    """Instantiate configured LLM provider with OpenRouter as default."""
    provider_key = (settings.llm_provider or "openrouter").strip().lower()
    if provider_key == "openrouter":
        api_key = settings.openrouter_api_key or settings.llm_api_key
        base_url = settings.openrouter_base_url or settings.llm_base_url or "https://openrouter.ai/api/v1"
        return OpenAICompatibleProvider(
            provider_name="openrouter",
            base_url=base_url,
            api_key=api_key,
            model_name=settings.llm_model,
            timeout_seconds=settings.llm_timeout_seconds,
            extra_headers={
                "HTTP-Referer": "https://github.com/Ishan-0707/AegisGraph",
                "X-Title": "AegisGraph AI Security Analyst",
            },
            transport=transport,
        )

    return OpenAICompatibleProvider(
        provider_name=provider_key,
        base_url=settings.llm_base_url or settings.openrouter_base_url,
        api_key=settings.llm_api_key or settings.openrouter_api_key,
        model_name=settings.llm_model,
        timeout_seconds=settings.llm_timeout_seconds,
        transport=transport,
    )


def check_analyst_rate_limit(settings: Settings, *, workspace_id: str, user_id: str) -> bool:
    """Enforce per-user minute quota in Redis without crashing if Redis is unreachable."""
    key = f"aegisgraph:analyst_rl:{workspace_id}:{user_id}:{int(time.time() // 60)}"
    client: redis.Redis | None = None
    try:
        client = redis.Redis.from_url(
            settings.redis_url,
            socket_connect_timeout=1,
            socket_timeout=1,
        )
        count = client.incr(key)
        if count == 1:
            client.expire(key, 65)
        return int(count) <= settings.analyst_rate_limit_per_minute
    except Exception:  # noqa: BLE001
        return True
    finally:
        if client is not None:
            client.close()
