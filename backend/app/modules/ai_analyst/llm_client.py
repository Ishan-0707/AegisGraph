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


class GeminiProvider(BaseLLMProvider):
    """Google Gemini provider using the native generateContent and streamGenerateContent APIs."""

    def __init__(
        self,
        *,
        api_key: str | None,
        base_url: str,
        model_name: str,
        timeout_seconds: int = 30,
        max_retries: int = 1,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.provider_name = "gemini"
        self.base_url = base_url.rstrip("/")
        self._api_key = (api_key or "").strip()
        self.model_name = model_name
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self._transport = transport

    def is_configured(self) -> bool:
        return bool(self._api_key and self.base_url and self.model_name)

    def _payload(self, messages: list[dict[str, str]], max_tokens: int, temperature: float) -> dict:
        system_parts = [m["content"] for m in messages if m["role"] == "system"]
        contents = [
            {
                "role": "model" if m["role"] == "assistant" else "user",
                "parts": [{"text": m["content"]}],
            }
            for m in messages
            if m["role"] in ("user", "assistant")
        ]
        return {
            "systemInstruction": {"parts": [{"text": "\n\n".join(system_parts)}]}
            if system_parts
            else {},
            "contents": contents,
            "generationConfig": {
                "maxOutputTokens": max_tokens,
                "temperature": temperature,
            },
        }

    def _url(self, *, streaming: bool) -> str:
        method = "streamGenerateContent" if streaming else "generateContent"
        return f"{self.base_url}/v1beta/models/{self.model_name}:{method}?key={self._api_key}"

    async def generate(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> LLMResult:
        if not self.is_configured():
            raise LLMProviderError("gemini", "Gemini provider is missing API key or model.")
        started = time.perf_counter()
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds, transport=self._transport
        ) as client:
            try:
                resp = await client.post(
                    self._url(streaming=False),
                    json=self._payload(messages, max_tokens, temperature),
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                raise LLMProviderError(
                    "gemini", f"Gemini unavailable: {type(exc).__name__}"
                ) from exc
        if resp.status_code >= 400:
            raise LLMProviderError(
                "gemini", f"Gemini returned HTTP {resp.status_code}", status_code=resp.status_code
            )
        try:
            data = resp.json()
            text = "".join(
                part.get("text", "")
                for cand in data.get("candidates", [])
                for part in cand.get("content", {}).get("parts", [])
            ).strip()
            usage = (
                data.get("usageMetadata", {}) if isinstance(data.get("usageMetadata"), dict) else {}
            )
        except Exception as exc:  # noqa: BLE001
            raise LLMProviderError("gemini", "Malformed Gemini response payload.") from exc
        if not text:
            raise LLMProviderError("gemini", "Gemini returned an empty response.")
        return LLMResult(
            content=text,
            provider_name="gemini",
            model_name=str(data.get("modelVersion") or self.model_name),
            latency_ms=round((time.perf_counter() - started) * 1000),
            token_usage={
                "prompt_tokens": usage.get("promptTokenCount"),
                "completion_tokens": usage.get("candidatesTokenCount"),
                "total_tokens": usage.get("totalTokenCount"),
            },
        )

    async def stream_generate(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> AsyncIterator[str]:
        if not self.is_configured():
            raise LLMProviderError("gemini", "Gemini provider is missing API key or model.")
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds, transport=self._transport
        ) as client:
            try:
                async with client.stream(
                    "POST",
                    self._url(streaming=True),
                    json=self._payload(messages, max_tokens, temperature),
                ) as resp:
                    if resp.status_code >= 400:
                        raise LLMProviderError(
                            "gemini",
                            f"Gemini streaming returned HTTP {resp.status_code}",
                            status_code=resp.status_code,
                        )
                    async for line in resp.aiter_lines():
                        if not line:
                            continue
                        line = line.strip().strip(",")
                        if not line.startswith("{"):
                            continue
                        try:
                            chunk = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        for cand in chunk.get("candidates", []):
                            for part in cand.get("content", {}).get("parts", []):
                                text = part.get("text")
                                if text:
                                    yield str(text)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                raise LLMProviderError(
                    "gemini", f"Gemini stream unavailable: {type(exc).__name__}"
                ) from exc


class OllamaProvider(BaseLLMProvider):
    """Local Ollama provider using /api/chat with optional JSON streaming."""

    def __init__(
        self,
        *,
        base_url: str,
        model_name: str,
        timeout_seconds: int = 30,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.provider_name = "ollama"
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    def is_configured(self) -> bool:
        return bool(self.base_url and self.model_name)

    def _payload(
        self,
        messages: list[dict[str, str]],
        max_tokens: int,
        temperature: float,
        *,
        streaming: bool,
    ) -> dict:
        return {
            "model": self.model_name,
            "messages": messages,
            "stream": streaming,
            "options": {"num_predict": max_tokens, "temperature": temperature},
        }

    async def generate(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> LLMResult:
        if not self.is_configured():
            raise LLMProviderError("ollama", "Ollama provider is missing base URL or model.")
        started = time.perf_counter()
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds, transport=self._transport
        ) as client:
            try:
                resp = await client.post(
                    f"{self.base_url}/api/chat",
                    json=self._payload(messages, max_tokens, temperature, streaming=False),
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                raise LLMProviderError(
                    "ollama", f"Ollama unavailable: {type(exc).__name__}"
                ) from exc
        if resp.status_code >= 400:
            raise LLMProviderError(
                "ollama", f"Ollama returned HTTP {resp.status_code}", status_code=resp.status_code
            )
        try:
            data = resp.json()
            text = str(data.get("message", {}).get("content") or "").strip()
        except Exception as exc:  # noqa: BLE001
            raise LLMProviderError("ollama", "Malformed Ollama response payload.") from exc
        if not text:
            raise LLMProviderError("ollama", "Ollama returned an empty response.")
        return LLMResult(
            content=text,
            provider_name="ollama",
            model_name=str(data.get("model") or self.model_name),
            latency_ms=round((time.perf_counter() - started) * 1000),
            token_usage={
                "prompt_tokens": data.get("prompt_eval_count"),
                "completion_tokens": data.get("eval_count"),
                "total_tokens": (
                    (data.get("prompt_eval_count") or 0) + (data.get("eval_count") or 0)
                ),
            },
        )

    async def stream_generate(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int,
        temperature: float,
    ) -> AsyncIterator[str]:
        if not self.is_configured():
            raise LLMProviderError("ollama", "Ollama provider is missing base URL or model.")
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds, transport=self._transport
        ) as client:
            try:
                async with client.stream(
                    "POST",
                    f"{self.base_url}/api/chat",
                    json=self._payload(messages, max_tokens, temperature, streaming=True),
                ) as resp:
                    if resp.status_code >= 400:
                        raise LLMProviderError(
                            "ollama",
                            f"Ollama streaming returned HTTP {resp.status_code}",
                            status_code=resp.status_code,
                        )
                    async for line in resp.aiter_lines():
                        if not line:
                            continue
                        try:
                            chunk = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        token = chunk.get("message", {}).get("content")
                        if token:
                            yield str(token)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                raise LLMProviderError(
                    "ollama", f"Ollama stream unavailable: {type(exc).__name__}"
                ) from exc


def build_llm_provider(
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> BaseLLMProvider:
    """Instantiate configured LLM provider with OpenRouter as default."""
    provider_key = (settings.llm_provider or "openrouter").strip().lower()
    if provider_key == "openrouter":
        api_key = settings.openrouter_api_key or settings.llm_api_key
        base_url = (
            settings.openrouter_base_url or settings.llm_base_url or "https://openrouter.ai/api/v1"
        )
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

    if provider_key in ("gemini", "google"):
        return GeminiProvider(
            api_key=settings.gemini_api_key or settings.llm_api_key,
            base_url=settings.gemini_base_url,
            model_name=settings.llm_model,
            timeout_seconds=settings.llm_timeout_seconds,
            transport=transport,
        )

    if provider_key == "ollama":
        return OllamaProvider(
            base_url=settings.ollama_base_url,
            model_name=settings.llm_model,
            timeout_seconds=settings.llm_timeout_seconds,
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
