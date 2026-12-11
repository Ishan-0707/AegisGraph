"""Redis connectivity helper and live health probe."""

import time
from dataclasses import dataclass

import redis


@dataclass(frozen=True)
class RedisHealthResult:
    """Structured Redis connectivity probe outcome."""

    status: str
    latency_ms: float | None
    error: str | None = None


def check_redis_health(redis_url: str) -> RedisHealthResult:
    """Verify live Redis connectivity with PING."""
    started = time.perf_counter()
    client: redis.Redis | None = None
    try:
        client = redis.Redis.from_url(
            redis_url,
            socket_connect_timeout=2,
            socket_timeout=2,
        )
        ok = bool(client.ping())
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        if not ok:
            return RedisHealthResult(
                status="unhealthy",
                latency_ms=latency_ms,
                error="Redis PING returned false",
            )
        return RedisHealthResult(status="healthy", latency_ms=latency_ms)
    except Exception as exc:  # noqa: BLE001
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        return RedisHealthResult(
            status="unhealthy",
            latency_ms=latency_ms,
            error=str(exc),
        )
    finally:
        if client is not None:
            client.close()
