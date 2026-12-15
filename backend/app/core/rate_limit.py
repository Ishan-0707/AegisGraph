"""Shared Redis-backed fixed-window rate limiting helper."""

import logging
import time

import redis

from app.core.config import Settings
from app.core.exceptions import AppError

logger = logging.getLogger("aegisgraph.rate_limit")


def check_rate_limit(
    settings: Settings,
    *,
    bucket: str,
    subject: str,
    limit: int,
    window_seconds: int = 60,
    fail_closed: bool | None = None,
) -> bool:
    """Increment a fixed-window counter in Redis; fail closed outside dev/test on Redis errors."""
    should_fail_closed = (
        fail_closed if fail_closed is not None else settings.app_env in ("staging", "production")
    )
    key = f"aegisgraph:rl:{bucket}:{subject}:{int(time.time() // window_seconds)}"
    client: redis.Redis | None = None
    try:
        client = redis.Redis.from_url(
            settings.redis_url,
            socket_connect_timeout=1,
            socket_timeout=1,
        )
        count = int(client.incr(key))
        if count == 1:
            client.expire(key, window_seconds + 5)
        return count <= limit
    except Exception as exc:  # noqa: BLE001
        logger.warning("Rate-limit check failed for bucket %s: %s", bucket, type(exc).__name__)
        if should_fail_closed:
            raise AppError(
                "Rate limiting service is unavailable. Please retry shortly.",
                code="rate_limiter_unavailable",
                status_code=503,
            ) from exc
        return True
    finally:
        if client is not None:
            client.close()


def enforce_rate_limit(
    settings: Settings,
    *,
    bucket: str,
    subject: str,
    limit: int,
    message: str = "Rate limit exceeded. Please wait before retrying.",
    window_seconds: int = 60,
    fail_closed: bool | None = None,
) -> None:
    """Raise HTTP 429 AppError if exceeded, or HTTP 503 when fail-closed Redis fails."""
    if not check_rate_limit(
        settings,
        bucket=bucket,
        subject=subject,
        limit=limit,
        window_seconds=window_seconds,
        fail_closed=fail_closed,
    ):
        raise AppError(
            message,
            code="rate_limit_exceeded",
            status_code=429,
        )
