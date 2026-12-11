"""FIRST EPSS (Exploit Prediction Scoring System) API client."""

import re
from dataclasses import dataclass
from datetime import date
from typing import Any

import httpx

from app.core.config import Settings
from app.modules.vuln_intel.clients.base import AsyncIntelHttpClient, ProviderClientError

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _parse_prob(value: Any) -> float | None:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if 0.0 <= parsed <= 1.0:
        return parsed
    return None


def _parse_date(value: Any) -> date | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


@dataclass(frozen=True)
class EpssRecord:
    """Normalized FIRST EPSS observation distinguishing probability from percentile."""

    cve_id: str
    epss_probability: float
    epss_percentile: float
    score_date: date | None
    model_version: str | None = None


class EpssClient:
    """Async client for the FIRST EPSS REST API."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int = 2,
    ) -> None:
        self.base_url = settings.first_epss_api_base_url.rstrip("/")
        self.http = AsyncIntelHttpClient(
            provider="epss",
            timeout_seconds=float(settings.intel_http_timeout_seconds),
            max_retries=max_retries,
            transport=transport,
        )

    async def fetch_scores(
        self,
        cve_ids: list[str],
        *,
        batch_size: int = 50,
    ) -> dict[str, EpssRecord]:
        """Fetch EPSS probability & percentile for CVEs; omits CVEs missing from FIRST."""
        cleaned = []
        for raw in cve_ids:
            norm = raw.strip().upper()
            if _CVE_RE.match(norm) and norm not in cleaned:
                cleaned.append(norm)
        if not cleaned:
            return {}

        results: dict[str, EpssRecord] = {}
        for idx in range(0, len(cleaned), batch_size):
            batch = cleaned[idx : idx + batch_size]
            _, payload = await self.http.get_json(
                self.base_url,
                params={"cve": ",".join(batch)},
            )
            if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                raise ProviderClientError(
                    provider="epss",
                    message="FIRST EPSS payload missing 'data' list.",
                    retryable=False,
                )

            model_version = str(payload.get("model") or "")[:64] or None
            for item in payload["data"]:
                if not isinstance(item, dict):
                    continue
                cve_id = str(item.get("cve") or "").strip().upper()
                if not _CVE_RE.match(cve_id):
                    continue
                prob = _parse_prob(item.get("epss"))
                pct = _parse_prob(item.get("percentile"))
                if prob is None or pct is None:
                    continue
                results[cve_id] = EpssRecord(
                    cve_id=cve_id,
                    epss_probability=prob,
                    epss_percentile=pct,
                    score_date=_parse_date(item.get("date")),
                    model_version=model_version,
                )

        return results
