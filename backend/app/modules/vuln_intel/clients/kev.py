"""CISA Known Exploited Vulnerabilities (KEV) catalog client."""

import re
from dataclasses import dataclass, field
from datetime import date
from typing import Any

import httpx

from app.core.config import Settings
from app.modules.vuln_intel.clients.base import AsyncIntelHttpClient, ProviderClientError

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s,;\"'<>]+", re.IGNORECASE)


def _parse_date(value: Any) -> date | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


def _extract_urls(notes: str | None) -> list[str]:
    urls = [
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    ]
    if notes:
        for match in _URL_RE.findall(notes):
            cleaned = match.rstrip(".)]")
            if cleaned not in urls:
                urls.append(cleaned[:500])
            if len(urls) >= 10:
                break
    return urls


@dataclass(frozen=True)
class KevRecord:
    """Normalized CISA KEV catalog entry."""

    cve_id: str
    vulnerability_name: str
    vendor_project: str | None = None
    product: str | None = None
    date_added: date | None = None
    short_description: str | None = None
    required_action: str | None = None
    due_date: date | None = None
    known_ransomware_campaign_use: str | None = None
    notes: str | None = None
    reference_urls: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class KevCatalogResult:
    """Parsed CISA KEV catalog feed snapshot."""

    catalog_version: str | None
    date_released: str | None
    entries: dict[str, KevRecord]


class KevClient:
    """Async client for the official CISA KEV JSON catalog."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int = 2,
    ) -> None:
        self.feed_url = settings.cisa_kev_feed_url
        self.http = AsyncIntelHttpClient(
            provider="kev",
            timeout_seconds=float(settings.intel_http_timeout_seconds),
            max_retries=max_retries,
            transport=transport,
        )

    async def fetch_catalog(self) -> KevCatalogResult:
        """Download and normalize the CISA KEV JSON catalog."""
        _, payload = await self.http.get_json(self.feed_url)
        if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
            raise ProviderClientError(
                provider="kev",
                message="CISA KEV payload missing 'vulnerabilities' list.",
                retryable=False,
            )

        catalog_version = str(payload.get("catalogVersion") or "")[:64] or None
        date_released = str(payload.get("dateReleased") or "")[:64] or None
        entries: dict[str, KevRecord] = {}

        for item in payload["vulnerabilities"]:
            if not isinstance(item, dict):
                continue
            cve_id = str(item.get("cveID") or "").strip().upper()
            if not _CVE_RE.match(cve_id):
                continue
            notes = str(item.get("notes") or "") or None
            entries[cve_id] = KevRecord(
                cve_id=cve_id,
                vendor_project=str(item.get("vendorProject") or "")[:160] or None,
                product=str(item.get("product") or "")[:160] or None,
                vulnerability_name=str(
                    item.get("vulnerabilityName") or f"CISA KEV {cve_id}"
                )[:300],
                date_added=_parse_date(item.get("dateAdded")),
                short_description=str(item.get("shortDescription") or "") or None,
                required_action=str(item.get("requiredAction") or "") or None,
                due_date=_parse_date(item.get("dueDate")),
                known_ransomware_campaign_use=str(
                    item.get("knownRansomwareCampaignUse") or ""
                )[:32]
                or None,
                notes=notes,
                reference_urls=_extract_urls(notes),
            )

        return KevCatalogResult(
            catalog_version=catalog_version,
            date_released=date_released,
            entries=entries,
        )
