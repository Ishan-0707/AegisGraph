"""NVD CVE 2.0 API client with rate limiting, pagination, and safe normalization."""

import asyncio
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import httpx

from app.core.config import Settings
from app.modules.vuln_intel.clients.base import AsyncIntelHttpClient, ProviderClientError

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def _parse_iso_dt(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _safe_http_urls(refs: Any, limit: int = 25) -> list[str]:
    urls: list[str] = []
    if not isinstance(refs, list):
        return urls
    for item in refs:
        if not isinstance(item, dict):
            continue
        url = str(item.get("url") or "").strip()
        if url.startswith(("https://", "http://")) and url not in urls:
            urls.append(url[:500])
            if len(urls) >= limit:
                break
    return urls


def _extract_cvss(
    metrics: dict[str, Any],
) -> tuple[float | None, str | None, str | None, str | None]:
    for key, label in (
        ("cvssMetricV31", "nvd_cvss_v31"),
        ("cvssMetricV30", "nvd_cvss_v30"),
        ("cvssMetricV40", "nvd_cvss_v40"),
        ("cvssMetricV2", "nvd_cvss_v2"),
    ):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        chosen = next(
            (e for e in entries if isinstance(e, dict) and e.get("type") == "Primary"),
            entries[0],
        )
        if not isinstance(chosen, dict):
            continue
        cvss_data = chosen.get("cvssData") if isinstance(chosen.get("cvssData"), dict) else {}
        raw_score = cvss_data.get("baseScore")
        score = float(raw_score) if isinstance(raw_score, (int, float)) else None
        raw_sev = str(
            cvss_data.get("baseSeverity") or chosen.get("baseSeverity") or ""
        ).lower()
        sev = raw_sev if raw_sev in ("critical", "high", "medium", "low") else None
        vector = str(cvss_data.get("vectorString") or "")[:128] or None
        return score, sev, vector, label
    return None, None, None, None


def _extract_cpes(configurations: Any, limit: int = 40) -> list[str]:
    cpes: list[str] = []
    if not isinstance(configurations, list):
        return cpes
    for cfg in configurations:
        if not isinstance(cfg, dict):
            continue
        for node in cfg.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, dict):
                    continue
                criteria = str(match.get("criteria") or "").strip()
                if criteria and criteria not in cpes:
                    cpes.append(criteria[:255])
                    if len(cpes) >= limit:
                        return cpes
    return cpes


@dataclass(frozen=True)
class NvdCveRecord:
    """Normalized NVD CVE 2.0 response entry."""

    cve_id: str
    source_status: str  # available | not_found | error
    description: str | None = None
    published_at: datetime | None = None
    last_modified_at: datetime | None = None
    cvss_v3_score: float | None = None
    cvss_v3_severity: str | None = None
    cvss_v3_vector: str | None = None
    cvss_source: str | None = None
    weakness_cwe_ids: list[str] = field(default_factory=list)
    affected_cpes: list[str] = field(default_factory=list)
    reference_urls: list[str] = field(default_factory=list)
    raw_payload: dict[str, Any] | None = None
    error_message: str | None = None


class NvdClient:
    """Async client for NIST NVD CVE API v2.0."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        max_retries: int = 2,
    ) -> None:
        self.base_url = settings.nvd_api_base_url.rstrip("/")
        self.api_key = settings.nvd_api_key
        self.rate_limit_delay = settings.nvd_rate_limit_delay_seconds
        self.http = AsyncIntelHttpClient(
            provider="nvd",
            timeout_seconds=float(settings.intel_http_timeout_seconds),
            max_retries=max_retries,
            secrets_to_mask=(settings.nvd_api_key,),
            transport=transport,
        )

    def _headers(self) -> dict[str, str]:
        if self.api_key:
            return {"apiKey": self.api_key}
        return {}

    @staticmethod
    def _normalize_vuln_item(item: dict[str, Any]) -> NvdCveRecord | None:
        cve = item.get("cve") if isinstance(item.get("cve"), dict) else None
        if cve is None:
            return None
        cve_id = str(cve.get("id") or "").upper()
        if not _CVE_RE.match(cve_id):
            return None

        desc_text: str | None = None
        for d in cve.get("descriptions") or []:
            if isinstance(d, dict) and d.get("lang") == "en" and d.get("value"):
                desc_text = str(d["value"])
                break
        if desc_text is None:
            for d in cve.get("descriptions") or []:
                if isinstance(d, dict) and d.get("value"):
                    desc_text = str(d["value"])
                    break

        metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
        score, sev, vector, cvss_source = _extract_cvss(metrics)

        cwes: list[str] = []
        for w in cve.get("weaknesses") or []:
            if not isinstance(w, dict):
                continue
            for wd in w.get("description") or []:
                if not isinstance(wd, dict):
                    continue
                for match in _CWE_RE.findall(str(wd.get("value") or "")):
                    up = match.upper()
                    if up not in cwes:
                        cwes.append(up)

        cpes = _extract_cpes(cve.get("configurations"))
        refs = _safe_http_urls(cve.get("references"))

        return NvdCveRecord(
            cve_id=cve_id,
            source_status="available",
            description=desc_text,
            published_at=_parse_iso_dt(cve.get("published")),
            last_modified_at=_parse_iso_dt(cve.get("lastModified")),
            cvss_v3_score=score,
            cvss_v3_severity=sev,
            cvss_v3_vector=vector,
            cvss_source=cvss_source,
            weakness_cwe_ids=cwes,
            affected_cpes=cpes,
            reference_urls=refs,
            raw_payload=cve,
        )

    async def fetch_cve(self, cve_id: str) -> NvdCveRecord:
        """Fetch a single CVE from NVD API v2.0, returning not_found when absent."""
        normalized = cve_id.strip().upper()
        if not _CVE_RE.match(normalized):
            raise ValueError(f"Invalid CVE identifier: {cve_id}")

        status_code, payload = await self.http.get_json(
            self.base_url,
            params={"cveId": normalized},
            headers=self._headers(),
            allow_404=True,
        )
        if status_code == 404 or not isinstance(payload, dict):
            return NvdCveRecord(cve_id=normalized, source_status="not_found")

        vulns = payload.get("vulnerabilities")
        if not isinstance(vulns, list):
            raise ProviderClientError(
                provider="nvd",
                message="NVD payload missing 'vulnerabilities' list.",
                retryable=False,
            )
        if not vulns:
            return NvdCveRecord(cve_id=normalized, source_status="not_found")

        record = self._normalize_vuln_item(vulns[0]) if isinstance(vulns[0], dict) else None
        if record is None:
            return NvdCveRecord(cve_id=normalized, source_status="not_found")
        return record

    async def fetch_cves_batch(self, cve_ids: list[str]) -> list[NvdCveRecord]:
        """Fetch multiple CVEs sequentially respecting NVD rate-limit intervals."""
        results: list[NvdCveRecord] = []
        for idx, cve_id in enumerate(cve_ids):
            if idx > 0 and self.rate_limit_delay > 0:
                await asyncio.sleep(self.rate_limit_delay)
            results.append(await self.fetch_cve(cve_id))
        return results

    async def fetch_cves_paginated(
        self,
        *,
        results_per_page: int = 100,
        max_pages: int = 3,
        last_mod_start_date: str | None = None,
        last_mod_end_date: str | None = None,
    ) -> list[NvdCveRecord]:
        """Paginate NVD CVE feed responses via startIndex / totalResults."""
        records: list[NvdCveRecord] = []
        start_index = 0
        for page in range(max_pages):
            if page > 0 and self.rate_limit_delay > 0:
                await asyncio.sleep(self.rate_limit_delay)
            params: dict[str, Any] = {
                "startIndex": start_index,
                "resultsPerPage": results_per_page,
            }
            if last_mod_start_date and last_mod_end_date:
                params["lastModStartDate"] = last_mod_start_date
                params["lastModEndDate"] = last_mod_end_date

            _, payload = await self.http.get_json(
                self.base_url,
                params=params,
                headers=self._headers(),
            )
            if not isinstance(payload, dict) or not isinstance(
                payload.get("vulnerabilities"), list
            ):
                raise ProviderClientError(
                    provider="nvd",
                    message="NVD paginated response schema is invalid.",
                    retryable=False,
                )

            for item in payload["vulnerabilities"]:
                if isinstance(item, dict):
                    rec = self._normalize_vuln_item(item)
                    if rec is not None:
                        records.append(rec)

            total_results = int(payload.get("totalResults") or 0)
            returned = len(payload["vulnerabilities"])
            start_index += returned
            if returned == 0 or start_index >= total_results:
                break
        return records
