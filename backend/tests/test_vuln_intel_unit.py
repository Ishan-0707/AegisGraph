"""Unit tests for Phase 4 external threat-intel clients, prioritization, and fingerprinting."""

import asyncio
import json
import uuid

import httpx
import pytest

from app.core.config import Settings
from app.modules.vuln_intel.clients import (
    AttackClient,
    EpssClient,
    KevClient,
    NvdClient,
    ProviderClientError,
    map_cwes_to_attack,
)
from app.modules.vuln_intel.dedup import compute_canonical_fingerprint
from app.modules.vuln_intel.prioritizer import (
    classify_priority_level,
    compute_vulnerability_priority,
)


def test_nvd_client_valid_missing_timeout_rate_limit_and_secret_redaction() -> None:
    secret_key = "super-secret-nvd-key-9999"
    settings = Settings(
        app_env="test",
        nvd_api_key=secret_key,
        nvd_rate_limit_delay_seconds=0.0,
        intel_http_timeout_seconds=2,
    )

    # 1. Valid CVE + rate-limit 429 retry recovery
    attempts = {"count": 0}

    def handler_ok(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("apiKey") == secret_key
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(
            200,
            json={
                "resultsPerPage": 1,
                "startIndex": 0,
                "totalResults": 1,
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2023-36053",
                            "published": "2023-07-03T20:15:00.000",
                            "lastModified": "2024-01-10T10:00:00.000",
                            "descriptions": [
                                {"lang": "en", "value": "ReDoS in Django EmailValidator."}
                            ],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "type": "Primary",
                                        "cvssData": {
                                            "baseScore": 7.5,
                                            "baseSeverity": "HIGH",
                                            "vectorString": (
                                                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
                                            ),
                                        },
                                    }
                                ]
                            },
                            "weaknesses": [
                                {"description": [{"lang": "en", "value": "CWE-1333"}]}
                            ],
                            "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2023-36053"}],
                        }
                    }
                ],
            },
        )

    client = NvdClient(settings, transport=httpx.MockTransport(handler_ok), max_retries=2)
    rec = asyncio.run(client.fetch_cve("CVE-2023-36053"))
    assert attempts["count"] == 2
    assert rec.source_status == "available"
    assert rec.cvss_v3_score == 7.5
    assert rec.cvss_v3_severity == "high"
    assert rec.weakness_cwe_ids == ["CWE-1333"]

    # 2. 404 / not found handled gracefully
    not_found_client = NvdClient(
        settings,
        transport=httpx.MockTransport(lambda _r: httpx.Response(404)),
        max_retries=0,
    )
    missing = asyncio.run(not_found_client.fetch_cve("CVE-2099-99999"))
    assert missing.source_status == "not_found"

    # 3. Error must never leak apiKey secret even if echoed in transport exception
    def handler_secret_err(_r: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"failed talking with key {secret_key}")

    err_client = NvdClient(
        settings, transport=httpx.MockTransport(handler_secret_err), max_retries=0
    )
    with pytest.raises(ProviderClientError) as exc_info:
        asyncio.run(err_client.fetch_cve("CVE-2023-36053"))
    assert secret_key not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


def test_kev_epss_and_attack_clients_and_conservative_cwe_mapping() -> None:
    settings = Settings(app_env="test", intel_http_timeout_seconds=5)

    kev_payload = {
        "catalogVersion": "2026.12.01",
        "dateReleased": "2026-12-01T00:00:00Z",
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j2",
                "vulnerabilityName": "Apache Log4j2 RCE",
                "dateAdded": "2021-12-10",
                "shortDescription": "JNDI injection in Log4j2.",
                "requiredAction": "Apply vendor updates per instructions.",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
                "notes": "https://logging.apache.org/security.html",
            }
        ],
    }
    kev_client = KevClient(
        settings,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=kev_payload)),
        max_retries=0,
    )
    kev_res = asyncio.run(kev_client.fetch_catalog())
    assert kev_res.catalog_version == "2026.12.01"
    assert "CVE-2021-44228" in kev_res.entries
    assert kev_res.entries["CVE-2021-44228"].known_ransomware_campaign_use == "Known"

    # EPSS keeps probability separate from percentile & omits missing CVEs cleanly
    epss_payload = {
        "model": "v2025.03.14",
        "data": [
            {
                "cve": "CVE-2021-44228",
                "epss": "0.97421",
                "percentile": "0.99990",
                "date": "2026-12-10",
            }
        ],
    }
    epss_client = EpssClient(
        settings,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=epss_payload)),
        max_retries=0,
    )
    epss_map = asyncio.run(epss_client.fetch_scores(["CVE-2021-44228", "CVE-2099-00001"]))
    assert "CVE-2021-44228" in epss_map
    assert "CVE-2099-00001" not in epss_map
    assert epss_map["CVE-2021-44228"].epss_probability == pytest.approx(0.97421)
    assert epss_map["CVE-2021-44228"].epss_percentile == pytest.approx(0.99990)

    # ATT&CK STIX parsing + conservative CWE mapping
    stix_bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Exploit Public-Facing Application",
                "description": "Official STIX description",
                "kill_chain_phases": [{"phase_name": "initial-access"}],
                "x_mitre_platforms": ["Linux", "Containers"],
                "external_references": [
                    {
                        "source_name": "mitre-attack",
                        "external_id": "T1190",
                        "url": "https://attack.mitre.org/techniques/T1190/",
                    }
                ],
            }
        ],
    }
    atk_client = AttackClient(
        settings,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(200, content=json.dumps(stix_bundle).encode("utf-8"))
        ),
        max_retries=0,
    )
    techs = asyncio.run(atk_client.fetch_stix_techniques(technique_ids={"T1190"}))
    assert techs["T1190"].source == "mitre_stix"
    assert techs["T1190"].tactic_names == ["initial-access"]

    mapped_sqli = map_cwes_to_attack(["CWE-89"])
    assert [m.technique_id for m in mapped_sqli] == ["T1190"]
    assert map_cwes_to_attack(["CWE-999999"]) == []

    # Invalid JSON raises ProviderClientError cleanly
    bad_epss = EpssClient(
        settings,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="{bad")),
        max_retries=0,
    )
    with pytest.raises(ProviderClientError):
        asyncio.run(bad_epss.fetch_scores(["CVE-2021-44228"]))


def test_deterministic_prioritization_signals_missing_data_and_boundaries() -> None:
    # KEV + high EPSS + critical prod asset outranks theoretical CVSS 9.0 on isolated dev asset
    kev_real_risk = compute_vulnerability_priority(
        scanner_severity="high",
        cvss_score=6.8,
        epss_probability=0.91,
        epss_percentile=0.99,
        is_kev=True,
        asset_criticality="critical",
        asset_environment="production",
        package_name="log4j-core",
        has_cve=True,
        observation_count=2,
        has_remediation=True,
    )
    theoretical_high_cvss = compute_vulnerability_priority(
        scanner_severity="critical",
        cvss_score=9.0,
        epss_probability=0.01,
        epss_percentile=0.10,
        is_kev=False,
        asset_criticality="low",
        asset_environment="development",
        package_name="libfoo",
        has_cve=True,
        observation_count=1,
        has_remediation=False,
    )
    assert kev_real_risk.priority_score > theoretical_high_cvss.priority_score
    assert kev_real_risk.priority_level == "critical"
    assert theoretical_high_cvss.priority_level == "medium"

    # Missing CVSS and EPSS never fabricates values and surfaces missing_signals
    missing_intel = compute_vulnerability_priority(
        scanner_severity="info",
        cvss_score=None,
        epss_probability=None,
        is_kev=False,
    )
    assert "nvd_cvss_unavailable" in missing_intel.priority_explanation["missing_signals"]
    assert "first_epss_unavailable" in missing_intel.priority_explanation["missing_signals"]
    assert missing_intel.priority_level == "unrated"

    # Threshold boundary verification
    assert (
        classify_priority_level(
            75.0, has_cvss=True, has_epss=True, is_kev=False, scanner_severity="high"
        )
        == "critical"
    )
    assert (
        classify_priority_level(
            50.0, has_cvss=True, has_epss=False, is_kev=False, scanner_severity="high"
        )
        == "high"
    )
    assert (
        classify_priority_level(
            25.0, has_cvss=True, has_epss=False, is_kev=False, scanner_severity="medium"
        )
        == "medium"
    )
    assert (
        classify_priority_level(
            10.0, has_cvss=True, has_epss=False, is_kev=False, scanner_severity="low"
        )
        == "low"
    )


def test_canonical_fingerprint_deduplication_and_context_boundaries() -> None:
    asset_a = uuid.uuid4()
    asset_b = uuid.uuid4()

    # Cross-scanner identical finding (OSV-Scanner vs Trivy on same package/asset/target/CVE)
    fp_osv = compute_canonical_fingerprint(
        asset_id=asset_a,
        source_scanner="osv-scanner",
        rule_id="GHSA-abcd-1234",
        file_path="requirements.txt",
        line_start=None,
        package_name="django",
        package_version="3.2.0",
        cve_ids=["CVE-2023-36053"],
    )
    fp_trivy = compute_canonical_fingerprint(
        asset_id=asset_a,
        source_scanner="trivy",
        rule_id="CVE-2023-36053",
        file_path="requirements.txt",
        line_start=None,
        package_name="Django",
        package_version="3.2.0",
        cve_ids=["CVE-2023-36053"],
    )
    assert fp_osv == fp_trivy

    # Distinct asset or distinct package sharing a CVE must NOT merge
    fp_other_asset = compute_canonical_fingerprint(
        asset_id=asset_b,
        source_scanner="trivy",
        rule_id="CVE-2023-36053",
        file_path="requirements.txt",
        line_start=None,
        package_name="django",
        package_version="3.2.0",
        cve_ids=["CVE-2023-36053"],
    )
    fp_other_pkg = compute_canonical_fingerprint(
        asset_id=asset_a,
        source_scanner="trivy",
        rule_id="CVE-2023-36053",
        file_path="requirements.txt",
        line_start=None,
        package_name="djangorestframework",
        package_version="3.14.0",
        cve_ids=["CVE-2023-36053"],
    )
    assert fp_osv != fp_other_asset
    assert fp_osv != fp_other_pkg


def test_vuln_intel_worker_registers_orm_and_celery_task() -> None:
    import subprocess
    import sys

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import app.modules.vuln_intel.tasks; "
                "from app.core.celery_app import celery_app; "
                "from app.core.database import Base; "
                "tables = set(Base.metadata.tables.keys()); "
                "required = {'users', 'workspaces', 'assets', 'vulnerability_findings', "
                "'cve_catalog', 'kev_entries', 'epss_scores', 'mitre_techniques'}; "
                "assert required.issubset(tables), f'Missing {required - tables}'; "
                "assert 'aegisgraph.run_intel_sync' in celery_app.tasks"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
