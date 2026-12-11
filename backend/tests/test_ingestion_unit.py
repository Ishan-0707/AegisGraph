"""Unit tests for Phase 3 upload validation, archive safety, parsers, and scanner wrappers."""

import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from app.core.config import Settings
from app.core.exceptions import AppError
from app.modules.ingestion.parsers import (
    parse_osv_output,
    parse_sbom_packages,
    parse_semgrep_output,
    parse_trivy_output,
    redact_secrets,
)
from app.modules.ingestion.scanners import (
    SubprocessOutcome,
    run_osv_scanner,
    run_semgrep,
    run_trivy,
)
from app.modules.ingestion.validators import (
    validate_and_classify_upload,
    validate_git_ref,
    validate_repository_url,
)


def test_upload_validation_blocks_empty_oversize_and_executables() -> None:
    settings = Settings(app_env="test", max_ingestion_upload_bytes=2048)

    with pytest.raises(AppError) as empty_err:
        validate_and_classify_upload(
            filename="empty.py", raw_bytes=b"", declared_source_type=None, settings=settings
        )
    assert empty_err.value.code == "empty_upload"

    with pytest.raises(AppError) as size_err:
        validate_and_classify_upload(
            filename="big.py", raw_bytes=b"x" * 3000, declared_source_type=None, settings=settings
        )
    assert size_err.value.status_code == 413

    with pytest.raises(AppError) as bin_err:
        validate_and_classify_upload(
            filename="payload.bin",
            raw_bytes=b"\x7fELF\x02\x01\x01",
            declared_source_type=None,
            settings=settings,
        )
    assert bin_err.value.code == "executable_upload_blocked"


def test_archive_validation_blocks_path_traversal_and_symlinks() -> None:
    settings = Settings(app_env="test")

    # Zip with ../ path traversal
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../etc/passwd", "root:x:0:0")
    with pytest.raises(AppError) as zip_err:
        validate_and_classify_upload(
            filename="evil.zip",
            raw_bytes=buf.getvalue(),
            declared_source_type="archive_upload",
            settings=settings,
        )
    assert zip_err.value.code == "unsafe_archive_path"

    # Tar with symlink
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w:gz") as tf:
        info = tarfile.TarInfo("escape_link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/shadow"
        tf.addfile(info)
    with pytest.raises(AppError) as tar_err:
        validate_and_classify_upload(
            filename="evil.tar.gz",
            raw_bytes=tbuf.getvalue(),
            declared_source_type="archive_upload",
            settings=settings,
        )
    assert tar_err.value.code == "unsafe_archive_entry"


def test_repository_url_and_git_ref_ssrf_guards() -> None:
    settings = Settings(app_env="test")

    assert (
        validate_repository_url("https://github.com/Ishan-0707/AgesisGraph.git", settings)
        == "https://github.com/Ishan-0707/AgesisGraph.git"
    )
    assert validate_git_ref("main") == "main"

    for bad_url in (
        "http://github.com/org/repo.git",
        "file:///etc/passwd",
        "https://user:token@github.com/org/repo.git",
        "https://127.0.0.1/org/repo.git",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/org/repo.git",
    ):
        with pytest.raises(AppError):
            validate_repository_url(bad_url, settings)

    for bad_ref in ("--upload-pack=evil", "../main", "ref with spaces"):
        with pytest.raises(AppError):
            validate_git_ref(bad_ref)


def test_sbom_validation_and_package_extraction() -> None:
    settings = Settings(app_env="test")
    cyclonedx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "name": "requests",
                "version": "2.31.0",
                "purl": "pkg:pypi/requests@2.31.0",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            }
        ],
    }
    res = validate_and_classify_upload(
        filename="bom.json",
        raw_bytes=json.dumps(cyclonedx).encode("utf-8"),
        declared_source_type="sbom_upload",
        settings=settings,
    )
    assert res.source_type == "sbom_upload"
    assert res.sbom_format == "cyclonedx"

    pkgs = parse_sbom_packages(cyclonedx, "cyclonedx")
    assert len(pkgs) == 1
    assert pkgs[0].name == "requests"
    assert pkgs[0].ecosystem == "pypi"
    assert pkgs[0].license == "Apache-2.0"

    spdx = {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {
                "name": "lodash",
                "versionInfo": "4.17.20",
                "licenseConcluded": "MIT",
                "externalRefs": [
                    {"referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.20"}
                ],
            }
        ],
    }
    spdx_pkgs = parse_sbom_packages(spdx, "spdx")
    assert len(spdx_pkgs) == 1
    assert spdx_pkgs[0].ecosystem == "npm"


def test_scanner_output_parsers_and_secret_redaction() -> None:
    assert "token=[REDACTED]" in redact_secrets("Authorization failed token=ghp_abc123")

    semgrep_json = {
        "results": [
            {
                "check_id": "aegisgraph.python.eval-exec-usage",
                "path": "app.py",
                "start": {"line": 12},
                "end": {"line": 12},
                "extra": {
                    "message": "Dynamic eval usage",
                    "severity": "ERROR",
                    "lines": "eval(user_input)",
                    "metadata": {"cwe": ["CWE-94"], "fix": "Use ast.literal_eval"},
                },
            }
        ]
    }
    sg_findings = parse_semgrep_output(semgrep_json)
    assert len(sg_findings) == 1
    assert sg_findings[0].severity == "high"
    assert sg_findings[0].cwe_ids == ["CWE-94"]

    osv_json = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "urllib3", "version": "1.26.4", "ecosystem": "PyPI"},
                        "groups": [{"ids": ["GHSA-1234"], "max_severity": "7.5"}],
                        "vulnerabilities": [
                            {
                                "id": "GHSA-1234",
                                "aliases": ["CVE-2023-43804"],
                                "summary": "Cookie header leak",
                                "affected": [
                                    {
                                        "package": {"name": "urllib3"},
                                        "ranges": [{"events": [{"fixed": "1.26.17"}]}],
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    osv_findings, osv_pkgs = parse_osv_output(osv_json)
    assert len(osv_pkgs) == 1
    assert len(osv_findings) == 1
    assert osv_findings[0].cve_ids == ["CVE-2023-43804"]
    assert osv_findings[0].fixed_version == "1.26.17"
    assert osv_findings[0].severity == "high"

    trivy_json = {
        "Results": [
            {
                "Target": "requirements.txt",
                "Type": "pip",
                "Packages": [{"Name": "flask", "Version": "2.0.0"}],
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2023-30861",
                        "PkgName": "flask",
                        "InstalledVersion": "2.0.0",
                        "FixedVersion": "2.3.2",
                        "Severity": "CRITICAL",
                        "Title": "Session cookie disclosure",
                        "CweIDs": ["CWE-539"],
                    }
                ],
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Title": "Image user should not be root",
                        "Severity": "HIGH",
                        "Resolution": "Add USER nonroot",
                    }
                ],
            }
        ]
    }
    trivy_findings, trivy_pkgs = parse_trivy_output(trivy_json)
    assert len(trivy_pkgs) == 1
    assert len(trivy_findings) == 2
    assert trivy_findings[0].severity == "critical"


def test_scanner_wrappers_handle_timeouts_and_malformed_output(monkeypatch, tmp_path: Path) -> None:
    settings = Settings(app_env="test", scanner_timeout_seconds=10)
    from app.modules.ingestion.schemas import ScannerInfoOut

    monkeypatch.setattr(
        "app.modules.ingestion.scanners.probe_scanner_binary",
        lambda name: ScannerInfoOut(
            name=name,
            available=True,
            version="1.0.0",
            binary_path=f"/usr/bin/{name}",
            capabilities=[],
        ),
    )

    monkeypatch.setattr(
        "app.modules.ingestion.scanners.run_subprocess_safe",
        lambda *args, **kwargs: SubprocessOutcome(
            exit_code=None,
            stdout="",
            stderr="",
            duration_ms=10000,
            timed_out=True,
            error_message="Execution timed out after 10s.",
        ),
    )
    sg_timeout = run_semgrep(tmp_path, settings=settings)
    assert sg_timeout.status == "timed_out"

    monkeypatch.setattr(
        "app.modules.ingestion.scanners.run_subprocess_safe",
        lambda *args, **kwargs: SubprocessOutcome(
            exit_code=0, stdout="{not-valid-json", stderr="", duration_ms=12
        ),
    )
    trivy_bad = run_trivy(tmp_path, is_sbom=False, settings=settings)
    assert trivy_bad.status == "failed"
    assert "Malformed scanner JSON" in (trivy_bad.error_message or "")

    monkeypatch.setattr(
        "app.modules.ingestion.scanners.run_subprocess_safe",
        lambda *args, **kwargs: SubprocessOutcome(
            exit_code=128,
            stdout="",
            stderr="No package sources found",
            duration_ms=8,
        ),
    )
    osv_empty = run_osv_scanner(tmp_path, is_sbom=False, settings=settings)
    assert osv_empty.status == "succeeded"
    assert osv_empty.parsed_json == {"results": []}


def test_worker_entrypoint_registers_all_referenced_orm_tables() -> None:
    import subprocess
    import sys

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import app.modules.ingestion.tasks; "
                "from app.core.database import Base; "
                "tables = set(Base.metadata.tables.keys()); "
                "required = {'users', 'workspaces', 'assets', 'audit_logs', 'scan_jobs'}; "
                "assert required.issubset(tables), f'Missing {required - tables}'"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
