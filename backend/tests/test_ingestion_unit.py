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


def test_repository_url_and_git_ref_ssrf_guards(monkeypatch) -> None:
    import socket

    settings = Settings(app_env="test")
    monkeypatch.setattr(
        "app.modules.ingestion.validators.socket.getaddrinfo",
        lambda host, *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("140.82.121.4", 443))
        ],
    )

    assert (
        validate_repository_url("https://github.com/Ishan-0707/AgesisGraph.git", settings)
        == "https://github.com/Ishan-0707/AgesisGraph.git"
    )
    assert validate_git_ref("main") == "main"

    for bad_url in (
        "http://github.com/org/repo.git",
        "file:///etc/passwd",
        "ssh://git@github.com/org/repo.git",
        "https://user:token@github.com/org/repo.git",
        "https://127.0.0.1/org/repo.git",
        "https://[::ffff:127.0.0.1]/org/repo.git",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/org/repo.git",
    ):
        with pytest.raises(AppError):
            validate_repository_url(bad_url, settings)

    for bad_ref in ("--upload-pack=evil", "../main", "ref with spaces"):
        with pytest.raises(AppError):
            validate_git_ref(bad_ref)


def test_ssrf_allowlist_dns_failure_and_clone_revalidation_and_redirect_lock(
    monkeypatch, tmp_path: Path
) -> None:
    import socket

    from app.modules.ingestion.scanners import clone_repository_safe

    # Disallowed host rejected
    allowlisted = Settings(app_env="test", allowed_repo_hosts=["github.com"])
    with pytest.raises(AppError) as disallowed_err:
        validate_repository_url("https://gitlab.com/org/repo.git", allowlisted)
    assert disallowed_err.value.code == "repository_host_not_allowed"

    # Empty allowlist mutated on staging/prod rejected at validation time
    prod_like = Settings.model_construct(app_env="production", allowed_repo_hosts=[])
    with pytest.raises(AppError) as empty_allow_err:
        validate_repository_url("https://github.com/org/repo.git", prod_like)
    assert empty_allow_err.value.code == "repository_allowlist_unconfigured"

    # DNS failure fails closed (never silently accepted)
    monkeypatch.setattr(
        "app.modules.ingestion.validators.socket.getaddrinfo",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(socket.gaierror("DNS lookup failed")),
    )
    with pytest.raises(AppError) as dns_fail_err:
        validate_repository_url("https://github.com/org/repo.git", allowlisted)
    assert dns_fail_err.value.code == "repository_dns_resolution_failed"

    # Private DNS resolution (e.g., DNS rebinding to loopback) blocked immediately before clone
    monkeypatch.setattr(
        "app.modules.ingestion.validators.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.10.0.25", 443))
        ],
    )
    captured_cmds: list[list[str]] = []
    monkeypatch.setattr(
        "app.modules.ingestion.scanners.run_subprocess_safe",
        lambda cmd, **_kwargs: captured_cmds.append(cmd)
        or SubprocessOutcome(exit_code=0, stdout="", stderr="", duration_ms=5),
    )
    with pytest.raises(AppError) as rebind_err:
        clone_repository_safe(
            repository_url="https://github.com/org/repo.git",
            git_ref="main",
            dest_dir=tmp_path / "repo",
            settings=allowlisted,
        )
    assert rebind_err.value.code == "forbidden_repository_ip"
    assert captured_cmds == []

    # Valid public DNS executes git with HTTP redirects and non-HTTPS protocols disabled
    monkeypatch.setattr(
        "app.modules.ingestion.validators.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("140.82.121.4", 443))
        ],
    )
    clone_repository_safe(
        repository_url="https://github.com/org/repo.git",
        git_ref="main",
        dest_dir=tmp_path / "repo_ok",
        settings=allowlisted,
    )
    assert len(captured_cmds) == 1
    cmd = captured_cmds[0]
    assert "http.followRedirects=false" in cmd
    assert "protocol.allow=never" in cmd
    assert "protocol.https.allow=always" in cmd
    assert "protocol.file.allow=never" in cmd
    assert "submodule.recurse=false" in cmd
    assert any(part.startswith("http.proxy=http://127.0.0.1:") for part in cmd)

    # Non-443 custom port rejected
    with pytest.raises(AppError) as port_err:
        validate_repository_url("https://github.com:8443/org/repo.git", allowlisted)
    assert port_err.value.code == "invalid_repository_port"

    # Ephemeral _PinnedConnectProxy blocks unauthorized hosts, ports, non-CONNECT & private IPs
    from app.modules.ingestion.scanners import _PinnedConnectProxy

    monkeypatch.undo()
    with _PinnedConnectProxy(
        allowed_host="github.com",
        allowed_port=443,
        pinned_ips=["127.0.0.1"],
    ) as proxy:
        for req_bytes in (
            b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
            b"CONNECT github.com:6379 HTTP/1.1\r\nHost: github.com:6379\r\n\r\n",
            b"GET http://127.0.0.1/ HTTP/1.1\r\n\r\n",
            b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n",
        ):
            with socket.create_connection(("127.0.0.1", proxy.port), timeout=2.0) as sock:
                sock.sendall(req_bytes)
                resp = sock.recv(256)
                assert b"403 Forbidden" in resp

    # Verify _PinnedConnectProxy relays bidirectional bytes to pinned IP without DNS lookup
    upstream_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    upstream_srv.bind(("127.0.0.1", 0))
    upstream_srv.listen(4)
    upstream_port = int(upstream_srv.getsockname()[1])

    import threading

    def _echo_once() -> None:
        conn, _ = upstream_srv.accept()
        with conn:
            data = conn.recv(1024)
            if data:
                conn.sendall(b"RELAYED:" + data)

    t = threading.Thread(target=_echo_once, daemon=True)
    t.start()

    monkeypatch.setattr("app.modules.ingestion.scanners._is_forbidden_ip", lambda _ip: False)
    monkeypatch.setattr(
        "app.modules.ingestion.validators.socket.getaddrinfo",
        lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("proxy must not query DNS")),
    )
    with _PinnedConnectProxy(
        allowed_host="github.com",
        allowed_port=upstream_port,
        pinned_ips=["127.0.0.1"],
    ) as relay_proxy:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(2.0)
            sock.connect(("127.0.0.1", relay_proxy.port))
            sock.sendall(
                f"CONNECT github.com:{upstream_port} HTTP/1.1\r\nHost: github.com\r\n\r\n".encode()
            )
            established = sock.recv(256)
            assert b"200 Connection Established" in established
            sock.sendall(b"hello-tls")
            assert sock.recv(256) == b"RELAYED:hello-tls"
    upstream_srv.close()


def test_ingestion_disk_streaming_size_limit_interruption_cleanup_and_archive_bounds(
    tmp_path: Path,
) -> None:
    import asyncio
    import hashlib

    from app.modules.ingestion.validators import (
        cleanup_temp_ingestion_file,
        finalize_temp_ingestion_file,
        stream_ingestion_to_temp,
        validate_and_classify_temp_file,
    )

    class _FakeUpload:
        def __init__(self, chunks: list[bytes], *, fail_on: int | None = None) -> None:
            self._chunks = chunks
            self._idx = 0
            self._fail_on = fail_on

        async def read(self, _size: int = -1) -> bytes:
            if self._fail_on is not None and self._idx == self._fail_on:
                raise ConnectionResetError("client disconnected")
            if self._idx >= len(self._chunks):
                return b""
            out = self._chunks[self._idx]
            self._idx += 1
            return out

    settings = Settings(
        app_env="test",
        ingestion_storage_dir=str(tmp_path / "ingestion"),
        max_ingestion_upload_bytes=1024,
        max_archive_uncompressed_bytes=1024,
    )

    # Valid streamed upload preserves incremental SHA-256 and cleans staging on promote
    payload = b"print('hello security')\n" * 10
    streamed = asyncio.run(
        stream_ingestion_to_temp(
            _FakeUpload([payload[:50], payload[50:]]),
            filename="app.py",
            settings=settings,
        )
    )
    assert streamed.sha256_hex == hashlib.sha256(payload).hexdigest()
    assert streamed.size_bytes == len(payload)
    validated = validate_and_classify_temp_file(
        streamed=streamed, declared_source_type=None, settings=settings
    )
    assert validated.source_type == "file_upload"
    dest = finalize_temp_ingestion_file(
        temp_path=streamed.temp_path,
        base_dir=settings.ingestion_storage_dir,
        workspace_id="ws-1",
        artifact_id="art-1",
        safe_filename=validated.safe_filename,
    )
    assert dest.read_bytes() == payload
    assert list((tmp_path / "ingestion" / ".tmp").glob("*")) == []

    # Oversized upload rejected mid-stream without leaving .tmp/*.part files
    with pytest.raises(AppError) as size_err:
        asyncio.run(
            stream_ingestion_to_temp(
                _FakeUpload([b"a" * 600, b"b" * 600]),
                filename="huge.py",
                settings=settings,
            )
        )
    assert size_err.value.status_code == 413
    assert list((tmp_path / "ingestion" / ".tmp").glob("*")) == []

    # Interrupted upload cleans up partial .tmp file
    with pytest.raises(ConnectionResetError):
        asyncio.run(
            stream_ingestion_to_temp(
                _FakeUpload([b"partial", b"more"], fail_on=1),
                filename="cut.py",
                settings=settings,
            )
        )
    assert list((tmp_path / "ingestion" / ".tmp").glob("*")) == []

    # Executable ELF header split across chunks rejected and cleaned up
    with pytest.raises(AppError) as elf_err:
        asyncio.run(
            stream_ingestion_to_temp(
                _FakeUpload([b"\x7fE", b"LF\x02\x01"]),
                filename="disguised.txt",
                settings=settings,
            )
        )
    assert elf_err.value.code == "executable_upload_blocked"
    assert list((tmp_path / "ingestion" / ".tmp").glob("*")) == []

    # Decompression size cap enforced on actual extracted bytes
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", b"A" * 4096)
    with pytest.raises(AppError) as bomb_err:
        validate_and_classify_upload(
            filename="bomb.zip",
            raw_bytes=bomb_buf.getvalue(),
            declared_source_type="archive_upload",
            settings=settings,
        )
    assert bomb_err.value.code == "archive_size_exceeded"
    cleanup_temp_ingestion_file(None)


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
