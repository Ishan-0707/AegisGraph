"""Safe subprocess wrappers, capability probing, and execution for Semgrep, OSV, and Trivy."""

import json
import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import redis

from app.core.config import Settings
from app.modules.ingestion.parsers import redact_secrets
from app.modules.ingestion.schemas import ScannerInfoOut, ScannersStatusResponse

try:
    import resource
except ImportError:  # pragma: no cover - Windows host fallback
    resource = None  # type: ignore[assignment]

SCANNER_CAPABILITIES_REDIS_KEY = "aegisgraph:scanner_capabilities"
_RULES_PATH = Path(__file__).resolve().parent / "rules" / "aegisgraph_security.yml"

SCANNER_CAPABILITIES_MAP: dict[str, list[str]] = {
    "semgrep": ["sast", "code_files", "archives", "repositories", "sarif_json_reports"],
    "osv-scanner": ["dependencies", "lockfiles", "sbom_cyclonedx", "sbom_spdx", "repositories"],
    "trivy": ["filesystem", "dependencies", "misconfigurations", "sbom_cyclonedx", "sbom_spdx"],
}


@dataclass(frozen=True)
class SubprocessOutcome:
    """Captured safe subprocess execution outcome."""

    exit_code: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    error_message: str | None = None


@dataclass(frozen=True)
class ScannerRunOutput:
    """Structured result from invoking a scanner binary."""

    scanner_name: str
    scanner_version: str | None
    status: str  # succeeded | failed | timed_out | skipped
    exit_code: int | None
    command_summary: str
    stdout_excerpt: str | None
    stderr_excerpt: str | None
    parsed_json: dict[str, Any] | None
    duration_ms: int
    error_message: str | None = None


def _posix_preexec() -> None:
    if resource is not None:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run_subprocess_safe(
    cmd: list[str],
    *,
    cwd: Path,
    timeout_seconds: int,
    env_overrides: dict[str, str] | None = None,
) -> SubprocessOutcome:
    """Execute an explicit command array with shell=False, isolated group, and timeout."""
    started = time.perf_counter()
    env = os.environ.copy()
    env["SEMGREP_SEND_METRICS"] = "off"
    env["TRIVY_DISABLE_TELEMETRY"] = "true"
    env["GIT_TERMINAL_PROMPT"] = "0"
    if env_overrides:
        env.update(env_overrides)

    kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "shell": False,
        "env": env,
        "start_new_session": True,
    }
    if os.name == "posix" and resource is not None:
        kwargs["preexec_fn"] = _posix_preexec

    proc = subprocess.Popen(cmd, **kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout_seconds)
        duration_ms = round((time.perf_counter() - started) * 1000)
        return SubprocessOutcome(
            exit_code=proc.returncode,
            stdout=stdout or "",
            stderr=stderr or "",
            duration_ms=duration_ms,
        )
    except subprocess.TimeoutExpired:
        try:
            if os.name == "posix":
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                proc.kill()
        except OSError:
            proc.kill()
        stdout, stderr = proc.communicate()
        duration_ms = round((time.perf_counter() - started) * 1000)
        return SubprocessOutcome(
            exit_code=None,
            stdout=stdout or "",
            stderr=stderr or "",
            duration_ms=duration_ms,
            timed_out=True,
            error_message=f"Execution timed out after {timeout_seconds}s.",
        )


def probe_scanner_binary(name: str) -> ScannerInfoOut:
    """Detect whether a scanner binary is installed and retrieve its version."""
    bin_path = shutil.which(name)
    capabilities = SCANNER_CAPABILITIES_MAP.get(name, [])
    if not bin_path:
        return ScannerInfoOut(
            name=name,  # type: ignore[arg-type]
            available=False,
            capabilities=capabilities,
            error=f"{name} binary not found on PATH.",
        )

    try:
        outcome = run_subprocess_safe(
            [bin_path, "--version"],
            cwd=Path("/tmp") if Path("/tmp").exists() else Path.cwd(),
            timeout_seconds=10,
        )
        raw_ver = (outcome.stdout or outcome.stderr).strip().splitlines()
        version_line = raw_ver[0].strip() if raw_ver else None
        if outcome.exit_code == 0 and version_line:
            return ScannerInfoOut(
                name=name,  # type: ignore[arg-type]
                available=True,
                version=version_line[:120],
                binary_path=bin_path,
                capabilities=capabilities,
            )
        return ScannerInfoOut(
            name=name,  # type: ignore[arg-type]
            available=False,
            binary_path=bin_path,
            capabilities=capabilities,
            error=redact_secrets(outcome.stderr, max_len=300) or f"Exit code {outcome.exit_code}",
        )
    except Exception as exc:  # noqa: BLE001
        return ScannerInfoOut(
            name=name,  # type: ignore[arg-type]
            available=False,
            binary_path=bin_path,
            capabilities=capabilities,
            error=str(exc),
        )


def publish_scanner_capabilities(settings: Settings) -> list[ScannerInfoOut]:
    """Probe all scanners in the worker container and publish snapshot to Redis."""
    scanners = [probe_scanner_binary(name) for name in ("semgrep", "osv-scanner", "trivy")]
    payload = {
        "checked_at": datetime.now(UTC).isoformat(),
        "scanners": [s.model_dump() for s in scanners],
    }
    client = None
    try:
        client = redis.Redis.from_url(
            settings.redis_url, socket_connect_timeout=2, socket_timeout=2
        )
        client.set(SCANNER_CAPABILITIES_REDIS_KEY, json.dumps(payload), ex=3600)
    except Exception:  # noqa: BLE001
        pass
    finally:
        if client is not None:
            client.close()
    return scanners


def get_scanner_status(settings: Settings, worker_online: bool) -> ScannersStatusResponse:
    """Return live scanner availability from worker Redis snapshot or local fallback."""
    client = None
    try:
        client = redis.Redis.from_url(
            settings.redis_url, socket_connect_timeout=2, socket_timeout=2
        )
        cached = client.get(SCANNER_CAPABILITIES_REDIS_KEY)
        if cached:
            parsed = json.loads(cached.decode("utf-8"))
            return ScannersStatusResponse(
                worker_online=worker_online,
                checked_at=datetime.fromisoformat(parsed["checked_at"]),
                source="worker_cache",
                scanners=[ScannerInfoOut.model_validate(item) for item in parsed["scanners"]],
            )
    except Exception:  # noqa: BLE001
        pass
    finally:
        if client is not None:
            client.close()

    local_scanners = [probe_scanner_binary(name) for name in ("semgrep", "osv-scanner", "trivy")]
    return ScannersStatusResponse(
        worker_online=worker_online,
        checked_at=datetime.now(UTC),
        source="local_probe",
        scanners=local_scanners,
    )


def clone_repository_safe(
    *,
    repository_url: str,
    git_ref: str | None,
    dest_dir: Path,
    settings: Settings,
) -> None:
    """Perform a safe shallow clone with hooks and file protocol disabled."""
    cmd = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "protocol.file.allow=never",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--no-tags",
    ]
    if git_ref:
        cmd.extend(["--branch", git_ref])
    cmd.extend(["--", repository_url, str(dest_dir)])

    outcome = run_subprocess_safe(
        cmd,
        cwd=dest_dir.parent,
        timeout_seconds=settings.git_clone_timeout_seconds,
    )
    if outcome.timed_out:
        raise RuntimeError(outcome.error_message or "Repository clone timed out.")
    if outcome.exit_code != 0:
        err = (
            redact_secrets(outcome.stderr, max_len=500)
            or f"git clone exited with {outcome.exit_code}"
        )
        raise RuntimeError(f"Repository clone failed: {err}")


def _parse_json_stdout(stdout: str) -> tuple[dict[str, Any] | None, str | None]:
    stripped = stdout.strip()
    if not stripped:
        return None, "Scanner produced empty output."
    try:
        parsed = json.loads(stripped)
        if not isinstance(parsed, dict):
            return None, "Scanner JSON root was not an object."
        return parsed, None
    except json.JSONDecodeError as exc:
        return None, f"Malformed scanner JSON output: {exc.msg}"


def run_semgrep(target_path: Path, *, settings: Settings) -> ScannerRunOutput:
    """Execute Semgrep SAST against a directory or file target."""
    probe = probe_scanner_binary("semgrep")
    if not probe.available or not probe.binary_path:
        return ScannerRunOutput(
            scanner_name="semgrep",
            scanner_version=None,
            status="failed",
            exit_code=None,
            command_summary="semgrep scan (unavailable)",
            stdout_excerpt=None,
            stderr_excerpt=probe.error,
            parsed_json=None,
            duration_ms=0,
            error_message=probe.error or "Semgrep binary unavailable.",
        )

    cmd = [
        probe.binary_path,
        "scan",
        "--config",
        str(_RULES_PATH),
        "--json",
        "--no-git-ignore",
        "--metrics=off",
        "--quiet",
        str(target_path),
    ]
    summary = "semgrep scan --config aegisgraph_security.yml --json --no-git-ignore"
    outcome = run_subprocess_safe(
        cmd,
        cwd=target_path if target_path.is_dir() else target_path.parent,
        timeout_seconds=settings.scanner_timeout_seconds,
    )

    if outcome.timed_out:
        return ScannerRunOutput(
            scanner_name="semgrep",
            scanner_version=probe.version,
            status="timed_out",
            exit_code=None,
            command_summary=summary,
            stdout_excerpt=redact_secrets(outcome.stdout),
            stderr_excerpt=redact_secrets(outcome.stderr),
            parsed_json=None,
            duration_ms=outcome.duration_ms,
            error_message=outcome.error_message,
        )

    parsed, parse_err = _parse_json_stdout(outcome.stdout)
    if outcome.exit_code not in (0, 1) or parsed is None:
        return ScannerRunOutput(
            scanner_name="semgrep",
            scanner_version=probe.version,
            status="failed",
            exit_code=outcome.exit_code,
            command_summary=summary,
            stdout_excerpt=redact_secrets(outcome.stdout),
            stderr_excerpt=redact_secrets(outcome.stderr),
            parsed_json=None,
            duration_ms=outcome.duration_ms,
            error_message=(
                parse_err
                or redact_secrets(outcome.stderr, max_len=500)
                or f"Semgrep exit {outcome.exit_code}"
            ),
        )

    return ScannerRunOutput(
        scanner_name="semgrep",
        scanner_version=probe.version,
        status="succeeded",
        exit_code=outcome.exit_code,
        command_summary=summary,
        stdout_excerpt=redact_secrets(outcome.stdout, max_len=1500),
        stderr_excerpt=redact_secrets(outcome.stderr, max_len=1500),
        parsed_json=parsed,
        duration_ms=outcome.duration_ms,
    )


def run_osv_scanner(
    target_path: Path,
    *,
    is_sbom: bool,
    settings: Settings,
) -> ScannerRunOutput:
    """Execute OSV-Scanner against a directory, lockfile, or SBOM."""
    probe = probe_scanner_binary("osv-scanner")
    if not probe.available or not probe.binary_path:
        return ScannerRunOutput(
            scanner_name="osv-scanner",
            scanner_version=None,
            status="failed",
            exit_code=None,
            command_summary="osv-scanner (unavailable)",
            stdout_excerpt=None,
            stderr_excerpt=probe.error,
            parsed_json=None,
            duration_ms=0,
            error_message=probe.error or "osv-scanner binary unavailable.",
        )

    if is_sbom:
        cmd = [probe.binary_path, "scan", "source", "--format", "json", "-S", str(target_path)]
        summary = "osv-scanner scan source --format json -S <sbom>"
    elif target_path.is_file():
        cmd = [probe.binary_path, "scan", "source", "--format", "json", "-L", str(target_path)]
        summary = "osv-scanner scan source --format json -L <file>"
    else:
        cmd = [probe.binary_path, "scan", "source", "--format", "json", "-r", str(target_path)]
        summary = "osv-scanner scan source --format json -r <target>"

    outcome = run_subprocess_safe(
        cmd,
        cwd=target_path if target_path.is_dir() else target_path.parent,
        timeout_seconds=settings.scanner_timeout_seconds,
    )

    if outcome.timed_out:
        return ScannerRunOutput(
            scanner_name="osv-scanner",
            scanner_version=probe.version,
            status="timed_out",
            exit_code=None,
            command_summary=summary,
            stdout_excerpt=redact_secrets(outcome.stdout),
            stderr_excerpt=redact_secrets(outcome.stderr),
            parsed_json=None,
            duration_ms=outcome.duration_ms,
            error_message=outcome.error_message,
        )

    # OSV-Scanner exits 0 (no vulns), 1 (vulns found), or 128 when no lockfiles found in dir
    parsed, parse_err = _parse_json_stdout(outcome.stdout)
    if outcome.exit_code == 128 and "No package sources found" in (outcome.stderr or ""):
        return ScannerRunOutput(
            scanner_name="osv-scanner",
            scanner_version=probe.version,
            status="succeeded",
            exit_code=outcome.exit_code,
            command_summary=summary,
            stdout_excerpt=redact_secrets(outcome.stdout, max_len=1500),
            stderr_excerpt=redact_secrets(outcome.stderr, max_len=1500),
            parsed_json={"results": []},
            duration_ms=outcome.duration_ms,
        )

    if outcome.exit_code not in (0, 1) or parsed is None:
        return ScannerRunOutput(
            scanner_name="osv-scanner",
            scanner_version=probe.version,
            status="failed",
            exit_code=outcome.exit_code,
            command_summary=summary,
            stdout_excerpt=redact_secrets(outcome.stdout),
            stderr_excerpt=redact_secrets(outcome.stderr),
            parsed_json=None,
            duration_ms=outcome.duration_ms,
            error_message=(
                parse_err
                or redact_secrets(outcome.stderr, max_len=500)
                or f"osv-scanner exit {outcome.exit_code}"
            ),
        )

    return ScannerRunOutput(
        scanner_name="osv-scanner",
        scanner_version=probe.version,
        status="succeeded",
        exit_code=outcome.exit_code,
        command_summary=summary,
        stdout_excerpt=redact_secrets(outcome.stdout, max_len=1500),
        stderr_excerpt=redact_secrets(outcome.stderr, max_len=1500),
        parsed_json=parsed,
        duration_ms=outcome.duration_ms,
    )


def run_trivy(
    target_path: Path,
    *,
    is_sbom: bool,
    settings: Settings,
) -> ScannerRunOutput:
    """Execute Trivy filesystem or SBOM assessment."""
    probe = probe_scanner_binary("trivy")
    if not probe.available or not probe.binary_path:
        return ScannerRunOutput(
            scanner_name="trivy",
            scanner_version=None,
            status="failed",
            exit_code=None,
            command_summary="trivy (unavailable)",
            stdout_excerpt=None,
            stderr_excerpt=probe.error,
            parsed_json=None,
            duration_ms=0,
            error_message=probe.error or "trivy binary unavailable.",
        )

    if is_sbom:
        cmd = [probe.binary_path, "sbom", "--format", "json", "--quiet", str(target_path)]
        summary = "trivy sbom --format json --quiet <sbom>"
    else:
        cmd = [
            probe.binary_path,
            "fs",
            "--scanners",
            "vuln,misconfig",
            "--format",
            "json",
            "--quiet",
            str(target_path),
        ]
        summary = "trivy fs --scanners vuln,misconfig --format json --quiet <target>"

    outcome = run_subprocess_safe(
        cmd,
        cwd=target_path if target_path.is_dir() else target_path.parent,
        timeout_seconds=settings.scanner_timeout_seconds,
    )

    if outcome.timed_out:
        return ScannerRunOutput(
            scanner_name="trivy",
            scanner_version=probe.version,
            status="timed_out",
            exit_code=None,
            command_summary=summary,
            stdout_excerpt=redact_secrets(outcome.stdout),
            stderr_excerpt=redact_secrets(outcome.stderr),
            parsed_json=None,
            duration_ms=outcome.duration_ms,
            error_message=outcome.error_message,
        )

    parsed, parse_err = _parse_json_stdout(outcome.stdout)
    if outcome.exit_code != 0 or parsed is None:
        return ScannerRunOutput(
            scanner_name="trivy",
            scanner_version=probe.version,
            status="failed",
            exit_code=outcome.exit_code,
            command_summary=summary,
            stdout_excerpt=redact_secrets(outcome.stdout),
            stderr_excerpt=redact_secrets(outcome.stderr),
            parsed_json=None,
            duration_ms=outcome.duration_ms,
            error_message=(
                parse_err
                or redact_secrets(outcome.stderr, max_len=500)
                or f"trivy exit {outcome.exit_code}"
            ),
        )

    return ScannerRunOutput(
        scanner_name="trivy",
        scanner_version=probe.version,
        status="succeeded",
        exit_code=outcome.exit_code,
        command_summary=summary,
        stdout_excerpt=redact_secrets(outcome.stdout, max_len=1500),
        stderr_excerpt=redact_secrets(outcome.stderr, max_len=1500),
        parsed_json=parsed,
        duration_ms=outcome.duration_ms,
    )
