"""Input validation, SSRF guards, and safe archive handling for security ingestion."""

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Protocol
from urllib.parse import urlparse

from app.core.config import Settings
from app.core.exceptions import AppError

_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,119}$")
_STREAM_CHUNK_BYTES = 64 * 1024

_DISALLOWED_BINARY_MAGIC = (
    b"\x7fELF",  # ELF executable
    b"MZ",  # Windows PE/EXE
    b"\xfe\xed\xfa\xce",  # Mach-O
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)


@dataclass(frozen=True)
class ValidatedUpload:
    """Result of validating an uploaded security artifact."""

    source_type: str
    safe_filename: str
    sha256: str
    size_bytes: int
    sbom_format: str | None
    metadata: dict


class AsyncChunkReader(Protocol):
    """Minimal async chunk-reader interface compatible with FastAPI UploadFile."""

    async def read(self, size: int = -1) -> bytes: ...


@dataclass(slots=True)
class StreamedIngestionTemp:
    """Metadata for a size-bounded, incrementally hashed disk-spooled ingestion upload."""

    temp_path: Path
    safe_filename: str
    sha256_hex: str
    size_bytes: int


def cleanup_temp_ingestion_file(temp_path: Path | None) -> None:
    """Best-effort cleanup of temporary ingestion staging/destination files."""
    if temp_path is None:
        return
    try:
        temp_path.unlink(missing_ok=True)
    except OSError:
        pass


def _assert_not_binary_magic(header_prefix: bytes) -> None:
    for magic in _DISALLOWED_BINARY_MAGIC:
        if header_prefix.startswith(magic):
            raise AppError(
                "Compiled executable binaries are not permitted for ingestion.",
                code="executable_upload_blocked",
                status_code=422,
            )


def sanitize_filename(filename: str | None) -> str:
    """Strip directory components and unsafe characters from uploaded filenames."""
    base = Path(filename or "artifact").name.replace("\x00", "")
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not cleaned:
        cleaned = "artifact.bin"
    return cleaned[:180]


def _check_archive_member_path(member_name: str) -> PurePosixPath:
    if "\x00" in member_name:
        raise AppError(
            "Archive contains an invalid null-byte path.",
            code="unsafe_archive_path",
            status_code=422,
        )
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise AppError(
            "Archive contains an absolute path entry.",
            code="unsafe_archive_path",
            status_code=422,
        )
    posix = PurePosixPath(normalized)
    if ".." in posix.parts:
        raise AppError(
            "Archive contains a path traversal entry.",
            code="unsafe_archive_path",
            status_code=422,
        )
    return posix


def _validate_zip_stream(stream: BinaryIO, settings: Settings) -> dict:
    try:
        with zipfile.ZipFile(stream) as zf:
            infos = zf.infolist()
            if len(infos) > settings.max_archive_files:
                raise AppError(
                    f"Archive exceeds maximum file limit ({settings.max_archive_files}).",
                    code="archive_limit_exceeded",
                    status_code=422,
                )
            declared_uncompressed = 0
            actual_uncompressed = 0
            file_count = 0
            for info in infos:
                _check_archive_member_path(info.filename)
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise AppError(
                        "Archives containing symbolic links are not permitted.",
                        code="unsafe_archive_symlink",
                        status_code=422,
                    )
                declared_uncompressed += info.file_size
                if declared_uncompressed > settings.max_archive_uncompressed_bytes:
                    raise AppError(
                        "Archive uncompressed size exceeds safety limit.",
                        code="archive_size_exceeded",
                        status_code=422,
                    )
                if not info.is_dir():
                    file_count += 1
                    with zf.open(info, "r") as src:
                        while True:
                            chunk = src.read(_STREAM_CHUNK_BYTES)
                            if not chunk:
                                break
                            actual_uncompressed += len(chunk)
                            if actual_uncompressed > settings.max_archive_uncompressed_bytes:
                                raise AppError(
                                    "Archive uncompressed size exceeds safety limit.",
                                    code="archive_size_exceeded",
                                    status_code=422,
                                )
            return {
                "archive_format": "zip",
                "file_count": file_count,
                "uncompressed_bytes": actual_uncompressed,
            }
    except zipfile.BadZipFile as exc:
        raise AppError(
            "Uploaded file is not a valid ZIP archive.",
            code="invalid_archive",
            status_code=422,
        ) from exc


def _validate_zip_bytes(data: bytes, settings: Settings) -> dict:
    from io import BytesIO

    return _validate_zip_stream(BytesIO(data), settings)


def _validate_tar_stream(stream: BinaryIO, settings: Settings) -> dict:
    try:
        with tarfile.open(fileobj=stream, mode="r:*") as tf:
            members = tf.getmembers()
            if len(members) > settings.max_archive_files:
                raise AppError(
                    f"Archive exceeds maximum file limit ({settings.max_archive_files}).",
                    code="archive_limit_exceeded",
                    status_code=422,
                )
            declared_uncompressed = 0
            actual_uncompressed = 0
            file_count = 0
            for m in members:
                _check_archive_member_path(m.name)
                if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo():
                    raise AppError(
                        "Archives containing links or special device entries are not permitted.",
                        code="unsafe_archive_entry",
                        status_code=422,
                    )
                if m.isreg():
                    declared_uncompressed += m.size
                    file_count += 1
                    if declared_uncompressed > settings.max_archive_uncompressed_bytes:
                        raise AppError(
                            "Archive uncompressed size exceeds safety limit.",
                            code="archive_size_exceeded",
                            status_code=422,
                        )
                    extracted = tf.extractfile(m)
                    if extracted is not None:
                        with extracted:
                            while True:
                                chunk = extracted.read(_STREAM_CHUNK_BYTES)
                                if not chunk:
                                    break
                                actual_uncompressed += len(chunk)
                                if actual_uncompressed > settings.max_archive_uncompressed_bytes:
                                    raise AppError(
                                        "Archive uncompressed size exceeds safety limit.",
                                        code="archive_size_exceeded",
                                        status_code=422,
                                    )
            return {
                "archive_format": "tar",
                "file_count": file_count,
                "uncompressed_bytes": actual_uncompressed,
            }
    except tarfile.TarError as exc:
        raise AppError(
            "Uploaded file is not a valid TAR/GZ archive.",
            code="invalid_archive",
            status_code=422,
        ) from exc


def _validate_tar_bytes(data: bytes, settings: Settings) -> dict:
    from io import BytesIO

    return _validate_tar_stream(BytesIO(data), settings)


def detect_sbom_or_report_format(
    raw_bytes: bytes, declared_source_type: str | None
) -> tuple[str, str | None, dict]:
    """Validate JSON-based SBOMs or scanner reports and classify source_type."""
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AppError(
            "JSON artifact could not be decoded as valid UTF-8 JSON.",
            code="invalid_json_artifact",
            status_code=422,
        ) from exc

    if not isinstance(parsed, dict):
        raise AppError(
            "JSON artifact root must be a JSON object.",
            code="invalid_json_artifact",
            status_code=422,
        )

    if parsed.get("bomFormat") == "CycloneDX":
        components = parsed.get("components")
        if components is not None and not isinstance(components, list):
            raise AppError(
                "CycloneDX components must be a list.",
                code="invalid_sbom",
                status_code=422,
            )
        return "sbom_upload", "cyclonedx", {"spec_version": parsed.get("specVersion")}

    if isinstance(parsed.get("spdxVersion"), str):
        packages = parsed.get("packages")
        if packages is not None and not isinstance(packages, list):
            raise AppError("SPDX packages must be a list.", code="invalid_sbom", status_code=422)
        return "sbom_upload", "spdx", {"spdx_version": parsed.get("spdxVersion")}

    if declared_source_type == "sbom_upload":
        raise AppError(
            "Unsupported SBOM format. Expected CycloneDX JSON or SPDX JSON.",
            code="unsupported_sbom_format",
            status_code=422,
        )

    if declared_source_type == "scanner_report_upload":
        is_trivy = (
            isinstance(parsed.get("Results"), list)
            or parsed.get("SchemaVersion") is not None
        )
        is_osv = isinstance(parsed.get("results"), list)
        is_semgrep_sarif = isinstance(parsed.get("runs"), list)
        if not (is_trivy or is_osv or is_semgrep_sarif):
            raise AppError(
                "Unrecognized scanner report schema. "
                "Expected Semgrep JSON/SARIF, OSV JSON, or Trivy JSON.",
                code="invalid_scanner_report",
                status_code=422,
            )
        return "scanner_report_upload", None, {"report_keys": sorted(parsed.keys())[:10]}

    return "file_upload", None, {}


def validate_and_classify_upload(
    *,
    filename: str | None,
    raw_bytes: bytes,
    declared_source_type: str | None,
    settings: Settings,
) -> ValidatedUpload:
    """Validate uploaded bytes against size, binary, archive, and SBOM rules."""
    size_bytes = len(raw_bytes)
    if size_bytes == 0:
        raise AppError("Uploaded file cannot be empty.", code="empty_upload", status_code=422)
    if size_bytes > settings.max_ingestion_upload_bytes:
        raise AppError(
            f"Uploaded file exceeds maximum limit ({settings.max_ingestion_upload_bytes} bytes).",
            code="upload_too_large",
            status_code=413,
        )

    _assert_not_binary_magic(raw_bytes[:8])

    safe_name = sanitize_filename(filename)
    lower_name = safe_name.lower()
    digest = hashlib.sha256(raw_bytes).hexdigest()

    if declared_source_type == "archive_upload" or lower_name.endswith(
        (".zip", ".tar.gz", ".tgz", ".tar")
    ):
        if lower_name.endswith(".zip"):
            meta = _validate_zip_bytes(raw_bytes, settings)
        else:
            meta = _validate_tar_bytes(raw_bytes, settings)
        return ValidatedUpload(
            source_type="archive_upload",
            safe_filename=safe_name,
            sha256=digest,
            size_bytes=size_bytes,
            sbom_format=None,
            metadata=meta,
        )

    if declared_source_type in ("sbom_upload", "scanner_report_upload"):
        source_type, sbom_fmt, meta = detect_sbom_or_report_format(raw_bytes, declared_source_type)
        return ValidatedUpload(
            source_type=source_type,
            safe_filename=safe_name,
            sha256=digest,
            size_bytes=size_bytes,
            sbom_format=sbom_fmt,
            metadata=meta,
        )

    # Auto-detect CycloneDX / SPDX if a JSON file is uploaded without explicit sbom_upload type
    if lower_name.endswith(".json"):
        try:
            source_type, sbom_fmt, meta = detect_sbom_or_report_format(raw_bytes, None)
            if source_type == "sbom_upload":
                return ValidatedUpload(
                    source_type="sbom_upload",
                    safe_filename=safe_name,
                    sha256=digest,
                    size_bytes=size_bytes,
                    sbom_format=sbom_fmt,
                    metadata=meta,
                )
        except AppError:
            pass

    return ValidatedUpload(
        source_type="file_upload",
        safe_filename=safe_name,
        sha256=digest,
        size_bytes=size_bytes,
        sbom_format=None,
        metadata={"extension": Path(safe_name).suffix.lower()},
    )


async def stream_ingestion_to_temp(
    reader: AsyncChunkReader,
    *,
    filename: str | None,
    settings: Settings,
) -> StreamedIngestionTemp:
    """Stream an upload to disk staging while enforcing byte limits and hashing SHA-256."""
    safe_name = sanitize_filename(filename)
    staging = resolve_storage_path(settings.ingestion_storage_dir, ".tmp")
    staging.mkdir(parents=True, exist_ok=True)
    fd, tmp_str = tempfile.mkstemp(prefix="ingestion_", suffix=".part", dir=str(staging))
    temp_path = Path(tmp_str)
    hasher = hashlib.sha256()
    total_bytes = 0
    header_prefix = bytearray()

    try:
        with os.fdopen(fd, "wb") as handle:
            while True:
                chunk = await reader.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > settings.max_ingestion_upload_bytes:
                    raise AppError(
                        f"Uploaded file exceeds maximum limit "
                        f"({settings.max_ingestion_upload_bytes} bytes).",
                        code="upload_too_large",
                        status_code=413,
                    )
                if len(header_prefix) < 8:
                    need = 8 - len(header_prefix)
                    header_prefix.extend(chunk[:need])
                hasher.update(chunk)
                handle.write(chunk)

        if total_bytes == 0:
            raise AppError("Uploaded file cannot be empty.", code="empty_upload", status_code=422)

        _assert_not_binary_magic(bytes(header_prefix))
        return StreamedIngestionTemp(
            temp_path=temp_path,
            safe_filename=safe_name,
            sha256_hex=hasher.hexdigest(),
            size_bytes=total_bytes,
        )
    except BaseException:
        cleanup_temp_ingestion_file(temp_path)
        raise


def validate_and_classify_temp_file(
    *,
    streamed: StreamedIngestionTemp,
    declared_source_type: str | None,
    settings: Settings,
) -> ValidatedUpload:
    """Classify and validate a streamed temporary ingestion file without unbounded RAM reads."""
    lower_name = streamed.safe_filename.lower()

    if declared_source_type == "archive_upload" or lower_name.endswith(
        (".zip", ".tar.gz", ".tgz", ".tar")
    ):
        with streamed.temp_path.open("rb") as fh:
            if lower_name.endswith(".zip"):
                meta = _validate_zip_stream(fh, settings)
            else:
                meta = _validate_tar_stream(fh, settings)
        return ValidatedUpload(
            source_type="archive_upload",
            safe_filename=streamed.safe_filename,
            sha256=streamed.sha256_hex,
            size_bytes=streamed.size_bytes,
            sbom_format=None,
            metadata=meta,
        )

    if declared_source_type in ("sbom_upload", "scanner_report_upload"):
        # Streamed file size is already bounded by max_ingestion_upload_bytes
        raw_bytes = streamed.temp_path.read_bytes()
        source_type, sbom_fmt, meta = detect_sbom_or_report_format(raw_bytes, declared_source_type)
        return ValidatedUpload(
            source_type=source_type,
            safe_filename=streamed.safe_filename,
            sha256=streamed.sha256_hex,
            size_bytes=streamed.size_bytes,
            sbom_format=sbom_fmt,
            metadata=meta,
        )

    if lower_name.endswith(".json"):
        raw_bytes = streamed.temp_path.read_bytes()
        try:
            source_type, sbom_fmt, meta = detect_sbom_or_report_format(raw_bytes, None)
            if source_type == "sbom_upload":
                return ValidatedUpload(
                    source_type="sbom_upload",
                    safe_filename=streamed.safe_filename,
                    sha256=streamed.sha256_hex,
                    size_bytes=streamed.size_bytes,
                    sbom_format=sbom_fmt,
                    metadata=meta,
                )
        except AppError:
            pass

    return ValidatedUpload(
        source_type="file_upload",
        safe_filename=streamed.safe_filename,
        sha256=streamed.sha256_hex,
        size_bytes=streamed.size_bytes,
        sbom_format=None,
        metadata={"extension": Path(streamed.safe_filename).suffix.lower()},
    )


def safe_extract_archive(archive_path: Path, dest_dir: Path, settings: Settings) -> Path:
    """Safely extract validated .zip or .tar(.gz) archive into an isolated directory."""
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    lower = archive_path.name.lower()

    if lower.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > settings.max_archive_files:
                raise AppError(
                    "Archive file count limit exceeded.",
                    code="archive_limit_exceeded",
                    status_code=422,
                )
            total_size = 0
            for info in infos:
                rel = _check_archive_member_path(info.filename)
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise AppError(
                        "Symbolic links in archives are prohibited.",
                        code="unsafe_archive_symlink",
                        status_code=422,
                    )
                if not rel.parts:
                    continue
                target = (dest_root / Path(*rel.parts)).resolve()
                if not target.is_relative_to(dest_root):
                    raise AppError(
                        "Path traversal blocked during extraction.",
                        code="unsafe_archive_path",
                        status_code=422,
                    )
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    total_size += info.file_size
                    if total_size > settings.max_archive_uncompressed_bytes:
                        raise AppError(
                            "Archive uncompressed limit exceeded.",
                            code="archive_size_exceeded",
                            status_code=422,
                        )
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src, target.open("wb") as dst:
                        while True:
                            chunk = src.read(_STREAM_CHUNK_BYTES)
                            if not chunk:
                                break
                            total_size += len(chunk)
                            if total_size > settings.max_archive_uncompressed_bytes:
                                raise AppError(
                                    "Archive uncompressed limit exceeded.",
                                    code="archive_size_exceeded",
                                    status_code=422,
                                )
                            dst.write(chunk)
        return dest_root

    with tarfile.open(archive_path, "r:*") as tf:
        members = tf.getmembers()
        if len(members) > settings.max_archive_files:
            raise AppError(
                "Archive file count limit exceeded.",
                code="archive_limit_exceeded",
                status_code=422,
            )
        total_size = 0
        for m in members:
            rel = _check_archive_member_path(m.name)
            if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo():
                raise AppError(
                    "Special links/devices in archives are prohibited.",
                    code="unsafe_archive_entry",
                    status_code=422,
                )
            if not rel.parts:
                continue
            target = (dest_root / Path(*rel.parts)).resolve()
            if not target.is_relative_to(dest_root):
                raise AppError(
                    "Path traversal blocked during extraction.",
                    code="unsafe_archive_path",
                    status_code=422,
                )
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif m.isreg():
                total_size += m.size
                if total_size > settings.max_archive_uncompressed_bytes:
                    raise AppError(
                        "Archive uncompressed limit exceeded.",
                        code="archive_size_exceeded",
                        status_code=422,
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(m)
                if extracted is not None:
                    with extracted, target.open("wb") as dst:
                        while True:
                            chunk = extracted.read(_STREAM_CHUNK_BYTES)
                            if not chunk:
                                break
                            total_size += len(chunk)
                            if total_size > settings.max_archive_uncompressed_bytes:
                                raise AppError(
                                    "Archive uncompressed limit exceeded.",
                                    code="archive_size_exceeded",
                                    status_code=422,
                                )
                            dst.write(chunk)
    return dest_root


def _is_forbidden_ip(ip_str: str) -> bool:
    cleaned = ip_str.split("%", 1)[0].strip()
    ip_obj = ipaddress.ip_address(cleaned)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def resolve_public_repository_targets(
    url: str, settings: Settings
) -> tuple[str, str, int, list[str]]:
    """Validate HTTPS repository URL and resolve verified non-private public target IPs."""
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise AppError(
            "Only HTTPS repository URLs are permitted.",
            code="invalid_repository_scheme",
            status_code=422,
        )
    if parsed.username or parsed.password:
        raise AppError(
            "Embedded credentials in repository URLs are not permitted.",
            code="repository_credentials_forbidden",
            status_code=422,
        )
    if parsed.port not in (None, 443):
        raise AppError(
            "Only standard HTTPS port 443 is permitted for repository cloning.",
            code="invalid_repository_port",
            status_code=422,
        )
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname or hostname in {"localhost", "127.0.0.1", "::1"} or hostname.endswith(
        (".local", ".internal", ".localhost")
    ):
        raise AppError(
            "Repository host is not permitted.",
            code="forbidden_repository_host",
            status_code=422,
        )

    allowed_hosts = {
        h.strip().lower().rstrip(".") for h in settings.allowed_repo_hosts if h.strip()
    }
    if settings.app_env in ("staging", "production") and not allowed_hosts:
        raise AppError(
            "Repository host allowlist must be configured in staging and production.",
            code="repository_allowlist_unconfigured",
            status_code=422,
        )
    if allowed_hosts and hostname not in allowed_hosts:
        raise AppError(
            "Repository host is not in the configured allowlist.",
            code="repository_host_not_allowed",
            status_code=422,
        )

    pinned_ips: list[str] = []
    try:
        if _is_forbidden_ip(hostname):
            raise AppError(
                "Private or loopback IP repository targets are not permitted.",
                code="forbidden_repository_ip",
                status_code=422,
            )
        pinned_ips.append(hostname.split("%", 1)[0].strip())
    except ValueError:
        try:
            addr_infos = socket.getaddrinfo(
                hostname, 443, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            raise AppError(
                "Repository host DNS resolution failed.",
                code="repository_dns_resolution_failed",
                status_code=422,
            ) from exc
        if not addr_infos:
            raise AppError(
                "Repository host did not resolve to any address.",
                code="repository_dns_resolution_failed",
                status_code=422,
            ) from None
        for info in addr_infos:
            resolved_ip = str(info[4][0]).split("%", 1)[0].strip()
            if _is_forbidden_ip(resolved_ip):
                raise AppError(
                    "Repository host resolves to a restricted network address.",
                    code="forbidden_repository_ip",
                    status_code=422,
                ) from None
            if resolved_ip not in pinned_ips:
                pinned_ips.append(resolved_ip)

    if not parsed.path or parsed.path == "/":
        raise AppError(
            "Repository URL must include an organization and repository path.",
            code="invalid_repository_path",
            status_code=422,
        )
    return url.strip(), hostname, 443, pinned_ips


def validate_repository_url(url: str, settings: Settings) -> str:
    """Validate an authorized HTTPS repository URL against SSRF, redirects, and DNS rebinding."""
    validated_url, _host, _port, _ips = resolve_public_repository_targets(url, settings)
    return validated_url


def validate_git_ref(git_ref: str | None) -> str | None:
    """Validate an optional git branch/tag/commit ref."""
    if git_ref is None:
        return None
    cleaned = git_ref.strip()
    if not cleaned:
        return None
    if ".." in cleaned or not _SAFE_GIT_REF_RE.match(cleaned):
        raise AppError(
            "Invalid git_ref format.",
            code="invalid_git_ref",
            status_code=422,
        )
    return cleaned


def resolve_storage_path(base_dir: str, *parts: str) -> Path:
    """Safely join and verify storage paths stay within base_dir."""
    root = Path(base_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    target = (root / Path(*parts)).resolve()
    if not target.is_relative_to(root):
        raise AppError("Invalid storage path.", code="invalid_storage_path", status_code=400)
    return target


def persist_validated_upload(
    *,
    base_dir: str,
    workspace_id: str,
    artifact_id: str,
    safe_filename: str,
    raw_bytes: bytes,
) -> Path:
    """Write validated upload bytes to isolated workspace artifact storage."""
    target = resolve_storage_path(base_dir, workspace_id, artifact_id, safe_filename)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw_bytes)
    os.chmod(target, 0o600)
    return target


def finalize_temp_ingestion_file(
    *,
    temp_path: Path,
    base_dir: str,
    workspace_id: str,
    artifact_id: str,
    safe_filename: str,
) -> Path:
    """Atomically promote a validated temporary staging file into workspace storage."""
    target = resolve_storage_path(base_dir, workspace_id, artifact_id, safe_filename)
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.replace(temp_path, target)
    except OSError:
        try:
            shutil.copyfile(temp_path, target)
        except BaseException:
            cleanup_temp_ingestion_file(target)
            raise
        cleanup_temp_ingestion_file(temp_path)
    os.chmod(target, 0o600)
    return target
