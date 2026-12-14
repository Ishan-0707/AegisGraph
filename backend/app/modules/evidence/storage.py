"""Safe storage, disk-spooled streaming, validation, and cryptographic SHA-256 helpers."""

import hashlib
import os
import shutil
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from app.core.config import Settings
from app.core.exceptions import AppError
from app.modules.ingestion.validators import sanitize_filename

ALLOWED_EVIDENCE_EXTENSIONS = frozenset(
    {
        ".txt",
        ".log",
        ".json",
        ".csv",
        ".md",
        ".pdf",
        ".yaml",
        ".yml",
        ".xml",
        ".png",
        ".jpg",
        ".jpeg",
        ".conf",
        ".ini",
    }
)

BLOCKED_EXECUTABLE_EXTENSIONS = frozenset(
    {
        ".exe",
        ".dll",
        ".bat",
        ".cmd",
        ".ps1",
        ".sh",
        ".msi",
        ".scr",
        ".com",
        ".vbs",
        ".js",
        ".jar",
        ".bin",
        ".so",
        ".dylib",
    }
)

_DISALLOWED_BINARY_MAGIC = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)

EVIDENCE_INTEGRITY_DISCLAIMER = (
    "SHA-256 verification confirms byte consistency against the digest recorded at ingestion "
    "within AegisGraph storage controls; no third-party legal forensic certification is claimed."
)


class AsyncChunkReader(Protocol):
    """Minimal async chunk-reader interface compatible with FastAPI UploadFile."""

    async def read(self, size: int = -1) -> bytes: ...


@dataclass(slots=True)
class StreamedEvidenceTemp:
    """Metadata for a size-bounded, incrementally hashed disk-spooled temporary upload."""

    temp_path: Path
    safe_filename: str
    sha256_hex: str
    size_bytes: int


def validate_evidence_filename(filename: str | None) -> str:
    """Sanitize filename and enforce allowed/blocked evidence extensions."""
    safe_name = sanitize_filename(filename or "evidence.txt")
    ext = Path(safe_name).suffix.lower()
    if ext in BLOCKED_EXECUTABLE_EXTENSIONS:
        raise AppError(
            f"Executable or script extension '{ext}' is blocked for safety.",
            code="executable_evidence_blocked",
            status_code=422,
        )
    if ext not in ALLOWED_EVIDENCE_EXTENSIONS:
        raise AppError(
            f"Unsupported evidence file extension '{ext or '(none)'}'. "
            f"Allowed: {', '.join(sorted(ALLOWED_EVIDENCE_EXTENSIONS))}.",
            code="unsupported_evidence_type",
            status_code=422,
        )
    return safe_name


def _assert_not_binary_executable(header_prefix: bytes) -> None:
    for magic in _DISALLOWED_BINARY_MAGIC:
        if header_prefix.startswith(magic):
            raise AppError(
                "Binary executable payloads are not permitted as evidence artifacts.",
                code="executable_evidence_blocked",
                status_code=422,
            )


def cleanup_temp_file(temp_path: Path | None) -> None:
    """Best-effort cleanup of temporary staging files without masking upstream errors."""
    if temp_path is None:
        return
    try:
        temp_path.unlink(missing_ok=True)
    except OSError:
        pass


def _staging_directory(base_dir: str) -> Path:
    root = Path(base_dir).resolve()
    staging = (root / ".tmp").resolve()
    if not staging.is_relative_to(root):
        raise AppError(
            "Invalid evidence staging directory.", code="unsafe_storage_path", status_code=400
        )
    staging.mkdir(parents=True, exist_ok=True)
    return staging


def _destination_path(
    *,
    base_dir: str,
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
    safe_filename: str,
) -> tuple[Path, str]:
    root = Path(base_dir).resolve()
    ws_dir = (root / str(workspace_id)).resolve()
    if not ws_dir.is_relative_to(root):
        raise AppError(
            "Invalid evidence workspace path.", code="unsafe_storage_path", status_code=400
        )
    ws_dir.mkdir(parents=True, exist_ok=True)

    rel_name = f"{evidence_id}_{safe_filename}"
    dest = (ws_dir / rel_name).resolve()
    if not dest.is_relative_to(ws_dir):
        raise AppError(
            "Path traversal blocked in evidence storage.",
            code="unsafe_storage_path",
            status_code=400,
        )
    return dest, f"{workspace_id}/{rel_name}"


async def stream_evidence_to_temp(
    reader: AsyncChunkReader,
    *,
    filename: str | None,
    settings: Settings,
    chunk_size: int = 65536,
) -> StreamedEvidenceTemp:
    """Stream multipart evidence chunks onto disk while enforcing limits and hashing incrementally.

    Guarantees partial temporary files are removed on size limit violations, binary payload
    blocks, empty uploads, stream interruptions, and cancellation.
    """
    safe_name = validate_evidence_filename(filename)
    staging_dir = _staging_directory(settings.evidence_storage_dir)
    max_bytes = settings.max_evidence_upload_bytes

    tmp_fh = tempfile.NamedTemporaryFile(
        mode="wb",
        dir=staging_dir,
        prefix="evidence_",
        suffix=".part",
        delete=False,
    )
    temp_path = Path(tmp_fh.name)
    hasher = hashlib.sha256()
    header_prefix = bytearray()
    total_bytes = 0

    try:
        while True:
            chunk = await reader.read(chunk_size)
            if not chunk:
                break
            next_total = total_bytes + len(chunk)
            if next_total > max_bytes:
                raise AppError(
                    f"Evidence upload exceeds {max_bytes} byte limit.",
                    code="evidence_size_exceeded",
                    status_code=413,
                )
            if len(header_prefix) < 16:
                needed = 16 - len(header_prefix)
                header_prefix.extend(chunk[:needed])
                _assert_not_binary_executable(bytes(header_prefix))

            tmp_fh.write(chunk)
            hasher.update(chunk)
            total_bytes = next_total

        if total_bytes == 0:
            raise AppError(
                "Evidence upload cannot be empty.",
                code="empty_evidence_upload",
                status_code=422,
            )
        _assert_not_binary_executable(bytes(header_prefix))
        tmp_fh.flush()
        os.fsync(tmp_fh.fileno())
        tmp_fh.close()
        return StreamedEvidenceTemp(
            temp_path=temp_path,
            safe_filename=safe_name,
            sha256_hex=hasher.hexdigest(),
            size_bytes=total_bytes,
        )
    except BaseException:
        try:
            tmp_fh.close()
        except OSError:
            pass
        cleanup_temp_file(temp_path)
        raise


def validate_evidence_file(
    *,
    filename: str | None,
    raw_bytes: bytes,
    settings: Settings,
) -> tuple[str, str, int]:
    """Validate uploaded evidence bytes strictly; block executables and oversized payloads."""
    size_bytes = len(raw_bytes)
    if size_bytes == 0:
        raise AppError(
            "Evidence upload cannot be empty.", code="empty_evidence_upload", status_code=422
        )
    if size_bytes > settings.max_evidence_upload_bytes:
        raise AppError(
            f"Evidence upload exceeds {settings.max_evidence_upload_bytes} byte limit.",
            code="evidence_size_exceeded",
            status_code=413,
        )

    safe_name = validate_evidence_filename(filename)
    _assert_not_binary_executable(raw_bytes[:16])

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    return safe_name, sha256_hex, size_bytes


def finalize_temp_evidence_file(
    *,
    temp_path: Path,
    base_dir: str,
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
    safe_filename: str,
) -> str:
    """Atomically promote a validated temporary upload into workspace-scoped evidence storage."""
    dest, rel_path = _destination_path(
        base_dir=base_dir,
        workspace_id=workspace_id,
        evidence_id=evidence_id,
        safe_filename=safe_filename,
    )
    try:
        os.replace(temp_path, dest)
    except OSError:
        try:
            shutil.copyfile(temp_path, dest)
        except BaseException:
            cleanup_temp_file(dest)
            raise
        cleanup_temp_file(temp_path)
    return rel_path


def persist_evidence_bytes(
    *,
    base_dir: str,
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
    safe_filename: str,
    raw_bytes: bytes,
) -> str:
    """Persist validated bytes inside workspace-scoped evidence directory with traversal guard."""
    dest, rel_path = _destination_path(
        base_dir=base_dir,
        workspace_id=workspace_id,
        evidence_id=evidence_id,
        safe_filename=safe_filename,
    )
    dest.write_bytes(raw_bytes)
    return rel_path


def resolve_evidence_path(*, base_dir: str, storage_rel_path: str) -> Path:
    """Resolve stored relative evidence path safely without allowing directory escape."""
    root = Path(base_dir).resolve()
    candidate = (root / storage_rel_path).resolve()
    if not candidate.is_relative_to(root):
        raise AppError(
            "Invalid evidence storage reference.", code="unsafe_storage_path", status_code=400
        )
    return candidate


def compute_file_sha256(path: Path) -> str:
    """Stream SHA-256 computation for a stored evidence file."""
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()
