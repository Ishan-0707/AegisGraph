"""Safe storage, validation, and cryptographic SHA-256 helpers for Evidence Management."""

import hashlib
import uuid
from pathlib import Path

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

    for magic in _DISALLOWED_BINARY_MAGIC:
        if raw_bytes.startswith(magic):
            raise AppError(
                "Binary executable payloads are not permitted as evidence artifacts.",
                code="executable_evidence_blocked",
                status_code=422,
            )

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    return safe_name, sha256_hex, size_bytes


def persist_evidence_bytes(
    *,
    base_dir: str,
    workspace_id: uuid.UUID,
    evidence_id: uuid.UUID,
    safe_filename: str,
    raw_bytes: bytes,
) -> str:
    """Persist validated bytes inside workspace-scoped evidence directory with traversal guard."""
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
    dest.write_bytes(raw_bytes)
    return f"{workspace_id}/{rel_name}"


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
