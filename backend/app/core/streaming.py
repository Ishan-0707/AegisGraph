"""Bounded file streaming helpers ensuring deterministic descriptor closure."""

from collections.abc import Iterator
from pathlib import Path

STREAM_CHUNK_BYTES = 64 * 1024


def iter_file_chunks(path: Path, *, chunk_size: int = STREAM_CHUNK_BYTES) -> Iterator[bytes]:
    """Stream a file in fixed-size chunks and close its descriptor on completion or abort."""
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            yield chunk
