"""Bounded, high-throughput ASCII and UTF-16LE string extraction."""

from __future__ import annotations

import mmap
import re
import time
from pathlib import Path

from forensight.domain.exceptions import ValidationError
from forensight.domain.models import StringExtractionResult

CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB chunks to bound peak memory


def extract_strings(
    data: bytes | bytearray | memoryview,
    *,
    min_length: int = 4,
    max_results: int = 5000,
    max_seconds: float = 1.75,
) -> StringExtractionResult:
    """Extract printable ASCII and UTF-16LE strings within strict memory and time budgets."""
    if min_length < 2 or min_length > 64:
        raise ValidationError(
            "min_length must be between 2 and 64.",
            user_message="Minimum string length must be between 2 and 64 characters.",
        )
    if max_results <= 0:
        raise ValidationError(
            "max_results must be positive.",
            user_message="Maximum string results must be greater than zero.",
        )

    start = time.perf_counter()
    ascii_pattern = re.compile(rf"[ -~]{{{min_length},}}".encode("ascii"))
    utf16_pattern = re.compile(rf"(?:[ -~]\x00){{{min_length},}}".encode("ascii"))

    ascii_out: list[str] = []
    utf16_out: list[str] = []
    truncated = False

    view = memoryview(data)
    total_len = len(view)
    offset = 0
    per_kind_cap = max_results

    while offset < total_len:
        if (time.perf_counter() - start) >= max_seconds:
            truncated = True
            break

        chunk = bytes(view[offset : offset + CHUNK_BYTES])
        offset += CHUNK_BYTES

        if len(ascii_out) < per_kind_cap:
            for match in ascii_pattern.finditer(chunk):
                ascii_out.append(match.group(0).decode("ascii", errors="replace"))
                if len(ascii_out) >= per_kind_cap:
                    truncated = True
                    break
                if (len(ascii_out) & 511) == 0 and (time.perf_counter() - start) >= max_seconds:
                    truncated = True
                    break

        if not truncated and len(utf16_out) < per_kind_cap:
            for match in utf16_pattern.finditer(chunk):
                utf16_out.append(match.group(0).decode("utf-16-le", errors="replace"))
                if len(utf16_out) >= per_kind_cap:
                    truncated = True
                    break
                if (len(utf16_out) & 511) == 0 and (time.perf_counter() - start) >= max_seconds:
                    truncated = True
                    break

        if truncated:
            break

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return StringExtractionResult(
        ascii_strings=tuple(ascii_out),
        utf16le_strings=tuple(utf16_out),
        total_found=len(ascii_out) + len(utf16_out),
        truncated=truncated,
        elapsed_ms=elapsed_ms,
        min_length=min_length,
    )


def extract_strings_from_path(
    path: Path,
    *,
    min_length: int = 4,
    max_results: int = 5000,
    max_seconds: float = 1.75,
) -> StringExtractionResult:
    """Memory-mapped string extraction directly from disk without copying whole file."""
    size = path.stat().st_size
    if size == 0:
        return StringExtractionResult(
            ascii_strings=(),
            utf16le_strings=(),
            total_found=0,
            truncated=False,
            elapsed_ms=0.0,
            min_length=min_length,
        )
    with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        return extract_strings(
            memoryview(mm),
            min_length=min_length,
            max_results=max_results,
            max_seconds=max_seconds,
        )
