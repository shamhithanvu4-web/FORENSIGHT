"""Input validation, filename sanitization, secure temporary files, and rate limiting."""

from __future__ import annotations

import contextlib
import os
import re
import tempfile
import threading
import time
from collections import defaultdict, deque
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from forensight.domain.exceptions import RateLimitError, SecurityLimitError, ValidationError

_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_SAFE_CHAR_RE = re.compile(r"[^A-Za-z0-9._-]")
_ABS_PATH_RE = re.compile(r"(?:[A-Za-z]:\\|/(?:home|Users|tmp|var|etc|opt|mnt|root)/)[^\s\"']+")


def sanitize_filename(raw_name: str) -> tuple[str, str]:
    """Validate an uploaded filename and return (clean_original_name, sanitized_basename).

    Rejects empty strings, null bytes, control characters, path traversal sequences,
    and Windows reserved device names.
    """
    if not isinstance(raw_name, str):
        raise ValidationError("Filename must be a string.", user_message="Invalid filename.")

    if "\x00" in raw_name or any(ord(ch) < 32 for ch in raw_name):
        raise ValidationError(
            "Filename contains null or control characters.",
            user_message="Filename contains invalid control characters.",
        )

    trimmed = raw_name.strip()
    if not trimmed:
        raise ValidationError("Filename cannot be empty.", user_message="Filename cannot be empty.")

    if ".." in trimmed.replace("\\", "/").split("/"):
        raise ValidationError(
            "Path traversal sequence detected in filename.",
            user_message="Filename contains disallowed path traversal ('..').",
        )

    if "/" in trimmed or "\\" in trimmed:
        raise ValidationError(
            "Path separators are not allowed in uploaded filename.",
            user_message="Filename must not include directory paths or slashes.",
        )

    if trimmed in {".", ".."} or len(trimmed) > 255:
        raise ValidationError(
            "Filename is invalid or exceeds 255 characters.",
            user_message="Filename must be between 1 and 255 characters.",
        )

    stem = Path(trimmed).stem.upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise ValidationError(
            f"Reserved filename {trimmed!r} rejected.",
            user_message="Filename uses a reserved operating-system device name.",
        )

    sanitized = _SAFE_CHAR_RE.sub("_", trimmed).strip(".")
    if not sanitized:
        raise ValidationError(
            "Filename has no usable characters after sanitization.",
            user_message="Filename must contain alphanumeric characters.",
        )
    return trimmed, sanitized


def validate_byte_size(byte_size: int, max_bytes: int) -> None:
    """Reject empty inputs and inputs exceeding the configured byte ceiling."""
    if byte_size <= 0:
        raise ValidationError(
            "Empty input is not permitted.",
            user_message="Input file is empty (0 bytes) and cannot be processed.",
        )
    if byte_size > max_bytes:
        limit_mib = max_bytes / (1024 * 1024)
        raise SecurityLimitError(
            f"Input size {byte_size} exceeds maximum {max_bytes} bytes.",
            user_message=f"Input exceeds the maximum allowed size of {limit_mib:.1f} MiB.",
        )


def validate_upload_bytes(data: bytes, max_bytes: int) -> None:
    """Validate an in-memory upload buffer against empty and oversized bounds."""
    validate_byte_size(len(data), max_bytes)


def ensure_within_directory(base_dir: Path, target_path: Path) -> Path:
    """Verify target_path resolves strictly inside base_dir."""
    resolved_base = base_dir.resolve()
    resolved_target = target_path.resolve()
    if not resolved_target.is_relative_to(resolved_base):
        raise SecurityLimitError(
            "Resolved path escapes designated storage boundary.",
            user_message="Access denied: resolved path leaves the authorized storage directory.",
        )
    return resolved_target


@contextmanager
def restricted_temp_file(directory: Path, *, suffix: str = ".tmp") -> Iterator[tuple[int, Path]]:
    """Create a restrictive temporary file and guarantee deletion on exit."""
    directory.mkdir(parents=True, exist_ok=True)
    fd, raw_path = tempfile.mkstemp(prefix="forensight_", suffix=suffix, dir=str(directory))
    temp_path = Path(raw_path)
    try:
        with contextlib.suppress(OSError):
            os.chmod(temp_path, 0o600)
        yield fd, temp_path
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
        if temp_path.exists():
            with contextlib.suppress(OSError):
                os.chmod(temp_path, 0o600)
            with contextlib.suppress(OSError):
                temp_path.unlink(missing_ok=True)


def redact_path_for_ui(message: str) -> str:
    """Redact local filesystem paths before rendering errors in the UI."""
    return _ABS_PATH_RE.sub("<restricted-path>", message)


class OperationRateLimiter:
    """Thread-safe sliding-window cooldown limiter for expensive operations."""

    def __init__(self, *, window_seconds: float, max_calls: int) -> None:
        self._window_seconds = window_seconds
        self._max_calls = max_calls
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(self, key: str) -> None:
        """Record an invocation or raise RateLimitError if the window budget is exceeded."""
        now = time.monotonic()
        with self._lock:
            bucket = self._events[key]
            cutoff = now - self._window_seconds
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_calls:
                retry_after = max(0.1, self._window_seconds - (now - bucket[0]))
                raise RateLimitError(
                    f"Rate limit exceeded for {key}; retry in {retry_after:.1f}s.",
                    user_message=(
                        f"Operation cooldown active for '{key}'. "
                        f"Wait {retry_after:.1f} seconds before retrying."
                    ),
                )
            bucket.append(now)
