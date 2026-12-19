"""Runtime configuration and dependency-injection settings for FORENSIGHT."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from forensight.domain.exceptions import SecurityLimitError

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_MAX_UPLOAD_BYTES: int = 25 * 1024 * 1024  # 25 MiB
DEFAULT_MAX_IMAGE_PIXELS: int = 40_000_000  # 40 MP decompression-bomb ceiling
DEFAULT_ZIP_MAX_MEMBERS: int = 256
DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES: int = 50 * 1024 * 1024  # 50 MiB
DEFAULT_ZIP_MAX_RATIO: float = 50.0
DEFAULT_STRINGS_MAX_SECONDS: float = 1.75
DEFAULT_STRINGS_MAX_RESULTS: int = 5000


@dataclass(frozen=True, slots=True)
class ForensightConfig:
    """Immutable configuration injected into services and persistence layers."""

    base_dir: Path
    db_path: Path
    evidence_dir: Path
    keys_dir: Path
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS
    zip_max_members: int = DEFAULT_ZIP_MAX_MEMBERS
    zip_max_uncompressed_bytes: int = DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES
    zip_max_ratio: float = DEFAULT_ZIP_MAX_RATIO
    strings_max_seconds: float = DEFAULT_STRINGS_MAX_SECONDS
    strings_max_results: int = DEFAULT_STRINGS_MAX_RESULTS
    rate_limit_window_seconds: float = 5.0
    rate_limit_max_calls: int = 20
    allow_non_loopback: bool = False
    auth_enabled: bool = False
    auth_username: str = "examiner"
    auth_password_hash: str | None = None
    signing_private_key_b64: str | None = None

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> ForensightConfig:
        """Build configuration from environment variables without storing secrets in code."""
        root = (
            base_dir
            if base_dir is not None
            else Path(os.environ.get("FORENSIGHT_HOME", Path.cwd() / "data"))
        ).resolve()

        db_path = Path(os.environ.get("FORENSIGHT_DB_PATH", root / "forensight.db")).resolve()
        evidence_dir = Path(
            os.environ.get("FORENSIGHT_EVIDENCE_DIR", root / "evidence_store")
        ).resolve()
        keys_dir = Path(os.environ.get("FORENSIGHT_KEYS_DIR", root / ".keys")).resolve()

        allow_non_loopback = os.environ.get("FORENSIGHT_ALLOW_NON_LOOPBACK", "").strip() == "1"
        auth_hash = os.environ.get("FORENSIGHT_AUTH_HASH") or None
        auth_enabled = (
            os.environ.get("FORENSIGHT_AUTH_ENABLED", "").strip() == "1" or auth_hash is not None
        )
        auth_username = os.environ.get("FORENSIGHT_AUTH_USER", "examiner").strip() or "examiner"
        signing_key_b64 = os.environ.get("FORENSIGHT_SIGNING_PRIVATE_KEY_B64") or None

        return cls(
            base_dir=root,
            db_path=db_path,
            evidence_dir=evidence_dir,
            keys_dir=keys_dir,
            allow_non_loopback=allow_non_loopback,
            auth_enabled=auth_enabled,
            auth_username=auth_username,
            auth_password_hash=auth_hash,
            signing_private_key_b64=signing_key_b64,
        )


def resolve_bind_host(requested_host: str | None, *, allow_non_loopback: bool) -> str:
    """Enforce loopback binding unless an explicit override flag is enabled."""
    host = (requested_host or "127.0.0.1").strip()
    if host not in LOOPBACK_HOSTS and not allow_non_loopback:
        raise SecurityLimitError(
            f"Refusing non-loopback bind host {host!r} without FORENSIGHT_ALLOW_NON_LOOPBACK=1",
            user_message=(
                "Non-loopback binding is disabled by default. "
                "Set FORENSIGHT_ALLOW_NON_LOOPBACK=1 explicitly to bind outside 127.0.0.1."
            ),
        )
    return host
