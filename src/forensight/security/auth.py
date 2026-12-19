"""Examiner authentication using scrypt password hashing and constant-time comparison."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from pathlib import Path

from forensight.domain.exceptions import AuthenticationError, ValidationError

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


def hash_password(password: str) -> str:
    """Hash a password using scrypt with a fresh 128-bit random salt."""
    if not password or len(password) < 8:
        raise ValidationError(
            "Password must be at least 8 characters.",
            user_message="Password must be at least 8 characters long.",
        )
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(derived).decode("ascii")
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt digest string."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.strip().split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n_val = int(parts[1])
        r_val = int(parts[2])
        p_val = int(parts[3])
        salt = base64.b64decode(parts[4].encode("ascii"), validate=True)
        expected = base64.b64decode(parts[5].encode("ascii"), validate=True)
    except (ValueError, TypeError):
        return False

    if n_val <= 1 or r_val <= 0 or p_val <= 0 or len(salt) < 8 or len(expected) == 0:
        return False

    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n_val,
        r=r_val,
        p=p_val,
        dklen=len(expected),
    )
    return hmac.compare_digest(derived, expected)


def load_auth_hash_from_file(auth_file: Path) -> str | None:
    """Load an examiner scrypt hash from a local restricted file if present."""
    if not auth_file.exists():
        return None
    content = auth_file.read_text(encoding="utf-8").strip()
    return content or None


class ExaminerAuthenticator:
    """Optional local examiner login verifier."""

    def __init__(self, *, enabled: bool, username: str, password_hash: str | None) -> None:
        self._enabled = enabled
        self._username = username
        self._password_hash = password_hash

    @property
    def enabled(self) -> bool:
        return self._enabled

    def authenticate(self, username: str, password: str) -> str:
        """Verify credentials and return the authenticated examiner identifier."""
        if not self._enabled:
            return username.strip() or self._username

        if not self._password_hash:
            raise AuthenticationError(
                "Authentication is enabled but no password hash is configured.",
                user_message=(
                    "Authentication is enabled, but no FORENSIGHT_AUTH_HASH is configured."
                ),
            )
        user_match = hmac.compare_digest(
            username.strip().encode("utf-8"), self._username.encode("utf-8")
        )
        pass_match = verify_password(password, self._password_hash)
        if not (user_match and pass_match):
            raise AuthenticationError(
                "Invalid examiner credentials.",
                user_message="Invalid examiner username or password.",
            )
        return self._username
