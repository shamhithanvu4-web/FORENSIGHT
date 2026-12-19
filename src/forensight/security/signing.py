"""Ed25519 manifest signing, key management, and standalone signature verification."""

from __future__ import annotations

import base64
import contextlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from forensight.domain.exceptions import SignatureError
from forensight.domain.models import ReportManifest, TimestampSource
from forensight.security.validation import restricted_temp_file

MANIFEST_VERSION = "2.0"


def canonical_manifest_payload(
    *,
    manifest_version: str,
    case_id: str,
    generated_at_utc: str,
    timestamp_source: TimestampSource,
    report_sha256: str,
    event_chain_head: str,
    event_count: int,
    evidence_count: int,
    public_key_b64: str,
) -> bytes:
    """Serialize manifest attributes deterministically for Ed25519 signing."""
    payload = {
        "manifest_version": manifest_version,
        "case_id": case_id,
        "generated_at_utc": generated_at_utc,
        "timestamp_source": str(timestamp_source),
        "report_sha256": report_sha256,
        "event_chain_head": event_chain_head,
        "event_count": event_count,
        "evidence_count": evidence_count,
        "public_key_b64": public_key_b64,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _decode_private_key(raw_b64: str) -> Ed25519PrivateKey:
    try:
        raw_bytes = base64.b64decode(raw_b64.encode("ascii"), validate=True)
        if len(raw_bytes) == 32:
            return Ed25519PrivateKey.from_private_bytes(raw_bytes)
        loaded = serialization.load_pem_private_key(raw_bytes, password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise SignatureError(
                "Configured signing key is not an Ed25519 private key.",
                user_message="Signing key configuration is invalid (Ed25519 required).",
            )
        return loaded
    except SignatureError:
        raise
    except Exception as exc:
        raise SignatureError(
            f"Failed to parse Ed25519 private key: {exc}",
            user_message="Configured Ed25519 signing key could not be loaded.",
        ) from exc


def load_or_create_signing_key(
    *,
    keys_dir: Path,
    env_private_key_b64: str | None = None,
) -> Ed25519PrivateKey:
    """Load Ed25519 signing key from environment or restricted local key storage."""
    if env_private_key_b64:
        return _decode_private_key(env_private_key_b64.strip())

    keys_dir.mkdir(parents=True, exist_ok=True)
    key_path = keys_dir / "ed25519_private.pem"
    if key_path.exists():
        try:
            loaded = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        except Exception as exc:
            raise SignatureError(
                f"Corrupted local Ed25519 key file: {exc}",
                user_message="Local Ed25519 signing key file could not be read.",
            ) from exc
        if not isinstance(loaded, Ed25519PrivateKey):
            raise SignatureError(
                "Local key file is not an Ed25519 private key.",
                user_message="Local signing key is not a valid Ed25519 key.",
            )
        return loaded

    private_key = Ed25519PrivateKey.generate()
    pem_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with restricted_temp_file(keys_dir, suffix=".pem.tmp") as (fd, temp_path):
        os.write(fd, pem_bytes)
        os.fsync(fd)
        os.close(fd)
        os.replace(temp_path, key_path)
    with contextlib.suppress(OSError):
        os.chmod(key_path, 0o600)
    return private_key


def public_key_to_b64(public_key: Ed25519PublicKey) -> str:
    """Encode raw 32-byte Ed25519 public key as standard base64."""
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def sign_report_manifest(
    *,
    case_id: str,
    report_sha256: str,
    event_chain_head: str,
    event_count: int,
    evidence_count: int,
    private_key: Ed25519PrivateKey,
    generated_at_utc: str | None = None,
) -> ReportManifest:
    """Create and sign a ReportManifest binding report digest and audit chain head."""
    timestamp = generated_at_utc or datetime.now(UTC).isoformat()
    pub_b64 = public_key_to_b64(private_key.public_key())
    payload = canonical_manifest_payload(
        manifest_version=MANIFEST_VERSION,
        case_id=case_id,
        generated_at_utc=timestamp,
        timestamp_source=TimestampSource.APPLICATION_CLOCK,
        report_sha256=report_sha256,
        event_chain_head=event_chain_head,
        event_count=event_count,
        evidence_count=evidence_count,
        public_key_b64=pub_b64,
    )
    signature_b64 = base64.b64encode(private_key.sign(payload)).decode("ascii")
    return ReportManifest(
        manifest_version=MANIFEST_VERSION,
        case_id=case_id,
        generated_at_utc=timestamp,
        timestamp_source=TimestampSource.APPLICATION_CLOCK,
        report_sha256=report_sha256,
        event_chain_head=event_chain_head,
        event_count=event_count,
        evidence_count=evidence_count,
        public_key_b64=pub_b64,
        signature_b64=signature_b64,
    )


def verify_report_manifest_signature(manifest: ReportManifest) -> bool:
    """Verify the Ed25519 signature of a ReportManifest using its embedded public key."""
    try:
        pub_bytes = base64.b64decode(manifest.public_key_b64.encode("ascii"), validate=True)
        sig_bytes = base64.b64decode(manifest.signature_b64.encode("ascii"), validate=True)
        public_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        payload = canonical_manifest_payload(
            manifest_version=manifest.manifest_version,
            case_id=manifest.case_id,
            generated_at_utc=manifest.generated_at_utc,
            timestamp_source=manifest.timestamp_source,
            report_sha256=manifest.report_sha256,
            event_chain_head=manifest.event_chain_head,
            event_count=manifest.event_count,
            evidence_count=manifest.evidence_count,
            public_key_b64=manifest.public_key_b64,
        )
        public_key.verify(sig_bytes, payload)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True
