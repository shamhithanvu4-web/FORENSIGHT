"""Atomic, read-only, hash-verified local evidence store."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import stat
from pathlib import Path
from typing import BinaryIO

from forensight.domain.exceptions import (
    EvidenceIntegrityError,
    EvidenceNotFoundError,
    ValidationError,
)
from forensight.forensics.hashing import CHUNK_SIZE, hash_file_sha256
from forensight.security.validation import (
    ensure_within_directory,
    restricted_temp_file,
    validate_byte_size,
)


class EvidenceStore:
    """Manages immutable evidence artifacts on local disk."""

    def __init__(self, evidence_dir: Path, *, max_upload_bytes: int) -> None:
        self._evidence_dir = evidence_dir.resolve()
        self._evidence_dir.mkdir(parents=True, exist_ok=True)
        self._max_upload_bytes = max_upload_bytes

    @property
    def evidence_dir(self) -> Path:
        return self._evidence_dir

    def ingest_bytes(self, evidence_id: str, data: bytes) -> tuple[str, str, int]:
        """Atomically persist evidence bytes via temp+fsync+replace and post-move re-hash."""
        validate_byte_size(len(data), self._max_upload_bytes)
        storage_filename = self._storage_filename(evidence_id)
        target_path = ensure_within_directory(
            self._evidence_dir, self._evidence_dir / storage_filename
        )
        if target_path.exists():
            raise ValidationError(
                f"Evidence file for {evidence_id} already exists.",
                user_message="Evidence identifier collision detected; retry registration.",
            )

        expected_sha256 = hashlib.sha256(data).hexdigest()
        with restricted_temp_file(self._evidence_dir, suffix=".ingest.tmp") as (fd, temp_path):
            view = memoryview(data)
            for offset in range(0, len(view), CHUNK_SIZE):
                chunk = view[offset : offset + CHUNK_SIZE]
                written = 0
                while written < len(chunk):
                    written += os.write(fd, chunk[written:])
            os.fsync(fd)
            os.close(fd)
            os.replace(temp_path, target_path)

        return self._finalize_stored_file(
            target_path=target_path,
            storage_filename=storage_filename,
            expected_sha256=expected_sha256,
            byte_size=len(data),
        )

    def ingest_stream(self, evidence_id: str, stream: BinaryIO) -> tuple[str, str, int]:
        """Atomically persist a binary stream with size guard, fsync, and post-move re-hash."""
        storage_filename = self._storage_filename(evidence_id)
        target_path = ensure_within_directory(
            self._evidence_dir, self._evidence_dir / storage_filename
        )
        if target_path.exists():
            raise ValidationError(
                f"Evidence file for {evidence_id} already exists.",
                user_message="Evidence identifier collision detected; retry registration.",
            )

        sha256 = hashlib.sha256()
        total_bytes = 0
        with restricted_temp_file(self._evidence_dir, suffix=".ingest.tmp") as (fd, temp_path):
            while True:
                chunk = stream.read(CHUNK_SIZE)
                if not chunk:
                    break
                total_bytes += len(chunk)
                validate_byte_size(total_bytes, self._max_upload_bytes)
                sha256.update(chunk)
                written = 0
                while written < len(chunk):
                    written += os.write(fd, chunk[written:])
            validate_byte_size(total_bytes, self._max_upload_bytes)
            os.fsync(fd)
            os.close(fd)
            os.replace(temp_path, target_path)

        return self._finalize_stored_file(
            target_path=target_path,
            storage_filename=storage_filename,
            expected_sha256=sha256.hexdigest(),
            byte_size=total_bytes,
        )

    def _finalize_stored_file(
        self,
        *,
        target_path: Path,
        storage_filename: str,
        expected_sha256: str,
        byte_size: int,
    ) -> tuple[str, str, int]:
        self._apply_readonly_permissions(target_path)
        actual_sha256 = hash_file_sha256(target_path)
        if not hmac.compare_digest(actual_sha256, expected_sha256):
            self._remove_corrupted_file(target_path)
            raise EvidenceIntegrityError(
                f"Post-move SHA-256 mismatch for {storage_filename}.",
                user_message=(
                    "Evidence registration aborted: stored file digest did not match "
                    "the ingested stream."
                ),
            )
        return storage_filename, actual_sha256, byte_size

    def resolve_evidence_path(self, storage_filename: str) -> Path:
        """Resolve an evidence storage filename safely and confirm it exists."""
        if not storage_filename or "/" in storage_filename or "\\" in storage_filename:
            raise ValidationError(
                "Invalid evidence storage filename.",
                user_message="Invalid evidence reference.",
            )
        path = ensure_within_directory(self._evidence_dir, self._evidence_dir / storage_filename)
        if not path.is_file():
            raise EvidenceNotFoundError(
                f"Evidence file {storage_filename!r} is missing from store.",
                user_message="Stored evidence file is missing from the evidence repository.",
            )
        return path

    def compute_stored_sha256(self, storage_filename: str) -> str:
        """Recompute SHA-256 directly from the stored evidence file."""
        path = self.resolve_evidence_path(storage_filename)
        return hash_file_sha256(path)

    def read_evidence_bytes(self, storage_filename: str) -> bytes:
        """Read stored evidence bytes strictly in read-only mode."""
        path = self.resolve_evidence_path(storage_filename)
        with path.open("rb") as handle:
            return handle.read()

    @staticmethod
    def _storage_filename(evidence_id: str) -> str:
        cleaned = "".join(ch for ch in evidence_id if ch.isalnum() or ch in {"-", "_"})
        if not cleaned:
            raise ValidationError("Invalid evidence ID.", user_message="Invalid evidence ID.")
        return f"{cleaned}.bin"

    @staticmethod
    def _apply_readonly_permissions(path: Path) -> None:
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

    @staticmethod
    def _remove_corrupted_file(path: Path) -> None:
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
            path.unlink(missing_ok=True)
