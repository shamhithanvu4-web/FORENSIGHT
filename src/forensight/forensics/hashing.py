"""Chunked cryptographic & legacy hashing, constant-time compare, identification, and manifests."""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import re
import time
from pathlib import Path
from typing import BinaryIO

from forensight.domain.exceptions import ValidationError
from forensight.domain.models import (
    DictionaryMatchResult,
    HashCandidate,
    HashDigestSet,
    HashIdentification,
    HashManifestEntry,
)

CHUNK_SIZE = 1024 * 1024  # 1 MiB chunked reads for high throughput + bounded memory
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

# Curated benign & CTF reference dictionary for controlled lookup demonstrations only.
# Never performs arbitrary brute-force cracking.
CURATED_REFERENCE_WORDS: tuple[str, ...] = (
    "forensight",
    "evidence",
    "integrity",
    "flag{forensight_hash_check}",
    "flag{ctf_demo_token}",
    "hello",
    "world",
    "admin",
    "password",
    "123456",
    "letmein",
    "qwerty",
    "secret",
    "incident_response",
    "chain_of_custody",
    "sha256",
    "cybersecurity",
    "blue_team",
    "digital_forensics",
    "artifact",
)

HASH_VS_ENCRYPTION_NOTES: tuple[tuple[str, str], ...] = (
    (
        "Purpose",
        (
            "Hashing produces a fixed-length digest to verify integrity or index data; "
            "encryption transforms data with a key so authorized parties can decrypt it back."
        ),
    ),
    (
        "Reversibility",
        (
            "Cryptographic hash functions are one-way by design and cannot be universally "
            "reversed. Encryption is reversible with the proper decryption key."
        ),
    ),
    (
        "Collisions & Ambiguity",
        (
            "MD5 (128-bit) and SHA-1 (160-bit) are deprecated for collision resistance; "
            "distinct algorithms (e.g. MD5 vs NTLM vs MD4) share 32-hex output length."
        ),
    ),
    (
        "Forensic Interpretation",
        (
            "A matching SHA-256 digest supports bit-level identity between two byte sequences, "
            "not authorship, ownership, or legal provenance on its own."
        ),
    ),
)


def hash_bytes(data: bytes) -> HashDigestSet:
    """Compute MD5, SHA-1, and SHA-256 in a single pass over bytes."""
    start = time.perf_counter()
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()

    view = memoryview(data)
    for offset in range(0, len(view), CHUNK_SIZE):
        chunk = view[offset : offset + CHUNK_SIZE]
        md5.update(chunk)
        sha1.update(chunk)
        sha256.update(chunk)

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return HashDigestSet(
        md5=md5.hexdigest(),
        sha1=sha1.hexdigest(),
        sha256=sha256.hexdigest(),
        byte_size=len(data),
        elapsed_ms=elapsed_ms,
    )


def hash_stream(stream: BinaryIO) -> HashDigestSet:
    """Compute MD5, SHA-1, and SHA-256 in a single chunked pass over a binary stream."""
    start = time.perf_counter()
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    total = 0

    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        md5.update(chunk)
        sha1.update(chunk)
        sha256.update(chunk)

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return HashDigestSet(
        md5=md5.hexdigest(),
        sha1=sha1.hexdigest(),
        sha256=sha256.hexdigest(),
        byte_size=total,
        elapsed_ms=elapsed_ms,
    )


def hash_file_sha256(path: Path) -> str:
    """Stream-compute SHA-256 of a file without reading it whole into memory."""
    sha256 = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            sha256.update(chunk)
    return sha256.hexdigest()


def hash_text(text: str, *, encoding: str = "utf-8") -> HashDigestSet:
    """Hash UTF-8 text into MD5, SHA-1, and SHA-256 digests."""
    return hash_bytes(text.encode(encoding))


def constant_time_compare_digests(digest_a: str, digest_b: str) -> bool:
    """Compare two hex digests in constant time after whitespace/case normalization."""
    norm_a = digest_a.strip().lower()
    norm_b = digest_b.strip().lower()
    if not norm_a or not norm_b:
        raise ValidationError(
            "Both digests must be non-empty for comparison.",
            user_message="Provide both digests before comparing.",
        )
    if not _HEX_RE.match(norm_a) or not _HEX_RE.match(norm_b):
        raise ValidationError(
            "Digests must contain valid hexadecimal characters only.",
            user_message="Digests must be valid hexadecimal strings.",
        )
    return hmac.compare_digest(norm_a.encode("ascii"), norm_b.encode("ascii"))


def identify_hash_format(raw_hash: str) -> HashIdentification:
    """Identify likely hash formats by length and character set, highlighting ambiguity."""
    cleaned = raw_hash.strip()
    if not cleaned:
        raise ValidationError(
            "Hash string cannot be empty.",
            user_message="Enter a hash value to inspect.",
        )

    lowered = cleaned.lower()
    is_hex = bool(_HEX_RE.match(lowered))
    length = len(cleaned)
    candidates: list[HashCandidate] = []

    if is_hex:
        if length == 32:
            candidates.extend(
                [
                    HashCandidate(
                        "MD5", "High (format match)", "128-bit digest; legacy/checksums."
                    ),
                    HashCandidate(
                        "NTLM", "Ambiguous (32 hex)", "Windows NT hash shares 32-hex shape."
                    ),
                    HashCandidate("MD4", "Ambiguous (32 hex)", "Obsolete 128-bit digest."),
                ]
            )
        elif length == 40:
            candidates.extend(
                [
                    HashCandidate("SHA-1", "High (format match)", "160-bit legacy digest."),
                    HashCandidate("RIPEMD-160", "Ambiguous (40 hex)", "Shares 160-bit hex length."),
                ]
            )
        elif length == 56:
            candidates.append(
                HashCandidate("SHA-224 / SHA3-224", "Ambiguous (56 hex)", "224-bit digest family.")
            )
        elif length == 64:
            candidates.extend(
                [
                    HashCandidate("SHA-256", "High (format match)", "Standard 256-bit digest."),
                    HashCandidate("SHA3-256", "Ambiguous (64 hex)", "Keccak-based 256-bit digest."),
                    HashCandidate(
                        "BLAKE2s-256", "Ambiguous (64 hex)", "256-bit keyed/unkeyed hash."
                    ),
                ]
            )
        elif length == 96:
            candidates.append(
                HashCandidate("SHA-384 / SHA3-384", "Ambiguous (96 hex)", "384-bit digest family.")
            )
        elif length == 128:
            candidates.extend(
                [
                    HashCandidate("SHA-512", "High (format match)", "512-bit digest."),
                    HashCandidate(
                        "SHA3-512 / BLAKE2b-512", "Ambiguous (128 hex)", "512-bit family."
                    ),
                ]
            )
        elif length == 8:
            candidates.append(
                HashCandidate(
                    "CRC32 / Adler32", "Low (8 hex)", "Non-cryptographic 32-bit checksum."
                )
            )
    elif cleaned.startswith(("$2a$", "$2b$", "$2y$")) and len(cleaned) == 60:
        candidates.append(
            HashCandidate("bcrypt", "High (modular prefix)", "Adaptive salted password hash.")
        )
    elif cleaned.startswith("$argon2"):
        candidates.append(HashCandidate("Argon2", "High (PHC prefix)", "Memory-hard password KDF."))
    elif cleaned.startswith("scrypt$"):
        candidates.append(
            HashCandidate("scrypt (FORENSIGHT)", "High (prefix match)", "Salted scrypt KDF string.")
        )

    if not candidates:
        candidates.append(
            HashCandidate(
                "Unknown / Non-standard",
                "Low",
                "Length or encoding does not match standard hex digest or PHC formats.",
            )
        )

    return HashIdentification(
        normalized_input=lowered if is_hex else cleaned,
        length=length,
        is_hex=is_hex,
        candidates=tuple(candidates),
        disclaimer=(
            "Format identification inspects length and prefix structure only. "
            "Multiple algorithms produce identical hex lengths; formats cannot be uniquely proven."
        ),
    )


def controlled_dictionary_lookup(
    target_hash: str,
    *,
    custom_words: tuple[str, ...] | None = None,
) -> DictionaryMatchResult:
    """Compare a digest against a small curated reference wordlist (no brute-force cracking)."""
    norm = target_hash.strip().lower()
    if not norm or not _HEX_RE.match(norm) or len(norm) not in {32, 40, 64}:
        raise ValidationError(
            "Controlled lookup supports 32-hex (MD5), 40-hex (SHA-1), or 64-hex (SHA-256).",
            user_message="Enter a valid MD5 (32 hex), SHA-1 (40 hex), or SHA-256 (64 hex) digest.",
        )

    wordlist = custom_words if custom_words is not None else CURATED_REFERENCE_WORDS
    # Cap custom wordlist size to prevent abuse as a cracking engine.
    bounded_words = wordlist[:200]
    for word in bounded_words:
        encoded = word.encode("utf-8")
        if len(norm) == 32:
            candidate = hashlib.md5(encoded).hexdigest()
            algo = "MD5"
        elif len(norm) == 40:
            candidate = hashlib.sha1(encoded).hexdigest()
            algo = "SHA-1"
        else:
            candidate = hashlib.sha256(encoded).hexdigest()
            algo = "SHA-256"
        if hmac.compare_digest(candidate.encode("ascii"), norm.encode("ascii")):
            return DictionaryMatchResult(
                matched=True,
                algorithm=algo,
                plaintext=word,
                entries_checked=len(bounded_words),
                note="Matched against curated benign/CTF reference dictionary.",
            )

    return DictionaryMatchResult(
        matched=False,
        algorithm=None,
        plaintext=None,
        entries_checked=len(bounded_words),
        note=(
            "No match in the curated reference dictionary. "
            "Hashes are one-way and cannot be universally reversed."
        ),
    )


def export_manifest_json(entries: list[HashManifestEntry]) -> str:
    """Serialize hash manifest entries as deterministic JSON."""
    payload = [
        {
            "filename": e.filename,
            "byte_size": e.byte_size,
            "md5": e.md5,
            "sha1": e.sha1,
            "sha256": e.sha256,
        }
        for e in entries
    ]
    return json.dumps({"schema": "forensight-hash-manifest-v1", "entries": payload}, indent=2)


def export_manifest_csv(entries: list[HashManifestEntry]) -> str:
    """Serialize hash manifest entries as CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["filename", "byte_size", "md5", "sha1", "sha256"])
    for e in entries:
        writer.writerow([e.filename, e.byte_size, e.md5, e.sha1, e.sha256])
    return buf.getvalue()


def import_manifest(raw_text: str) -> list[HashManifestEntry]:
    """Parse a JSON or CSV hash manifest with strict schema validation."""
    text = raw_text.strip()
    if not text:
        raise ValidationError("Manifest content is empty.", user_message="Manifest is empty.")

    entries: list[HashManifestEntry] = []
    if text.startswith(("{", "[")):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValidationError(
                f"Invalid JSON manifest: {exc}",
                user_message="Manifest JSON could not be parsed.",
            ) from exc
        rows = data.get("entries") if isinstance(data, dict) else data
        if not isinstance(rows, list):
            raise ValidationError(
                "JSON manifest must contain a list of entries.",
                user_message="JSON manifest must contain an 'entries' list.",
            )
        for row in rows:
            if not isinstance(row, dict):
                raise ValidationError(
                    "Invalid manifest entry object.",
                    user_message="Each manifest entry must be an object.",
                )
            entries.append(_validate_manifest_row(row))
        return entries

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames or not {"filename", "sha256"}.issubset(set(reader.fieldnames)):
        raise ValidationError(
            "CSV manifest requires at least 'filename' and 'sha256' columns.",
            user_message="CSV manifest must include 'filename' and 'sha256' headers.",
        )
    for row in reader:
        entries.append(_validate_manifest_row(row))
    if not entries:
        raise ValidationError("CSV manifest has no rows.", user_message="CSV manifest has no rows.")
    return entries


def _validate_manifest_row(row: dict[str, object]) -> HashManifestEntry:
    filename = str(row.get("filename", "")).strip()
    sha256 = str(row.get("sha256", "")).strip().lower()
    md5 = str(row.get("md5", "")).strip().lower()
    sha1 = str(row.get("sha1", "")).strip().lower()
    raw_size = row.get("byte_size", 0)
    try:
        byte_size = (
            int(raw_size)
            if isinstance(raw_size, int)
            else (int(str(raw_size)) if raw_size not in ("", None) else 0)
        )
    except (TypeError, ValueError) as exc:
        raise ValidationError(
            "Invalid byte_size in manifest.",
            user_message="Manifest contains a non-integer byte_size.",
        ) from exc

    if not filename or len(sha256) != 64 or not _HEX_RE.match(sha256):
        raise ValidationError(
            "Manifest row requires valid filename and 64-hex SHA-256.",
            user_message="Each manifest row must have a filename and a 64-hex SHA-256 digest.",
        )
    return HashManifestEntry(
        filename=filename,
        byte_size=max(0, byte_size),
        md5=md5,
        sha1=sha1,
        sha256=sha256,
    )
