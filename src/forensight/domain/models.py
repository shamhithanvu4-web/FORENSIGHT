"""Pure domain models for FORENSIGHT."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Generic, TypeVar

T = TypeVar("T")


class EvidenceState(StrEnum):
    """Consistent lifecycle state model for registered evidence items."""

    REGISTERED = "registered"
    EXAMINED = "examined"
    VERIFIED = "verified"
    MODIFIED = "modified"
    MISSING = "missing"
    FAILED = "failed"


class TimestampSource(StrEnum):
    """Provenance of a recorded timestamp."""

    FILESYSTEM = "filesystem"
    APPLICATION_CLOCK = "application_clock"
    EXTERNAL = "external"


@dataclass(frozen=True, slots=True)
class TimestampRecord:
    """Timestamp paired with explicit provenance and reliability note."""

    value_utc: str
    source: TimestampSource
    note: str


@dataclass(frozen=True, slots=True)
class CaseRecord:
    """Forensic investigation case metadata."""

    case_id: str
    title: str
    examiner: str
    scope: str
    description: str
    created_at_utc: str
    timestamp_source: TimestampSource = TimestampSource.APPLICATION_CLOCK


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    """Registered evidence item backed by an immutable store object."""

    evidence_id: str
    case_id: str
    original_filename: str
    storage_filename: str
    byte_size: int
    sha256: str
    examiner: str
    description: str
    state: EvidenceState
    registered_at_utc: str
    timestamp_source: TimestampSource = TimestampSource.APPLICATION_CLOCK
    last_verified_at_utc: str | None = None


@dataclass(frozen=True, slots=True)
class AuditEventRecord:
    """Append-only, SHA-256 hash-chained activity record."""

    seq_id: int
    event_id: str
    case_id: str
    evidence_id: str | None
    actor: str
    action: str
    detail: str
    timestamp_utc: str
    timestamp_source: TimestampSource
    prev_hash: str
    event_hash: str


@dataclass(frozen=True, slots=True)
class ChainVerificationResult:
    """Outcome of reconstructing and verifying an audit hash chain."""

    valid: bool
    event_count: int
    head_hash: str
    broken_seq_id: int | None = None
    reason: str = "Audit log hash chain verified."


@dataclass(frozen=True, slots=True)
class EvidenceVerificationOutcome:
    """Outcome of explicit evidence integrity re-verification."""

    evidence_id: str
    expected_sha256: str
    actual_sha256: str | None
    state: EvidenceState
    verified_at_utc: str
    detail: str


@dataclass(frozen=True, slots=True)
class ReportManifest:
    """Signed manifest binding a Markdown report and case audit chain head."""

    manifest_version: str
    case_id: str
    generated_at_utc: str
    timestamp_source: TimestampSource
    report_sha256: str
    event_chain_head: str
    event_count: int
    evidence_count: int
    public_key_b64: str
    signature_b64: str


@dataclass(frozen=True, slots=True)
class CaseExportBundle:
    """Portable case export containing metadata, hashes, audit log, report, and signature."""

    case: CaseRecord
    evidence: list[EvidenceRecord]
    audit_events: list[AuditEventRecord]
    report_markdown: str
    manifest: ReportManifest


@dataclass(frozen=True, slots=True)
class BundleVerificationResult:
    """Result from standalone verification of a case export bundle."""

    valid: bool
    signature_valid: bool
    report_digest_valid: bool
    chain_valid: bool
    chain_head_matches: bool
    errors: tuple[str, ...] = ()
    summary: str = ""


@dataclass(frozen=True, slots=True)
class RecoveryIssue:
    """Detected mismatch between SQLite records and the evidence store directory."""

    kind: str
    evidence_id: str | None
    storage_filename: str
    guidance: str


@dataclass(frozen=True, slots=True)
class RecoveryReport:
    """Summary of store-vs-database consistency diagnostics."""

    healthy: bool
    issues: tuple[RecoveryIssue, ...]


@dataclass(frozen=True, slots=True)
class HashDigestSet:
    """Cryptographic and legacy digests computed from a single input."""

    md5: str
    sha1: str
    sha256: str
    byte_size: int
    elapsed_ms: float


@dataclass(frozen=True, slots=True)
class HashCandidate:
    """Potential hash algorithm match with explicit ambiguity notes."""

    algorithm: str
    confidence: str
    note: str


@dataclass(frozen=True, slots=True)
class HashIdentification:
    """Result of format-based hash identification."""

    normalized_input: str
    length: int
    is_hex: bool
    candidates: tuple[HashCandidate, ...]
    disclaimer: str


@dataclass(frozen=True, slots=True)
class DictionaryMatchResult:
    """Outcome of controlled dictionary lookup against a curated benign/CTF wordlist."""

    matched: bool
    algorithm: str | None
    plaintext: str | None
    entries_checked: int
    note: str


@dataclass(frozen=True, slots=True)
class HashManifestEntry:
    """Single row in an imported/exported hash manifest."""

    filename: str
    byte_size: int
    md5: str
    sha1: str
    sha256: str


@dataclass(frozen=True, slots=True)
class IndicatorFinding:
    """Heuristic indicator separated clearly from observed facts."""

    code: str
    severity: str
    title: str
    observed_evidence: str
    explanation: str


@dataclass(frozen=True, slots=True)
class StringExtractionResult:
    """Bounded ASCII and UTF-16LE string extraction result."""

    ascii_strings: tuple[str, ...]
    utf16le_strings: tuple[str, ...]
    total_found: int
    truncated: bool
    elapsed_ms: float
    min_length: int


@dataclass(frozen=True, slots=True)
class MetadataReport:
    """Observed metadata and heuristic findings for an inspected file."""

    filename: str
    extension: str
    byte_size: int
    sha256: str
    detected_type: str
    detected_mime: str
    extension_matches_type: bool
    magic_hex_preview: str
    timestamps: tuple[TimestampRecord, ...]
    image_info: dict[str, str] = field(default_factory=dict)
    exif_data: dict[str, str] = field(default_factory=dict)
    ooxml_properties: dict[str, str] = field(default_factory=dict)
    pdf_info: dict[str, str] = field(default_factory=dict)
    indicators: tuple[IndicatorFinding, ...] = ()
    parser_notes: tuple[str, ...] = ()
    forensic_disclaimer: str = (
        "Observed file metadata, hashes, and timestamps are technical artifacts only; "
        "they do not independently prove authorship, ownership, or intent."
    )
    elapsed_ms: float = 0.0


@dataclass(frozen=True, slots=True)
class CtfTransformResult:
    """Validated encoding/decoding transformation result."""

    operation: str
    output_text: str
    detail: str


@dataclass(frozen=True, slots=True)
class CtfChallenge:
    """Interactive CTF encoding/forensics challenge definition."""

    challenge_id: str
    title: str
    category: str
    difficulty: str
    prompt: str
    artifact: str
    hints: tuple[str, ...]
    expected_flag_sha256: str
    explanation: str


@dataclass(frozen=True, slots=True)
class CtfAttemptResult:
    """Flag submission evaluation result."""

    correct: bool
    message: str
    explanation: str | None = None


@dataclass(frozen=True, slots=True)
class PaginatedResult(Generic[T]):
    """Generic paginated query slice."""

    items: tuple[T, ...]
    total_count: int
    page: int
    page_size: int

    @property
    def total_pages(self) -> int:
        if self.total_count <= 0:
            return 1
        return (self.total_count + self.page_size - 1) // self.page_size
