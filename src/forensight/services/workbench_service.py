"""Application service layer coordinating security, persistence, and forensic workflows."""

from __future__ import annotations

import hmac
import uuid
from datetime import UTC, datetime

from forensight.config import ForensightConfig
from forensight.domain.exceptions import EvidenceIntegrityError, ValidationError
from forensight.domain.models import (
    AuditEventRecord,
    BundleVerificationResult,
    CaseExportBundle,
    CaseRecord,
    ChainVerificationResult,
    EvidenceRecord,
    EvidenceState,
    EvidenceVerificationOutcome,
    HashDigestSet,
    HashManifestEntry,
    MetadataReport,
    PaginatedResult,
    RecoveryReport,
    StringExtractionResult,
)
from forensight.forensics.audit import verify_audit_chain
from forensight.forensics.hashing import hash_bytes
from forensight.forensics.inspection import inspect_bytes, inspect_path
from forensight.forensics.reporting import (
    build_case_export_bundle,
    parse_bundle_json,
    serialize_bundle_json,
    verify_case_bundle,
)
from forensight.forensics.strings import extract_strings
from forensight.persistence.database import ForensightDatabase
from forensight.persistence.evidence_store import EvidenceStore
from forensight.security.auth import ExaminerAuthenticator
from forensight.security.signing import load_or_create_signing_key
from forensight.security.validation import (
    OperationRateLimiter,
    sanitize_filename,
    validate_upload_bytes,
)


class WorkbenchService:
    """High-level orchestration boundary between presentation and forensic/storage layers."""

    def __init__(
        self,
        *,
        config: ForensightConfig,
        db: ForensightDatabase | None = None,
        store: EvidenceStore | None = None,
        rate_limiter: OperationRateLimiter | None = None,
        authenticator: ExaminerAuthenticator | None = None,
    ) -> None:
        self._config = config
        self._db = db or ForensightDatabase(config.db_path)
        self._store = store or EvidenceStore(
            config.evidence_dir, max_upload_bytes=config.max_upload_bytes
        )
        self._rate_limiter = rate_limiter or OperationRateLimiter(
            window_seconds=config.rate_limit_window_seconds,
            max_calls=config.rate_limit_max_calls,
        )
        self._authenticator = authenticator or ExaminerAuthenticator(
            enabled=config.auth_enabled,
            username=config.auth_username,
            password_hash=config.auth_password_hash,
        )

    @property
    def config(self) -> ForensightConfig:
        return self._config

    @property
    def authenticator(self) -> ExaminerAuthenticator:
        return self._authenticator

    def inspect_uploaded_file(self, *, filename: str, data: bytes) -> MetadataReport:
        """Validate, rate-limit, and inspect an uploaded file safely."""
        self._rate_limiter.check_and_record("inspect_file")
        validate_upload_bytes(data, self._config.max_upload_bytes)
        return inspect_bytes(
            filename=filename,
            data=data,
            max_upload_bytes=self._config.max_upload_bytes,
            max_image_pixels=self._config.max_image_pixels,
            zip_max_members=self._config.zip_max_members,
            zip_max_uncompressed_bytes=self._config.zip_max_uncompressed_bytes,
            zip_max_ratio=self._config.zip_max_ratio,
        )

    def extract_uploaded_strings(
        self,
        *,
        filename: str,
        data: bytes,
        min_length: int = 4,
    ) -> StringExtractionResult:
        """Validate, rate-limit, and extract bounded ASCII/UTF-16LE strings."""
        self._rate_limiter.check_and_record("extract_strings")
        sanitize_filename(filename)
        validate_upload_bytes(data, self._config.max_upload_bytes)
        return extract_strings(
            data,
            min_length=min_length,
            max_results=self._config.strings_max_results,
            max_seconds=self._config.strings_max_seconds,
        )

    def generate_hash_manifest(self, files: list[tuple[str, bytes]]) -> list[HashManifestEntry]:
        """Compute MD5, SHA-1, and SHA-256 manifest entries for a batch of uploaded files."""
        if not files:
            raise ValidationError(
                "At least one file is required to generate a hash manifest.",
                user_message="Upload one or more files to build a hash manifest.",
            )
        self._rate_limiter.check_and_record("batch_hash")
        entries: list[HashManifestEntry] = []
        for raw_name, data in files:
            clean_name, _ = sanitize_filename(raw_name)
            validate_upload_bytes(data, self._config.max_upload_bytes)
            digests: HashDigestSet = hash_bytes(data)
            entries.append(
                HashManifestEntry(
                    filename=clean_name,
                    byte_size=digests.byte_size,
                    md5=digests.md5,
                    sha1=digests.sha1,
                    sha256=digests.sha256,
                )
            )
        return entries

    def create_case(
        self,
        *,
        title: str,
        examiner: str,
        scope: str,
        description: str,
    ) -> CaseRecord:
        """Create a forensic case after validating required metadata."""
        clean_title = title.strip()
        clean_examiner = examiner.strip()
        clean_scope = scope.strip()
        clean_desc = description.strip()
        if not clean_title or not clean_examiner or not clean_scope:
            raise ValidationError(
                "Case title, examiner, and scope are required.",
                user_message="Provide case title, lead examiner, and scope.",
            )
        case_id = f"CASE-{datetime.now(UTC).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        return self._db.create_case(
            case_id=case_id,
            title=clean_title[:160],
            examiner=clean_examiner[:120],
            scope=clean_scope[:200],
            description=clean_desc[:2000],
        )

    def list_cases(self, *, page: int = 1, page_size: int = 25) -> PaginatedResult[CaseRecord]:
        return self._db.list_cases(page=page, page_size=page_size)

    def get_case(self, case_id: str) -> CaseRecord:
        return self._db.get_case(case_id)

    def register_evidence(
        self,
        *,
        case_id: str,
        filename: str,
        data: bytes,
        examiner: str,
        description: str,
    ) -> EvidenceRecord:
        """Atomically ingest evidence bytes and register the immutable artifact."""
        clean_examiner = examiner.strip()
        if not clean_examiner:
            raise ValidationError(
                "Examiner name is required for evidence registration.",
                user_message="Provide an examiner name when registering evidence.",
            )
        clean_original, _ = sanitize_filename(filename)
        validate_upload_bytes(data, self._config.max_upload_bytes)
        self._db.get_case(case_id)

        evidence_id = f"EVD-{uuid.uuid4().hex[:10].upper()}"
        storage_filename, sha256, byte_size = self._store.ingest_bytes(evidence_id, data)
        return self._db.register_evidence(
            evidence_id=evidence_id,
            case_id=case_id,
            original_filename=clean_original,
            storage_filename=storage_filename,
            byte_size=byte_size,
            sha256=sha256,
            examiner=clean_examiner[:120],
            description=description.strip()[:1000],
        )

    def query_evidence(
        self,
        *,
        case_id: str,
        search_query: str = "",
        state_filter: EvidenceState | None = None,
        page: int = 1,
        page_size: int = 25,
    ) -> PaginatedResult[EvidenceRecord]:
        return self._db.query_evidence(
            case_id=case_id,
            search_query=search_query,
            state_filter=state_filter,
            page=page,
            page_size=page_size,
        )

    def verify_evidence_integrity(
        self, *, evidence_id: str, examiner: str
    ) -> EvidenceVerificationOutcome:
        """Recompute SHA-256 on stored evidence and record explicit verification state."""
        self._rate_limiter.check_and_record("verify_evidence")
        clean_examiner = examiner.strip() or "examiner"
        record = self._db.get_evidence(evidence_id)
        verified_at = datetime.now(UTC).isoformat()

        try:
            actual_sha256 = self._store.compute_stored_sha256(record.storage_filename)
        except Exception:
            self._db.update_evidence_state(
                evidence_id=evidence_id,
                state=EvidenceState.MISSING,
                actor=clean_examiner,
                action="INTEGRITY_VERIFY_MISSING",
                detail=(
                    f"Integrity verification failed: backing store object for {evidence_id} "
                    "is missing."
                ),
                verified_at_utc=verified_at,
            )
            return EvidenceVerificationOutcome(
                evidence_id=evidence_id,
                expected_sha256=record.sha256,
                actual_sha256=None,
                state=EvidenceState.MISSING,
                verified_at_utc=verified_at,
                detail="Stored evidence file is missing from the evidence directory.",
            )

        if hmac.compare_digest(actual_sha256, record.sha256):
            self._db.update_evidence_state(
                evidence_id=evidence_id,
                state=EvidenceState.VERIFIED,
                actor=clean_examiner,
                action="INTEGRITY_VERIFIED",
                detail=f"SHA-256 re-verification succeeded ({actual_sha256}).",
                verified_at_utc=verified_at,
            )
            return EvidenceVerificationOutcome(
                evidence_id=evidence_id,
                expected_sha256=record.sha256,
                actual_sha256=actual_sha256,
                state=EvidenceState.VERIFIED,
                verified_at_utc=verified_at,
                detail="Recomputed SHA-256 matches the registered baseline.",
            )

        self._db.update_evidence_state(
            evidence_id=evidence_id,
            state=EvidenceState.MODIFIED,
            actor=clean_examiner,
            action="INTEGRITY_TAMPER_DETECTED",
            detail=(f"SHA-256 mismatch! Expected {record.sha256}, observed {actual_sha256}."),
            verified_at_utc=verified_at,
        )
        return EvidenceVerificationOutcome(
            evidence_id=evidence_id,
            expected_sha256=record.sha256,
            actual_sha256=actual_sha256,
            state=EvidenceState.MODIFIED,
            verified_at_utc=verified_at,
            detail="TAMPER ALERT: Recomputed SHA-256 differs from registered baseline.",
        )

    def examine_stored_evidence(self, *, evidence_id: str, examiner: str) -> MetadataReport:
        """Verify stored evidence integrity and run read-only forensic inspection."""
        clean_examiner = examiner.strip() or "examiner"
        outcome = self.verify_evidence_integrity(evidence_id=evidence_id, examiner=clean_examiner)
        if outcome.state == EvidenceState.MISSING:
            raise EvidenceIntegrityError(
                f"Evidence {evidence_id} is missing.",
                user_message="Cannot examine evidence because its stored file is missing.",
            )
        if outcome.state == EvidenceState.MODIFIED:
            raise EvidenceIntegrityError(
                f"Evidence {evidence_id} failed integrity check.",
                user_message=(
                    "Tamper alert: stored evidence digest differs from baseline. "
                    "Examination halted to preserve forensic integrity."
                ),
            )

        record = self._db.get_evidence(evidence_id)
        path = self._store.resolve_evidence_path(record.storage_filename)
        try:
            report = inspect_path(
                path,
                display_filename=record.original_filename,
                max_upload_bytes=self._config.max_upload_bytes,
                max_image_pixels=self._config.max_image_pixels,
                zip_max_members=self._config.zip_max_members,
                zip_max_uncompressed_bytes=self._config.zip_max_uncompressed_bytes,
                zip_max_ratio=self._config.zip_max_ratio,
            )
        except Exception as exc:
            self._db.update_evidence_state(
                evidence_id=evidence_id,
                state=EvidenceState.FAILED,
                actor=clean_examiner,
                action="EVIDENCE_EXAMINE_FAILED",
                detail=f"Static examination halted safely ({type(exc).__name__}).",
            )
            raise

        self._db.update_evidence_state(
            evidence_id=evidence_id,
            state=EvidenceState.EXAMINED,
            actor=clean_examiner,
            action="EVIDENCE_EXAMINED",
            detail=(
                f"Read-only metadata inspection completed: {report.detected_type}, "
                f"{len(report.indicators)} indicator(s)."
            ),
        )
        return report

    def log_examiner_note(
        self,
        *,
        case_id: str,
        evidence_id: str | None,
        actor: str,
        note: str,
    ) -> AuditEventRecord:
        clean_note = note.strip()
        if not clean_note:
            raise ValidationError(
                "Audit note cannot be empty.",
                user_message="Enter a note before recording an audit entry.",
            )
        self._db.get_case(case_id)
        if evidence_id is not None:
            self._db.get_evidence(evidence_id)
        return self._db.append_audit_event(
            case_id=case_id,
            evidence_id=evidence_id,
            actor=actor.strip() or "examiner",
            action="EXAMINER_NOTE",
            detail=clean_note[:1000],
        )

    def list_audit_events(
        self,
        *,
        case_id: str,
        page: int = 1,
        page_size: int = 50,
        evidence_id: str | None = None,
        newest_first: bool = False,
    ) -> PaginatedResult[AuditEventRecord]:
        return self._db.list_audit_events(
            case_id=case_id,
            page=page,
            page_size=page_size,
            evidence_id=evidence_id,
            newest_first=newest_first,
        )

    def verify_case_audit_chain(self, case_id: str) -> ChainVerificationResult:
        self._db.get_case(case_id)
        events = self._db.get_all_audit_events(case_id)
        return verify_audit_chain(events)

    def export_case_bundle(
        self,
        *,
        case_id: str,
        examiner: str,
        examiner_notes: str = "",
    ) -> tuple[CaseExportBundle, str]:
        """Record export event, generate Markdown + signed manifest, and serialize JSON."""
        case = self._db.get_case(case_id)
        self._db.append_audit_event(
            case_id=case_id,
            evidence_id=None,
            actor=examiner.strip() or case.examiner,
            action="CASE_REPORT_EXPORTED",
            detail="Generated structured Markdown report and Ed25519 signed manifest.",
        )
        evidence = self._db.get_all_case_evidence(case_id)
        audit_events = self._db.get_all_audit_events(case_id)
        private_key = load_or_create_signing_key(
            keys_dir=self._config.keys_dir,
            env_private_key_b64=self._config.signing_private_key_b64,
        )
        bundle = build_case_export_bundle(
            case=case,
            evidence=evidence,
            audit_events=audit_events,
            private_key=private_key,
            examiner_notes=examiner_notes,
        )
        return bundle, serialize_bundle_json(bundle)

    @staticmethod
    def verify_exported_bundle_json(raw_json: str) -> BundleVerificationResult:
        """Standalone verification of a serialized case bundle JSON."""
        bundle = parse_bundle_json(raw_json)
        return verify_case_bundle(bundle)

    def check_recovery_consistency(self) -> RecoveryReport:
        """Check for DB-vs-filesystem mismatches and provide recovery guidance."""
        return self._db.check_recovery_consistency(self._store.evidence_dir)
