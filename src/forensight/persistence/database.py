"""SQLite persistence with foreign keys, indexed queries, pagination, and recovery checks."""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from forensight.domain.exceptions import CaseNotFoundError, EvidenceNotFoundError
from forensight.domain.models import (
    AuditEventRecord,
    CaseRecord,
    EvidenceRecord,
    EvidenceState,
    PaginatedResult,
    RecoveryIssue,
    RecoveryReport,
    TimestampSource,
)
from forensight.forensics.audit import GENESIS_HASH, compute_event_hash

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    examiner TEXT NOT NULL,
    scope TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    timestamp_source TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cases_created_at
    ON cases(created_at_utc DESC);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    storage_filename TEXT NOT NULL UNIQUE,
    byte_size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    examiner TEXT NOT NULL,
    description TEXT NOT NULL,
    state TEXT NOT NULL,
    registered_at_utc TEXT NOT NULL,
    timestamp_source TEXT NOT NULL,
    last_verified_at_utc TEXT,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_evidence_case_registered
    ON evidence(case_id, registered_at_utc DESC);

CREATE INDEX IF NOT EXISTS idx_evidence_case_state
    ON evidence(case_id, state);

CREATE INDEX IF NOT EXISTS idx_evidence_sha256
    ON evidence(sha256);

CREATE TABLE IF NOT EXISTS audit_events (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_seq INTEGER NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    case_id TEXT NOT NULL,
    evidence_id TEXT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    timestamp_source TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    UNIQUE(case_id, case_seq),
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT,
    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_audit_case_seq
    ON audit_events(case_id, case_seq ASC);

CREATE INDEX IF NOT EXISTS idx_audit_case_timestamp
    ON audit_events(case_id, timestamp_utc DESC);

CREATE INDEX IF NOT EXISTS idx_audit_evidence_id
    ON audit_events(evidence_id);
"""


class ForensightDatabase:
    """Parameterized SQLite repository for cases, evidence metadata, and audit logs."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @property
    def db_path(self) -> Path:
        return self._db_path

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self._db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def create_case(
        self,
        *,
        case_id: str,
        title: str,
        examiner: str,
        scope: str,
        description: str,
        created_at_utc: str | None = None,
    ) -> CaseRecord:
        """Create a new case and emit the genesis audit event in one transaction."""
        ts = created_at_utc or datetime.now(UTC).isoformat()
        record = CaseRecord(
            case_id=case_id,
            title=title,
            examiner=examiner,
            scope=scope,
            description=description,
            created_at_utc=ts,
            timestamp_source=TimestampSource.APPLICATION_CLOCK,
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cases (
                    case_id, title, examiner, scope, description, created_at_utc, timestamp_source
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.case_id,
                    record.title,
                    record.examiner,
                    record.scope,
                    record.description,
                    record.created_at_utc,
                    str(record.timestamp_source),
                ),
            )
            self._append_event_tx(
                conn,
                case_id=record.case_id,
                evidence_id=None,
                actor=record.examiner,
                action="CASE_CREATED",
                detail=f"Case '{record.title}' initialized (scope: {record.scope}).",
                timestamp_utc=ts,
            )
        return record

    def list_cases(self, *, page: int = 1, page_size: int = 25) -> PaginatedResult[CaseRecord]:
        """List cases ordered newest first."""
        offset = max(0, (page - 1) * page_size)
        with self._connect() as conn:
            total = int(conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0])
            rows = conn.execute(
                """
                SELECT case_id, title, examiner, scope, description,
                       created_at_utc, timestamp_source
                FROM cases
                ORDER BY created_at_utc DESC
                LIMIT ? OFFSET ?
                """,
                (page_size, offset),
            ).fetchall()
        items = tuple(
            CaseRecord(
                case_id=row["case_id"],
                title=row["title"],
                examiner=row["examiner"],
                scope=row["scope"],
                description=row["description"],
                created_at_utc=row["created_at_utc"],
                timestamp_source=TimestampSource(row["timestamp_source"]),
            )
            for row in rows
        )
        return PaginatedResult(items=items, total_count=total, page=page, page_size=page_size)

    def get_case(self, case_id: str) -> CaseRecord:
        """Fetch a single case or raise CaseNotFoundError."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT case_id, title, examiner, scope, description,
                       created_at_utc, timestamp_source
                FROM cases
                WHERE case_id = ?
                """,
                (case_id,),
            ).fetchone()
        if row is None:
            raise CaseNotFoundError(
                f"Case {case_id!r} not found.",
                user_message=f"Case '{case_id}' does not exist.",
            )
        return CaseRecord(
            case_id=row["case_id"],
            title=row["title"],
            examiner=row["examiner"],
            scope=row["scope"],
            description=row["description"],
            created_at_utc=row["created_at_utc"],
            timestamp_source=TimestampSource(row["timestamp_source"]),
        )

    def register_evidence(
        self,
        *,
        evidence_id: str,
        case_id: str,
        original_filename: str,
        storage_filename: str,
        byte_size: int,
        sha256: str,
        examiner: str,
        description: str,
        registered_at_utc: str | None = None,
    ) -> EvidenceRecord:
        """Persist registered evidence metadata and record an append-only audit event."""
        ts = registered_at_utc or datetime.now(UTC).isoformat()
        with self._connect() as conn:
            case_exists = conn.execute(
                "SELECT 1 FROM cases WHERE case_id = ?", (case_id,)
            ).fetchone()
            if case_exists is None:
                raise CaseNotFoundError(
                    f"Case {case_id!r} not found.",
                    user_message=f"Case '{case_id}' does not exist.",
                )
            conn.execute(
                """
                INSERT INTO evidence (
                    evidence_id, case_id, original_filename, storage_filename,
                    byte_size, sha256, examiner, description, state,
                    registered_at_utc, timestamp_source, last_verified_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    case_id,
                    original_filename,
                    storage_filename,
                    byte_size,
                    sha256,
                    examiner,
                    description,
                    str(EvidenceState.REGISTERED),
                    ts,
                    str(TimestampSource.APPLICATION_CLOCK),
                    ts,
                ),
            )
            self._append_event_tx(
                conn,
                case_id=case_id,
                evidence_id=evidence_id,
                actor=examiner,
                action="EVIDENCE_REGISTERED",
                detail=(f"Registered '{original_filename}' ({byte_size} bytes) SHA-256={sha256}."),
                timestamp_utc=ts,
            )
        return EvidenceRecord(
            evidence_id=evidence_id,
            case_id=case_id,
            original_filename=original_filename,
            storage_filename=storage_filename,
            byte_size=byte_size,
            sha256=sha256,
            examiner=examiner,
            description=description,
            state=EvidenceState.REGISTERED,
            registered_at_utc=ts,
            timestamp_source=TimestampSource.APPLICATION_CLOCK,
            last_verified_at_utc=ts,
        )

    def get_evidence(self, evidence_id: str) -> EvidenceRecord:
        """Retrieve a single evidence record."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT evidence_id, case_id, original_filename, storage_filename,
                       byte_size, sha256, examiner, description, state,
                       registered_at_utc, timestamp_source, last_verified_at_utc
                FROM evidence
                WHERE evidence_id = ?
                """,
                (evidence_id,),
            ).fetchone()
        if row is None:
            raise EvidenceNotFoundError(
                f"Evidence {evidence_id!r} not found.",
                user_message=f"Evidence item '{evidence_id}' was not found.",
            )
        return self._row_to_evidence(row)

    def query_evidence(
        self,
        *,
        case_id: str,
        search_query: str = "",
        state_filter: EvidenceState | None = None,
        page: int = 1,
        page_size: int = 25,
    ) -> PaginatedResult[EvidenceRecord]:
        """Search, filter, and paginate evidence records for a case."""
        clauses = ["case_id = ?"]
        params: list[object] = [case_id]

        if state_filter is not None:
            clauses.append("state = ?")
            params.append(str(state_filter))

        cleaned_search = search_query.strip()
        if cleaned_search:
            like = f"%{cleaned_search}%"
            clauses.append(
                "(original_filename LIKE ? OR evidence_id LIKE ? "
                "OR sha256 LIKE ? OR description LIKE ?)"
            )
            params.extend([like, like, like, like])

        where_sql = " AND ".join(clauses)
        offset = max(0, (page - 1) * page_size)

        with self._connect() as conn:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM evidence WHERE {where_sql}",  # noqa: S608
                    params,
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT evidence_id, case_id, original_filename, storage_filename,
                       byte_size, sha256, examiner, description, state,
                       registered_at_utc, timestamp_source, last_verified_at_utc
                FROM evidence
                WHERE {where_sql}
                ORDER BY registered_at_utc DESC
                LIMIT ? OFFSET ?
                """,  # noqa: S608
                [*params, page_size, offset],
            ).fetchall()

        return PaginatedResult(
            items=tuple(self._row_to_evidence(row) for row in rows),
            total_count=total,
            page=page,
            page_size=page_size,
        )

    def update_evidence_state(
        self,
        *,
        evidence_id: str,
        state: EvidenceState,
        actor: str,
        action: str,
        detail: str,
        verified_at_utc: str | None = None,
    ) -> EvidenceRecord:
        """Update evidence lifecycle state and append an audit event atomically."""
        ts = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT case_id FROM evidence WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if row is None:
                raise EvidenceNotFoundError(
                    f"Evidence {evidence_id!r} not found.",
                    user_message=f"Evidence item '{evidence_id}' was not found.",
                )
            case_id = str(row["case_id"])
            if verified_at_utc is not None:
                conn.execute(
                    """
                    UPDATE evidence
                    SET state = ?, last_verified_at_utc = ?
                    WHERE evidence_id = ?
                    """,
                    (str(state), verified_at_utc, evidence_id),
                )
            else:
                conn.execute(
                    "UPDATE evidence SET state = ? WHERE evidence_id = ?",
                    (str(state), evidence_id),
                )
            self._append_event_tx(
                conn,
                case_id=case_id,
                evidence_id=evidence_id,
                actor=actor,
                action=action,
                detail=detail,
                timestamp_utc=ts,
            )
        return self.get_evidence(evidence_id)

    def append_audit_event(
        self,
        *,
        case_id: str,
        evidence_id: str | None,
        actor: str,
        action: str,
        detail: str,
        timestamp_utc: str | None = None,
    ) -> AuditEventRecord:
        """Append a hash-chained audit event for a case."""
        ts = timestamp_utc or datetime.now(UTC).isoformat()
        with self._connect() as conn:
            return self._append_event_tx(
                conn,
                case_id=case_id,
                evidence_id=evidence_id,
                actor=actor,
                action=action,
                detail=detail,
                timestamp_utc=ts,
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
        """Paginate audit events for a case."""
        clauses = ["case_id = ?"]
        params: list[object] = [case_id]
        if evidence_id is not None:
            clauses.append("evidence_id = ?")
            params.append(evidence_id)
        where_sql = " AND ".join(clauses)
        order_dir = "DESC" if newest_first else "ASC"
        offset = max(0, (page - 1) * page_size)

        with self._connect() as conn:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM audit_events WHERE {where_sql}",  # noqa: S608
                    params,
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT case_seq, event_id, case_id, evidence_id, actor, action,
                       detail, timestamp_utc, timestamp_source, prev_hash, event_hash
                FROM audit_events
                WHERE {where_sql}
                ORDER BY case_seq {order_dir}
                LIMIT ? OFFSET ?
                """,  # noqa: S608
                [*params, page_size, offset],
            ).fetchall()

        return PaginatedResult(
            items=tuple(self._row_to_event(row) for row in rows),
            total_count=total,
            page=page,
            page_size=page_size,
        )

    def get_all_audit_events(self, case_id: str) -> list[AuditEventRecord]:
        """Return the complete ordered audit event chain for verification or export."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT case_seq, event_id, case_id, evidence_id, actor, action,
                       detail, timestamp_utc, timestamp_source, prev_hash, event_hash
                FROM audit_events
                WHERE case_id = ?
                ORDER BY case_seq ASC
                """,
                (case_id,),
            ).fetchall()
        return [self._row_to_event(row) for row in rows]

    def get_all_case_evidence(self, case_id: str) -> list[EvidenceRecord]:
        """Return all evidence records for a case."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT evidence_id, case_id, original_filename, storage_filename,
                       byte_size, sha256, examiner, description, state,
                       registered_at_utc, timestamp_source, last_verified_at_utc
                FROM evidence
                WHERE case_id = ?
                ORDER BY registered_at_utc ASC
                """,
                (case_id,),
            ).fetchall()
        return [self._row_to_evidence(row) for row in rows]

    def check_recovery_consistency(self, evidence_dir: Path) -> RecoveryReport:
        """Detect mismatches between SQLite evidence records and evidence store files."""
        issues: list[RecoveryIssue] = []
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT evidence_id, storage_filename FROM evidence ORDER BY registered_at_utc ASC"
            ).fetchall()

        db_files: set[str] = set()
        for row in rows:
            ev_id = str(row["evidence_id"])
            storage_name = str(row["storage_filename"])
            db_files.add(storage_name)
            if not (evidence_dir / storage_name).is_file():
                issues.append(
                    RecoveryIssue(
                        kind="missing_store_file",
                        evidence_id=ev_id,
                        storage_filename=storage_name,
                        guidance=(
                            f"Database references '{storage_name}' for {ev_id}, but the file is "
                            "missing from the evidence store. Run integrity re-verification to "
                            "mark it 'missing' and restore from an external backup if available."
                        ),
                    )
                )

        if evidence_dir.is_dir():
            for entry in sorted(evidence_dir.iterdir()):
                if entry.is_file() and entry.suffix == ".bin" and entry.name not in db_files:
                    issues.append(
                        RecoveryIssue(
                            kind="orphan_store_file",
                            evidence_id=None,
                            storage_filename=entry.name,
                            guidance=(
                                f"Evidence store contains '{entry.name}' with no matching database "
                                "record. Hash the file in Hash Laboratory and inspect any prior "
                                "exported case bundle before deleting or re-registering."
                            ),
                        )
                    )

        return RecoveryReport(healthy=len(issues) == 0, issues=tuple(issues))

    def _append_event_tx(
        self,
        conn: sqlite3.Connection,
        *,
        case_id: str,
        evidence_id: str | None,
        actor: str,
        action: str,
        detail: str,
        timestamp_utc: str,
    ) -> AuditEventRecord:
        last_row = conn.execute(
            """
            SELECT case_seq, event_hash
            FROM audit_events
            WHERE case_id = ?
            ORDER BY case_seq DESC
            LIMIT 1
            """,
            (case_id,),
        ).fetchone()
        if last_row is None:
            case_seq = 1
            prev_hash = GENESIS_HASH
        else:
            case_seq = int(last_row["case_seq"]) + 1
            prev_hash = str(last_row["event_hash"])

        event_id = f"EVT-{uuid.uuid4().hex[:12].upper()}"
        ts_source = TimestampSource.APPLICATION_CLOCK
        event_hash = compute_event_hash(
            case_seq=case_seq,
            event_id=event_id,
            case_id=case_id,
            evidence_id=evidence_id,
            actor=actor,
            action=action,
            detail=detail,
            timestamp_utc=timestamp_utc,
            timestamp_source=ts_source,
            prev_hash=prev_hash,
        )
        conn.execute(
            """
            INSERT INTO audit_events (
                case_seq, event_id, case_id, evidence_id, actor, action,
                detail, timestamp_utc, timestamp_source, prev_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_seq,
                event_id,
                case_id,
                evidence_id,
                actor,
                action,
                detail,
                timestamp_utc,
                str(ts_source),
                prev_hash,
                event_hash,
            ),
        )
        return AuditEventRecord(
            seq_id=case_seq,
            event_id=event_id,
            case_id=case_id,
            evidence_id=evidence_id,
            actor=actor,
            action=action,
            detail=detail,
            timestamp_utc=timestamp_utc,
            timestamp_source=ts_source,
            prev_hash=prev_hash,
            event_hash=event_hash,
        )

    @staticmethod
    def _row_to_evidence(row: sqlite3.Row) -> EvidenceRecord:
        return EvidenceRecord(
            evidence_id=str(row["evidence_id"]),
            case_id=str(row["case_id"]),
            original_filename=str(row["original_filename"]),
            storage_filename=str(row["storage_filename"]),
            byte_size=int(row["byte_size"]),
            sha256=str(row["sha256"]),
            examiner=str(row["examiner"]),
            description=str(row["description"]),
            state=EvidenceState(str(row["state"])),
            registered_at_utc=str(row["registered_at_utc"]),
            timestamp_source=TimestampSource(str(row["timestamp_source"])),
            last_verified_at_utc=(
                str(row["last_verified_at_utc"])
                if row["last_verified_at_utc"] is not None
                else None
            ),
        )

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> AuditEventRecord:
        return AuditEventRecord(
            seq_id=int(row["case_seq"]),
            event_id=str(row["event_id"]),
            case_id=str(row["case_id"]),
            evidence_id=str(row["evidence_id"]) if row["evidence_id"] is not None else None,
            actor=str(row["actor"]),
            action=str(row["action"]),
            detail=str(row["detail"]),
            timestamp_utc=str(row["timestamp_utc"]),
            timestamp_source=TimestampSource(str(row["timestamp_source"])),
            prev_hash=str(row["prev_hash"]),
            event_hash=str(row["event_hash"]),
        )
