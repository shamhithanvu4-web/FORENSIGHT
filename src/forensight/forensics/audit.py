"""Append-only SHA-256 hash-chained audit log computation and verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Sequence

from forensight.domain.models import AuditEventRecord, ChainVerificationResult, TimestampSource

GENESIS_HASH = "0" * 64


def compute_event_hash(
    *,
    case_seq: int,
    event_id: str,
    case_id: str,
    evidence_id: str | None,
    actor: str,
    action: str,
    detail: str,
    timestamp_utc: str,
    timestamp_source: TimestampSource,
    prev_hash: str,
) -> str:
    """Compute canonical SHA-256 digest linking this event to prev_hash."""
    payload = {
        "case_seq": case_seq,
        "event_id": event_id,
        "case_id": case_id,
        "evidence_id": evidence_id,
        "actor": actor,
        "action": action,
        "detail": detail,
        "timestamp_utc": timestamp_utc,
        "timestamp_source": str(timestamp_source),
        "prev_hash": prev_hash,
    }
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def verify_audit_chain(events: Sequence[AuditEventRecord]) -> ChainVerificationResult:
    """Verify sequential ordering, prev_hash linking, and event_hash integrity."""
    if not events:
        return ChainVerificationResult(
            valid=True,
            event_count=0,
            head_hash=GENESIS_HASH,
            reason="Empty audit chain is intact at genesis.",
        )

    expected_prev = GENESIS_HASH
    expected_seq = 1
    for event in events:
        if event.seq_id != expected_seq:
            return ChainVerificationResult(
                valid=False,
                event_count=len(events),
                head_hash=events[-1].event_hash,
                broken_seq_id=event.seq_id,
                reason=(
                    f"Sequence discontinuity at case_seq={event.seq_id} "
                    f"(expected {expected_seq}); record may be deleted or reordered."
                ),
            )
        if not hmac.compare_digest(event.prev_hash, expected_prev):
            return ChainVerificationResult(
                valid=False,
                event_count=len(events),
                head_hash=events[-1].event_hash,
                broken_seq_id=event.seq_id,
                reason=f"Previous-hash link broken at case_seq={event.seq_id}.",
            )
        recomputed = compute_event_hash(
            case_seq=event.seq_id,
            event_id=event.event_id,
            case_id=event.case_id,
            evidence_id=event.evidence_id,
            actor=event.actor,
            action=event.action,
            detail=event.detail,
            timestamp_utc=event.timestamp_utc,
            timestamp_source=event.timestamp_source,
            prev_hash=event.prev_hash,
        )
        if not hmac.compare_digest(event.event_hash, recomputed):
            return ChainVerificationResult(
                valid=False,
                event_count=len(events),
                head_hash=events[-1].event_hash,
                broken_seq_id=event.seq_id,
                reason=f"Event digest mismatch at case_seq={event.seq_id}; record was modified.",
            )
        expected_prev = event.event_hash
        expected_seq += 1

    return ChainVerificationResult(
        valid=True,
        event_count=len(events),
        head_hash=events[-1].event_hash,
        reason=f"Verified {len(events)} hash-chained audit record(s).",
    )
