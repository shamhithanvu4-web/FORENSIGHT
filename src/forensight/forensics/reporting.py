"""Structured forensic Markdown report generation, export bundle, and verification."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from forensight.domain.exceptions import ValidationError
from forensight.domain.models import (
    AuditEventRecord,
    BundleVerificationResult,
    CaseExportBundle,
    CaseRecord,
    EvidenceRecord,
    EvidenceState,
    ReportManifest,
    TimestampSource,
)
from forensight.forensics.audit import verify_audit_chain
from forensight.security.signing import sign_report_manifest, verify_report_manifest_signature


def render_case_markdown(
    *,
    case: CaseRecord,
    evidence: list[EvidenceRecord],
    audit_events: list[AuditEventRecord],
    examiner_notes: str = "",
    generated_at_utc: str | None = None,
) -> str:
    """Render a deterministic, audit-backed Markdown forensic case report."""
    ts = generated_at_utc or datetime.now(UTC).isoformat()
    chain_result = verify_audit_chain(audit_events)

    lines: list[str] = [
        f"# FORENSIGHT Case Report — {case.title}",
        "",
        "## 1. Case Metadata",
        f"- **Case ID:** `{case.case_id}`",
        f"- **Lead Examiner:** {case.examiner}",
        f"- **Scope:** {case.scope}",
        f"- **Created (UTC):** {case.created_at_utc} *(source: `{case.timestamp_source}`)*",
        f"- **Report Generated (UTC):** {ts} *(source: `{TimestampSource.APPLICATION_CLOCK}`)*",
        f"- **Description:** {case.description}",
        "",
        "## 2. Forensic Methodology & Limitations",
        (
            "- **Evidence Handling:** Registered artifacts are copied atomically through a "
            "temporary file, flushed/synced, stored read-only under non-user-controlled names, "
            "and re-hashed immediately after storage."
        ),
        (
            "- **Hash Semantics:** SHA-256 digests verify bit-level identity against the stored "
            "copy; a hash does **not** prove authorship, ownership, or legal provenance."
        ),
        (
            "- **Timestamp Semantics:** Every timestamp records its provenance "
            "(`filesystem`, `application_clock`, or `external`). A recorded timestamp does **not** "
            "independently prove that a real-world event occurred at that instant."
        ),
        (
            "- **Scope Boundary:** FORENSIGHT is a local investigation workbench, not an "
            "isolated malware detonation sandbox or court-certified acquisition suite."
        ),
        "",
        "## 3. Observed Evidence Inventory",
    ]

    if not evidence:
        lines.append("_No evidence items registered in this case._")
    else:
        lines.extend(
            [
                (
                    "| Evidence ID | Original Filename | Size (Bytes) | State | SHA-256 | "
                    "Registered (UTC / Source) | Last Verified (UTC) |"
                ),
                "|---|---|---:|---|---|---|---|",
            ]
        )
        for item in evidence:
            verified = item.last_verified_at_utc or "—"
            lines.append(
                f"| `{item.evidence_id}` | `{item.original_filename}` | {item.byte_size} | "
                f"`{item.state}` | `{item.sha256}` | "
                f"{item.registered_at_utc} (`{item.timestamp_source}`) | {verified} |"
            )

    lines.extend(["", "## 4. Observed Artifacts vs. Examiner Interpretation"])
    lines.append("### Observed Integrity & Chain State (Technical Record)")
    lines.append(f"- **Evidence Count:** {len(evidence)}")
    lines.append(
        f"- **Audit Chain Status:** {'VERIFIED' if chain_result.valid else 'BROKEN'} "
        f"({chain_result.event_count} events, head `{chain_result.head_hash}`)"
    )
    lines.append("")
    lines.append("### Examiner Interpretation / Notes (Non-Automated Finding)")
    lines.append(
        examiner_notes.strip()
        if examiner_notes.strip()
        else "_No narrative examiner interpretation recorded for this export._"
    )

    lines.extend(["", "## 5. Chronological Activity Log (Hash-Chained)"])
    if not audit_events:
        lines.append("_No activity events recorded._")
    else:
        lines.extend(
            [
                (
                    "| Seq | Timestamp (UTC) | Source | Actor | Action | Evidence ID | "
                    "Detail | Event Hash (prefix) |"
                ),
                "|---:|---|---|---|---|---|---|---|",
            ]
        )
        for ev in audit_events:
            ev_ref = f"`{ev.evidence_id}`" if ev.evidence_id else "—"
            detail_clean = ev.detail.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| {ev.seq_id} | {ev.timestamp_utc} | `{ev.timestamp_source}` | "
                f"{ev.actor} | `{ev.action}` | {ev_ref} | {detail_clean} | `{ev.event_hash[:16]}` |"
            )

    lines.append("")
    return "\n".join(lines)


def build_case_export_bundle(
    *,
    case: CaseRecord,
    evidence: list[EvidenceRecord],
    audit_events: list[AuditEventRecord],
    private_key: Ed25519PrivateKey,
    examiner_notes: str = "",
    generated_at_utc: str | None = None,
) -> CaseExportBundle:
    """Build a complete case export bundle with signed Ed25519 manifest."""
    ts = generated_at_utc or datetime.now(UTC).isoformat()
    report_md = render_case_markdown(
        case=case,
        evidence=evidence,
        audit_events=audit_events,
        examiner_notes=examiner_notes,
        generated_at_utc=ts,
    )
    report_sha256 = hashlib.sha256(report_md.encode("utf-8")).hexdigest()
    chain_result = verify_audit_chain(audit_events)

    manifest = sign_report_manifest(
        case_id=case.case_id,
        report_sha256=report_sha256,
        event_chain_head=chain_result.head_hash,
        event_count=len(audit_events),
        evidence_count=len(evidence),
        private_key=private_key,
        generated_at_utc=ts,
    )
    return CaseExportBundle(
        case=case,
        evidence=evidence,
        audit_events=audit_events,
        report_markdown=report_md,
        manifest=manifest,
    )


def serialize_bundle_json(bundle: CaseExportBundle) -> str:
    """Serialize CaseExportBundle into portable JSON."""
    payload = {
        "schema": "forensight-case-bundle-v2",
        "case": {
            "case_id": bundle.case.case_id,
            "title": bundle.case.title,
            "examiner": bundle.case.examiner,
            "scope": bundle.case.scope,
            "description": bundle.case.description,
            "created_at_utc": bundle.case.created_at_utc,
            "timestamp_source": str(bundle.case.timestamp_source),
        },
        "evidence": [
            {
                "evidence_id": e.evidence_id,
                "case_id": e.case_id,
                "original_filename": e.original_filename,
                "storage_filename": e.storage_filename,
                "byte_size": e.byte_size,
                "sha256": e.sha256,
                "examiner": e.examiner,
                "description": e.description,
                "state": str(e.state),
                "registered_at_utc": e.registered_at_utc,
                "timestamp_source": str(e.timestamp_source),
                "last_verified_at_utc": e.last_verified_at_utc,
            }
            for e in bundle.evidence
        ],
        "audit_events": [
            {
                "seq_id": ev.seq_id,
                "event_id": ev.event_id,
                "case_id": ev.case_id,
                "evidence_id": ev.evidence_id,
                "actor": ev.actor,
                "action": ev.action,
                "detail": ev.detail,
                "timestamp_utc": ev.timestamp_utc,
                "timestamp_source": str(ev.timestamp_source),
                "prev_hash": ev.prev_hash,
                "event_hash": ev.event_hash,
            }
            for ev in bundle.audit_events
        ],
        "report_markdown": bundle.report_markdown,
        "manifest": {
            "manifest_version": bundle.manifest.manifest_version,
            "case_id": bundle.manifest.case_id,
            "generated_at_utc": bundle.manifest.generated_at_utc,
            "timestamp_source": str(bundle.manifest.timestamp_source),
            "report_sha256": bundle.manifest.report_sha256,
            "event_chain_head": bundle.manifest.event_chain_head,
            "event_count": bundle.manifest.event_count,
            "evidence_count": bundle.manifest.evidence_count,
            "public_key_b64": bundle.manifest.public_key_b64,
            "signature_b64": bundle.manifest.signature_b64,
        },
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def parse_bundle_json(raw_json: str) -> CaseExportBundle:
    """Parse and validate a JSON case export bundle."""
    try:
        raw = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ValidationError(
            f"Invalid case bundle JSON: {exc}",
            user_message="Exported bundle is not valid JSON.",
        ) from exc

    if not isinstance(raw, dict):
        raise ValidationError(
            "Bundle root must be a JSON object.",
            user_message="Exported bundle has an invalid root structure.",
        )

    try:
        c = raw["case"]
        case = CaseRecord(
            case_id=str(c["case_id"]),
            title=str(c["title"]),
            examiner=str(c["examiner"]),
            scope=str(c["scope"]),
            description=str(c["description"]),
            created_at_utc=str(c["created_at_utc"]),
            timestamp_source=TimestampSource(str(c["timestamp_source"])),
        )
        evidence = [
            EvidenceRecord(
                evidence_id=str(e["evidence_id"]),
                case_id=str(e["case_id"]),
                original_filename=str(e["original_filename"]),
                storage_filename=str(e["storage_filename"]),
                byte_size=int(e["byte_size"]),
                sha256=str(e["sha256"]),
                examiner=str(e["examiner"]),
                description=str(e["description"]),
                state=EvidenceState(str(e["state"])),
                registered_at_utc=str(e["registered_at_utc"]),
                timestamp_source=TimestampSource(str(e["timestamp_source"])),
                last_verified_at_utc=(
                    str(e["last_verified_at_utc"])
                    if e.get("last_verified_at_utc") is not None
                    else None
                ),
            )
            for e in raw["evidence"]
        ]
        audit_events = [
            AuditEventRecord(
                seq_id=int(ev["seq_id"]),
                event_id=str(ev["event_id"]),
                case_id=str(ev["case_id"]),
                evidence_id=str(ev["evidence_id"]) if ev.get("evidence_id") is not None else None,
                actor=str(ev["actor"]),
                action=str(ev["action"]),
                detail=str(ev["detail"]),
                timestamp_utc=str(ev["timestamp_utc"]),
                timestamp_source=TimestampSource(str(ev["timestamp_source"])),
                prev_hash=str(ev["prev_hash"]),
                event_hash=str(ev["event_hash"]),
            )
            for ev in raw["audit_events"]
        ]
        m = raw["manifest"]
        manifest = ReportManifest(
            manifest_version=str(m["manifest_version"]),
            case_id=str(m["case_id"]),
            generated_at_utc=str(m["generated_at_utc"]),
            timestamp_source=TimestampSource(str(m["timestamp_source"])),
            report_sha256=str(m["report_sha256"]),
            event_chain_head=str(m["event_chain_head"]),
            event_count=int(m["event_count"]),
            evidence_count=int(m["evidence_count"]),
            public_key_b64=str(m["public_key_b64"]),
            signature_b64=str(m["signature_b64"]),
        )
        report_markdown = str(raw["report_markdown"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValidationError(
            f"Malformed case bundle schema: {exc}",
            user_message="Case bundle is missing required fields or has invalid types.",
        ) from exc

    return CaseExportBundle(
        case=case,
        evidence=evidence,
        audit_events=audit_events,
        report_markdown=report_markdown,
        manifest=manifest,
    )


def verify_case_bundle(bundle: CaseExportBundle) -> BundleVerificationResult:
    """Standalone verifier checking Ed25519 signature, report digest, and audit chain."""
    errors: list[str] = []

    sig_valid = verify_report_manifest_signature(bundle.manifest)
    if not sig_valid:
        errors.append("Ed25519 manifest signature verification failed.")

    computed_report_sha256 = hashlib.sha256(bundle.report_markdown.encode("utf-8")).hexdigest()
    report_digest_valid = hmac.compare_digest(
        computed_report_sha256, bundle.manifest.report_sha256.lower()
    )
    if not report_digest_valid:
        errors.append("Report Markdown SHA-256 does not match signed manifest digest.")

    chain_result = verify_audit_chain(bundle.audit_events)
    if not chain_result.valid:
        errors.append(f"Audit log hash chain invalid: {chain_result.reason}")

    head_matches = (
        hmac.compare_digest(chain_result.head_hash, bundle.manifest.event_chain_head.lower())
        and chain_result.event_count == bundle.manifest.event_count
        and len(bundle.evidence) == bundle.manifest.evidence_count
        and bundle.case.case_id == bundle.manifest.case_id
    )
    if not head_matches:
        errors.append("Manifest event chain head or record counts do not match bundle contents.")

    all_valid = sig_valid and report_digest_valid and chain_result.valid and head_matches
    summary = (
        "Bundle signature, report digest, and audit hash chain verified cleanly."
        if all_valid
        else "; ".join(errors)
    )
    return BundleVerificationResult(
        valid=all_valid,
        signature_valid=sig_valid,
        report_digest_valid=report_digest_valid,
        chain_valid=chain_result.valid,
        chain_head_matches=head_matches,
        errors=tuple(errors),
        summary=summary,
    )
