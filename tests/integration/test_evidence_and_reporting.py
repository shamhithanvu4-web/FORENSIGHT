"""Integration & DB tests: atomic ingest, tamper detection, hash chains, signed reports."""

from __future__ import annotations

import os
import sqlite3
import stat
from dataclasses import replace

import pytest
from tests.conftest import build_sample_png

from forensight.cli import main as cli_main
from forensight.config import ForensightConfig
from forensight.domain.exceptions import EvidenceIntegrityError, ValidationError
from forensight.domain.models import EvidenceState
from forensight.forensics.reporting import parse_bundle_json, verify_case_bundle
from forensight.services.workbench_service import WorkbenchService


@pytest.mark.integration
def test_full_case_lifecycle_and_signed_bundle_verification(
    service: WorkbenchService,
    tmp_config: ForensightConfig,
    tmp_path: pytest.TempPathFactory,
) -> None:
    case = service.create_case(
        title="Phishing Payload Triage",
        examiner="examiner_alpha",
        scope="Static header & metadata examination",
        description="Initial submission from mail gateway",
    )
    png_bytes = build_sample_png()
    ev = service.register_evidence(
        case_id=case.case_id,
        filename="attachment_preview.png",
        data=png_bytes,
        examiner="examiner_alpha",
        description="Mail attachment image",
    )
    assert ev.state == EvidenceState.REGISTERED
    assert ev.storage_filename != "attachment_preview.png"

    stored_path = tmp_config.evidence_dir / ev.storage_filename
    assert stored_path.exists()
    # Read-only mode verified (no write bit)
    mode = stored_path.stat().st_mode
    assert not (mode & stat.S_IWUSR)

    ver = service.verify_evidence_integrity(evidence_id=ev.evidence_id, examiner="examiner_alpha")
    assert ver.state == EvidenceState.VERIFIED

    report = service.examine_stored_evidence(evidence_id=ev.evidence_id, examiner="examiner_alpha")
    assert report.detected_type == "PNG Image"
    assert service.query_evidence(case_id=case.case_id).items[0].state == EvidenceState.EXAMINED

    service.log_examiner_note(
        case_id=case.case_id,
        evidence_id=ev.evidence_id,
        actor="examiner_alpha",
        note="Observed PNG dimensions 32x24; no active payload markers.",
    )
    chain_res = service.verify_case_audit_chain(case.case_id)
    assert chain_res.valid is True
    assert chain_res.event_count >= 5

    bundle, bundle_json = service.export_case_bundle(
        case_id=case.case_id,
        examiner="examiner_alpha",
        examiner_notes="Artifact matches expected preview image structure.",
    )
    ver_res = service.verify_exported_bundle_json(bundle_json)
    assert ver_res.valid is True
    assert ver_res.signature_valid is True
    assert ver_res.report_digest_valid is True
    assert ver_res.chain_valid is True
    assert ver_res.chain_head_matches is True

    # Verify standalone CLI `forensight verify <bundle.json>`
    bundle_file = tmp_config.base_dir / "exported_bundle.json"
    bundle_file.write_text(bundle_json, encoding="utf-8")
    assert cli_main(["verify", str(bundle_file)]) == 0
    assert bundle.manifest.event_count == len(bundle.audit_events)


@pytest.mark.integration
def test_evidence_tamper_and_missing_detection_and_recovery(
    service: WorkbenchService,
    tmp_config: ForensightConfig,
) -> None:
    case = service.create_case(
        title="Tamper Test Case",
        examiner="examiner_b",
        scope="Integrity checks",
        description="",
    )
    ev = service.register_evidence(
        case_id=case.case_id,
        filename="sample.bin",
        data=b"ORIGINAL_FORENSIC_BYTES",
        examiner="examiner_b",
        description="Baseline bytes",
    )

    stored_path = tmp_config.evidence_dir / ev.storage_filename
    os.chmod(stored_path, stat.S_IRUSR | stat.S_IWUSR)
    stored_path.write_bytes(b"TAMPERED_FORENSIC_BYTES")

    outcome = service.verify_evidence_integrity(evidence_id=ev.evidence_id, examiner="examiner_b")
    assert outcome.state == EvidenceState.MODIFIED
    with pytest.raises(EvidenceIntegrityError):
        service.examine_stored_evidence(evidence_id=ev.evidence_id, examiner="examiner_b")

    # Missing evidence + orphan store file recovery diagnostics
    stored_path.unlink()
    missing_outcome = service.verify_evidence_integrity(
        evidence_id=ev.evidence_id, examiner="examiner_b"
    )
    assert missing_outcome.state == EvidenceState.MISSING

    orphan_file = tmp_config.evidence_dir / "EVD-ORPHAN999.bin"
    orphan_file.write_bytes(b"orphan")

    recovery = service.check_recovery_consistency()
    assert recovery.healthy is False
    kinds = {issue.kind for issue in recovery.issues}
    assert "missing_store_file" in kinds
    assert "orphan_store_file" in kinds


@pytest.mark.integration
def test_audit_chain_tampering_in_sqlite_detected(
    service: WorkbenchService,
    tmp_config: ForensightConfig,
) -> None:
    case = service.create_case(
        title="Chain Tamper Case",
        examiner="examiner_c",
        scope="Audit chain validation",
        description="",
    )
    service.log_examiner_note(
        case_id=case.case_id,
        evidence_id=None,
        actor="examiner_c",
        note="Event 2",
    )
    service.log_examiner_note(
        case_id=case.case_id,
        evidence_id=None,
        actor="examiner_c",
        note="Event 3",
    )
    assert service.verify_case_audit_chain(case.case_id).valid is True

    # Tamper with Event 2 detail directly in SQLite
    conn = sqlite3.connect(str(tmp_config.db_path))
    conn.execute(
        "UPDATE audit_events SET detail = 'REWRITTEN_HISTORY' WHERE case_id = ? AND case_seq = 2",
        (case.case_id,),
    )
    conn.commit()
    conn.close()

    broken = service.verify_case_audit_chain(case.case_id)
    assert broken.valid is False
    assert broken.broken_seq_id == 2

    # Delete Event 2 -> sequence gap detected
    conn = sqlite3.connect(str(tmp_config.db_path))
    conn.execute(
        "DELETE FROM audit_events WHERE case_id = ? AND case_seq = 2",
        (case.case_id,),
    )
    conn.commit()
    conn.close()
    gap = service.verify_case_audit_chain(case.case_id)
    assert gap.valid is False


@pytest.mark.integration
def test_tampered_report_and_bundle_fail_verification(service: WorkbenchService) -> None:
    case = service.create_case(
        title="Report Signing Case",
        examiner="examiner_d",
        scope="Ed25519 checks",
        description="",
    )
    _bundle, bundle_json = service.export_case_bundle(
        case_id=case.case_id,
        examiner="examiner_d",
        examiner_notes="Clean baseline.",
    )
    parsed = parse_bundle_json(bundle_json)
    assert verify_case_bundle(parsed).valid is True

    # Modify report markdown -> digest mismatch
    bad_report = replace(parsed, report_markdown=parsed.report_markdown + "\nTampered line")
    res_report = verify_case_bundle(bad_report)
    assert res_report.valid is False
    assert res_report.report_digest_valid is False

    # Modify manifest signature -> Ed25519 failure
    bad_sig_manifest = replace(parsed.manifest, signature_b64="A" * 88)
    bad_sig_bundle = replace(parsed, manifest=bad_sig_manifest)
    res_sig = verify_case_bundle(bad_sig_bundle)
    assert res_sig.valid is False
    assert res_sig.signature_valid is False

    # Corrupt JSON input
    with pytest.raises(ValidationError):
        parse_bundle_json("{not valid json")


@pytest.mark.integration
def test_search_filter_and_pagination(service: WorkbenchService) -> None:
    case = service.create_case(
        title="Pagination Case",
        examiner="examiner_p",
        scope="Query scale",
        description="",
    )
    for i in range(5):
        service.register_evidence(
            case_id=case.case_id,
            filename=f"item_{i}.txt",
            data=f"content-{i}".encode(),
            examiner="examiner_p",
            description=f"Artifact {i}",
        )

    p1 = service.query_evidence(case_id=case.case_id, page=1, page_size=2)
    p3 = service.query_evidence(case_id=case.case_id, page=3, page_size=2)
    assert p1.total_count == 5
    assert p1.total_pages == 3
    assert len(p1.items) == 2
    assert len(p3.items) == 1

    filtered = service.query_evidence(case_id=case.case_id, search_query="item_3")
    assert filtered.total_count == 1
    assert filtered.items[0].original_filename == "item_3.txt"
