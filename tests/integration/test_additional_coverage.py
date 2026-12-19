"""Additional coverage tests for persistence, signing, auth, services, CLI, and UI."""

from __future__ import annotations

import base64
import io
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from tests.conftest import build_sample_ooxml, build_sample_pdf, build_sample_png

from forensight.cli import main as cli_main
from forensight.domain.exceptions import (
    AuthenticationError,
    CaseNotFoundError,
    EvidenceIntegrityError,
    EvidenceNotFoundError,
    SignatureError,
    ValidationError,
)
from forensight.domain.models import EvidenceState
from forensight.forensics.audit import verify_audit_chain
from forensight.forensics.strings import extract_strings, extract_strings_from_path
from forensight.persistence.evidence_store import EvidenceStore
from forensight.security.auth import (
    ExaminerAuthenticator,
    hash_password,
    load_auth_hash_from_file,
    verify_password,
)
from forensight.security.signing import load_or_create_signing_key
from forensight.services.workbench_service import WorkbenchService


@pytest.mark.unit
def test_signing_key_env_and_error_paths(tmp_path: Path) -> None:
    raw_key = Ed25519PrivateKey.generate()
    raw_b64 = base64.b64encode(
        raw_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).decode("ascii")
    loaded_raw = load_or_create_signing_key(keys_dir=tmp_path, env_private_key_b64=raw_b64)
    assert isinstance(loaded_raw, Ed25519PrivateKey)

    pem_b64 = base64.b64encode(
        raw_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).decode("ascii")
    assert isinstance(
        load_or_create_signing_key(keys_dir=tmp_path, env_private_key_b64=pem_b64),
        Ed25519PrivateKey,
    )

    rsa_key = generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem_b64 = base64.b64encode(
        rsa_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    ).decode("ascii")
    with pytest.raises(SignatureError):
        load_or_create_signing_key(keys_dir=tmp_path, env_private_key_b64=rsa_pem_b64)

    with pytest.raises(SignatureError):
        load_or_create_signing_key(keys_dir=tmp_path, env_private_key_b64="not-valid-b64!")

    bad_file = tmp_path / "ed25519_private.pem"
    bad_file.write_bytes(b"corrupted-pem")
    with pytest.raises(SignatureError):
        load_or_create_signing_key(keys_dir=tmp_path)


@pytest.mark.unit
def test_auth_edge_cases_and_file_loading(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        hash_password("short")
    assert verify_password("", "scrypt$16384$8$1$aa$bb") is False
    assert verify_password("password123", "scrypt$1$8$1$YWFhYWFhYWE=$YWFh") is False
    assert verify_password("password123", "scrypt$bad$8$1$aa$bb") is False

    auth_file = tmp_path / "auth.hash"
    assert load_auth_hash_from_file(auth_file) is None
    digest = hash_password("ValidPassphrase!2026")
    auth_file.write_text(digest, encoding="utf-8")
    assert load_auth_hash_from_file(auth_file) == digest

    no_hash_auth = ExaminerAuthenticator(enabled=True, username="ex", password_hash=None)
    with pytest.raises(AuthenticationError):
        no_hash_auth.authenticate("ex", "anything")

    disabled_auth = ExaminerAuthenticator(enabled=False, username="ex", password_hash=None)
    assert disabled_auth.authenticate("", "") == "ex"


@pytest.mark.integration
def test_evidence_store_stream_and_post_move_rehash_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = EvidenceStore(tmp_path / "store", max_upload_bytes=1024)
    name, sha, size = store.ingest_stream("EVD-STREAM1", io.BytesIO(b"stream-payload"))
    assert name == "EVD-STREAM1.bin"
    assert size == 14
    assert len(sha) == 64
    assert store.read_evidence_bytes(name) == b"stream-payload"

    with pytest.raises(ValidationError):
        store.ingest_bytes("EVD-STREAM1", b"duplicate")
    with pytest.raises(ValidationError):
        store.ingest_bytes("!!!", b"bad-id")
    with pytest.raises(ValidationError):
        store.resolve_evidence_path("../escape.bin")
    with pytest.raises(EvidenceNotFoundError):
        store.resolve_evidence_path("EVD-MISSING.bin")

    monkeypatch.setattr(
        "forensight.persistence.evidence_store.hash_file_sha256", lambda _: "0" * 64
    )
    with pytest.raises(EvidenceIntegrityError):
        store.ingest_bytes("EVD-CORRUPT", b"payload")
    assert not (tmp_path / "store" / "EVD-CORRUPT.bin").exists()


@pytest.mark.integration
def test_workbench_service_inspection_strings_manifest_and_cli_errors(
    service: WorkbenchService, tmp_path: Path
) -> None:
    png = build_sample_png()
    rep = service.inspect_uploaded_file(filename="sample.png", data=png)
    assert rep.detected_type == "PNG Image"

    sres = service.extract_uploaded_strings(
        filename="sample.bin", data=b"HelloToken123\x00\x01", min_length=4
    )
    assert "HelloToken123" in sres.ascii_strings

    entries = service.generate_hash_manifest([("a.bin", b"aaa"), ("b.bin", b"bbb")])
    assert len(entries) == 2
    with pytest.raises(ValidationError):
        service.generate_hash_manifest([])

    with pytest.raises(ValidationError):
        service.create_case(title="", examiner="ex", scope="s", description="")
    with pytest.raises(CaseNotFoundError):
        service.get_case("CASE-DOES-NOT-EXIST")

    case = service.create_case(title="C1", examiner="ex", scope="s", description="d")
    assert service.list_cases().total_count == 1
    assert service.list_audit_events(case_id=case.case_id).total_count == 1
    with pytest.raises(ValidationError):
        service.log_examiner_note(case_id=case.case_id, evidence_id=None, actor="ex", note="   ")
    with pytest.raises(ValidationError):
        service.register_evidence(
            case_id=case.case_id, filename="a.txt", data=b"x", examiner="  ", description=""
        )

    assert verify_audit_chain([]).valid is True
    assert extract_strings(b"ABCD" * 100, min_length=4, max_seconds=0.0).truncated is True
    empty_file = tmp_path / "empty.bin"
    empty_file.write_bytes(b"")
    assert extract_strings_from_path(empty_file).total_found == 0

    # CLI verify failure and non-loopback host rejection
    assert cli_main(["verify", str(tmp_path / "nonexistent.json")]) == 2
    assert cli_main(["run", "--host", "0.0.0.0"]) == 2


@pytest.mark.ui
def test_ui_components_and_view_rendering_direct(
    service: WorkbenchService, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Smoke-verify UI helpers and view modules directly with streamlit context."""
    from streamlit.testing.v1 import AppTest

    # Run AppTest across views exercising interactive controls in each module
    home = service.config.base_dir
    monkeypatch.setenv("FORENSIGHT_HOME", str(home))
    monkeypatch.delenv("FORENSIGHT_AUTH_ENABLED", raising=False)

    at = AppTest.from_file(
        str(Path(__file__).resolve().parents[2] / "src" / "forensight" / "ui" / "app.py"),
        default_timeout=45,
    )
    at.run()

    # Exercise Module 2 tabs: Compare & Identify & Manifest
    at.sidebar.radio[0].set_value("Hash Laboratory").run()
    at.text_input[0].set_value("a" * 64)
    at.text_input[1].set_value("a" * 64)
    at.button[1].click().run()
    assert any("MATCH:" in s.value for s in at.success)

    at.text_input[3].set_value("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    at.button[3].click().run()
    assert not at.exception

    # Exercise Module 3: CTF challenge submission
    at.sidebar.radio[0].set_value("CTF & Encoding Lab").run()
    at.text_input[0].set_value("flag{base64_telemetry_clean}")
    at.button[1].click().run()
    assert any("Verified!" in s.value for s in at.success)

    # Also validate render_metadata_report directly against OOXML/PDF/PNG reports
    from forensight.forensics.inspection import inspect_bytes

    assert inspect_bytes(filename="doc.docx", data=build_sample_ooxml()).detected_type.startswith(
        "OOXML"
    )
    assert (
        inspect_bytes(filename="doc.pdf", data=build_sample_pdf()).detected_type == "PDF Document"
    )
    assert EvidenceState.VERIFIED == "verified"
