"""Streamlit AppTest UI smoke tests covering all four modules and auth gate."""

from __future__ import annotations

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from forensight.security.auth import hash_password

APP_PATH = str(Path(__file__).resolve().parents[2] / "src" / "forensight" / "ui" / "app.py")


@pytest.mark.ui
def test_ui_boots_and_navigates_all_four_modules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORENSIGHT_HOME", str(tmp_path / "ui_data"))
    monkeypatch.delenv("FORENSIGHT_AUTH_ENABLED", raising=False)
    monkeypatch.delenv("FORENSIGHT_AUTH_HASH", raising=False)

    at = AppTest.from_file(APP_PATH, default_timeout=45)
    at.run()
    assert not at.exception
    assert any("Module 1 // Metadata" in h.value for h in at.header)

    # Module 2: Hash Laboratory -> Text hashing, manifest parse, and controlled lookup
    at.sidebar.radio[0].set_value("Hash Laboratory").run()
    assert not at.exception
    assert any("Module 2 // Hash Laboratory" in h.value for h in at.header)
    at.text_area[0].set_value("forensight-ui-smoke").run()
    at.button[0].click().run()
    assert not at.exception
    at.text_area[1].set_value(
        "filename,byte_size,md5,sha1,sha256\n"
        "sample.txt,12,"
        "d41d8cd98f00b204e9800998ecf8427e,"
        "da39a3ee5e6b4b0d3255bfef95601890afd80709,"
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    for btn in at.button:
        if btn.label == "Validate & Parse Manifest":
            btn.click().run()
            break
    assert any("Validated 1 manifest" in s.value for s in at.success)

    # Module 3: CTF & Encoding Lab -> multiple transforms
    at.sidebar.radio[0].set_value("CTF & Encoding Lab").run()
    assert not at.exception
    assert any("Module 3 // CTF & Encoding Lab" in h.value for h in at.header)
    for op_name, val in [
        ("Base64 Encode", "hello"),
        ("Hex Encode", "hi"),
        ("Binary Encode (8-bit)", "A"),
        ("URL Encode", "a=1&b=2"),
        ("ROT13", "flag{test}"),
        ("Caesar Shift", "abc"),
        ("Caesar Brute-Force Inspector (0-25)", "abc"),
        ("Controlled XOR", "242e2325"),
        ("String & Entropy Inspector", "forensight"),
    ]:
        at.selectbox[0].set_value(op_name).run()
        at.text_area[0].set_value(val).run()
        at.button[0].click().run()
        assert not at.exception

    # Module 4: Evidence Workspace -> Create Case interaction
    at.sidebar.radio[0].set_value("Evidence Workspace").run()
    assert not at.exception
    assert any("Module 4 // Evidence Workspace" in h.value for h in at.header)
    at.text_input[0].set_value("UI Smoke Case")
    at.text_input[2].set_value("Smoke test scope")
    at.button[0].click().run()
    assert not at.exception
    assert any("Case initialized:" in s.value for s in at.success)

    # Register evidence via service then run UI Verify/Examine/Timeline/Report/Recovery
    svc = at.session_state["forensight_service"]
    case_id = at.session_state["active_case_id"]
    from tests.conftest import build_sample_png

    svc.register_evidence(
        case_id=case_id,
        filename="ui_sample.png",
        data=build_sample_png(),
        examiner="examiner",
        description="UI test artifact",
    )
    at.run()
    assert not at.exception

    # Click Verify Integrity, Examine (Read-Only), Verify Audit Chain, Build Export, Consistency
    for btn in at.button:
        if btn.label in {
            "Verify Integrity",
            "Examine (Read-Only)",
            "Verify Audit Chain Integrity",
            "Build & Sign Export Bundle (Ed25519)",
            "Run Consistency Diagnostics",
        }:
            btn.click().run()
            assert not at.exception


@pytest.mark.ui
def test_ui_components_and_cache_helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise UI metadata renderer, error redaction, and SHA-256 cache wrappers."""
    from tests.conftest import build_sample_ooxml, build_sample_pdf, build_sample_png

    from forensight.domain.exceptions import ValidationError
    from forensight.ui.cache import (
        cached_extract_strings,
        cached_hash_bytes,
        cached_inspect_bytes,
        sha256_cache_key,
    )
    from forensight.ui.components import render_metadata_report, render_safe_error

    monkeypatch.setenv("FORENSIGHT_HOME", str(tmp_path / "comp_data"))
    png = build_sample_png()
    key = sha256_cache_key(png)
    assert cached_hash_bytes(key, png).sha256 == key
    rep_png = cached_inspect_bytes(key, "sample.png", png)
    rep_pdf = cached_inspect_bytes(
        sha256_cache_key(build_sample_pdf(active_js=True)),
        "sample.pdf",
        build_sample_pdf(active_js=True),
    )
    rep_docx = cached_inspect_bytes(
        sha256_cache_key(build_sample_ooxml(include_vba=True)),
        "sample.docx",
        build_sample_ooxml(include_vba=True),
    )
    sres = cached_extract_strings(key, b"TokenString1234", min_length=4)
    assert "TokenString1234" in sres.ascii_strings

    render_metadata_report(rep_png)
    render_metadata_report(rep_pdf)
    render_metadata_report(rep_docx)
    render_safe_error(ValidationError("raw", user_message=r"Failed on C:\Users\x\secret.bin"))
    render_safe_error(RuntimeError("unexpected"))


@pytest.mark.ui
def test_ui_auth_gate_unlocks_with_valid_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FORENSIGHT_HOME", str(tmp_path / "auth_data"))
    monkeypatch.setenv("FORENSIGHT_AUTH_ENABLED", "1")
    monkeypatch.setenv("FORENSIGHT_AUTH_USER", "lead_analyst")
    monkeypatch.setenv("FORENSIGHT_AUTH_HASH", hash_password("TestPassphrase!99"))

    at = AppTest.from_file(APP_PATH, default_timeout=45)
    at.run()
    assert not at.exception
    assert any("Examiner Sign-In Required" in sh.value for sh in at.subheader)

    # Wrong password stays locked with error
    at.text_input[1].set_value("wrong-pass")
    at.button[0].click().run()
    assert len(at.error) == 1

    # Valid password unlocks workbench
    at.text_input[1].set_value("TestPassphrase!99")
    at.button[0].click().run()
    assert not at.exception
    assert any("Module 1 // Metadata" in h.value for h in at.header)
