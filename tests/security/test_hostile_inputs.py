"""Security boundary tests: hostile inputs, zip bombs, XXE, path traversal, auth, rate limits."""

from __future__ import annotations

import io
import zipfile

import pytest
from PIL import Image
from tests.conftest import build_sample_ooxml

from forensight.config import DEFAULT_MAX_UPLOAD_BYTES, resolve_bind_host
from forensight.domain.exceptions import (
    AuthenticationError,
    RateLimitError,
    SecurityLimitError,
    ValidationError,
    ZipBombError,
)
from forensight.forensics.inspection import inspect_bytes
from forensight.security.auth import ExaminerAuthenticator, hash_password, verify_password
from forensight.security.validation import (
    OperationRateLimiter,
    ensure_within_directory,
    redact_path_for_ui,
    sanitize_filename,
)
from forensight.services.workbench_service import WorkbenchService


@pytest.mark.security
@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "   ",
        "../secret.txt",
        "..\\secret.txt",
        "dir/file.txt",
        "dir\\file.txt",
        "file\x00.png",
        "file\nname.txt",
        "CON.txt",
        "NUL",
        "COM1.log",
        ".",
        "..",
        "a" * 256,
    ],
)
def test_filename_sanitization_blocks_hostile_names(bad_name: str) -> None:
    with pytest.raises(ValidationError):
        sanitize_filename(bad_name)


@pytest.mark.security
def test_empty_and_oversized_files_rejected(service: WorkbenchService) -> None:
    with pytest.raises(ValidationError):
        service.inspect_uploaded_file(filename="empty.bin", data=b"")

    oversized = b"A" * (DEFAULT_MAX_UPLOAD_BYTES + 1)
    with pytest.raises(SecurityLimitError):
        service.inspect_uploaded_file(filename="huge.bin", data=oversized)


@pytest.mark.security
def test_zip_bomb_member_count_uncompressed_and_ratio_guards() -> None:
    # 1. Excessive member count (>256)
    buf_many = io.BytesIO()
    with zipfile.ZipFile(buf_many, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for i in range(260):
            zf.writestr(f"m_{i}.txt", "x")
    with pytest.raises(ZipBombError):
        inspect_bytes(filename="many.zip", data=buf_many.getvalue())

    # 2. High compression ratio (>50x on >64 KiB member)
    buf_ratio = io.BytesIO()
    with zipfile.ZipFile(buf_ratio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
    with pytest.raises(ZipBombError):
        inspect_bytes(filename="ratio.zip", data=buf_ratio.getvalue())

    # 3. Uncompressed total exceeding configurable limit
    buf_uncomp = io.BytesIO()
    with zipfile.ZipFile(buf_uncomp, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("part.bin", b"A" * (200 * 1024))
    with pytest.raises(ZipBombError):
        inspect_bytes(
            filename="uncomp.zip",
            data=buf_uncomp.getvalue(),
            zip_max_uncompressed_bytes=100 * 1024,
        )


@pytest.mark.security
def test_xxe_billion_laughs_in_ooxml_blocked_by_defusedxml() -> None:
    xxe_xml = (
        b'<?xml version="1.0"?>'
        b"<!DOCTYPE lolz ["
        b'<!ENTITY lol "lol">'
        b'<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
        b"]>"
        b"<cp:coreProperties><dc:title>&lol2;</dc:title></cp:coreProperties>"
    )
    malicious_docx = build_sample_ooxml(kind="docx", core_xml_override=xxe_xml)
    report = inspect_bytes(filename="xxe.docx", data=malicious_docx)
    assert any("Rejected or malformed XML" in n for n in report.parser_notes)


@pytest.mark.security
def test_pillow_decompression_bomb_blocked() -> None:
    img = Image.new("RGB", (4000, 4000), color=(0, 0, 0))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    with pytest.raises(SecurityLimitError):
        inspect_bytes(
            filename="bomb.png",
            data=buf.getvalue(),
            max_image_pixels=1_000_000,
        )


@pytest.mark.security
def test_corrupted_archives_malformed_images_and_invalid_encodings() -> None:
    bad_zip = inspect_bytes(filename="bad.zip", data=b"PK\x03\x04corrupted_tail")
    assert any("Archive structure could not be parsed" in n for n in bad_zip.parser_notes)

    bad_jpg = inspect_bytes(filename="bad.jpg", data=b"\xff\xd8\xff\xe0not_really_jpeg")
    assert any("Image header could not be parsed" in n for n in bad_jpg.parser_notes)

    bad_pdf = inspect_bytes(filename="bad.pdf", data=b"%PDF-1.4\n\xff\xfe\x00broken")
    assert bad_pdf.detected_type == "PDF Document"


@pytest.mark.security
def test_loopback_bind_enforcement() -> None:
    assert resolve_bind_host("127.0.0.1", allow_non_loopback=False) == "127.0.0.1"
    assert resolve_bind_host("localhost", allow_non_loopback=False) == "localhost"
    with pytest.raises(SecurityLimitError):
        resolve_bind_host("0.0.0.0", allow_non_loopback=False)
    assert resolve_bind_host("0.0.0.0", allow_non_loopback=True) == "0.0.0.0"


@pytest.mark.security
def test_scrypt_auth_and_rate_limiter_and_path_redaction() -> None:
    digest = hash_password("StrongPassphrase!2026")
    assert verify_password("StrongPassphrase!2026", digest) is True
    assert verify_password("wrong-pass", digest) is False
    assert verify_password("x", "malformed$hash") is False

    auth = ExaminerAuthenticator(enabled=True, username="analyst1", password_hash=digest)
    assert auth.authenticate("analyst1", "StrongPassphrase!2026") == "analyst1"
    with pytest.raises(AuthenticationError):
        auth.authenticate("analyst1", "bad-pass")

    limiter = OperationRateLimiter(window_seconds=10.0, max_calls=2)
    limiter.check_and_record("op")
    limiter.check_and_record("op")
    with pytest.raises(RateLimitError):
        limiter.check_and_record("op")

    redacted = redact_path_for_ui(r"Error reading C:\Users\alice\secret\file.bin")
    assert "C:\\Users" not in redacted
    assert "<restricted-path>" in redacted

    with pytest.raises(ValidationError):
        sanitize_filename(123)  # type: ignore[arg-type]

    from pathlib import Path

    with pytest.raises(SecurityLimitError):
        ensure_within_directory(Path("/tmp/safe"), Path("/tmp/other/escape.bin"))
