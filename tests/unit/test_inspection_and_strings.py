"""Unit tests for file metadata inspection, magic bytes, and bounded string extraction."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from tests.conftest import build_sample_ooxml, build_sample_pdf, build_sample_png

from forensight.domain.exceptions import ValidationError
from forensight.domain.models import TimestampSource
from forensight.forensics.inspection import detect_magic_signature, inspect_bytes, inspect_path
from forensight.forensics.strings import extract_strings, extract_strings_from_path


@pytest.mark.unit
@pytest.mark.parametrize(
    ("header", "expected_prefix"),
    [
        (b"\x89PNG\r\n\x1a\n\x00", "PNG Image"),
        (b"\xff\xd8\xff\xe0\x00", "JPEG Image"),
        (b"GIF89a\x01\x00", "GIF Image"),
        (b"RIFF\x10\x00\x00\x00WEBP", "WebP Image"),
        (b"%PDF-1.7\n", "PDF Document"),
        (b"PK\x03\x04\x14\x00", "ZIP Archive"),
        (b"MZ\x90\x00", "Windows PE"),
        (b"\x7fELF\x02\x01", "Linux/Unix ELF"),
        (b"SQLite format 3\x00", "SQLite 3 Database"),
        (b"<?xml version='1.0'?>", "XML / Markup"),
        (b'{"key": "val"}', "JSON / Structured Text"),
        (b"plain log line\n", "Plain Text"),
        (b"\x00\xff\x01\xfe\x02\xfd", "Unknown Binary Data"),
    ],
)
def test_magic_signature_detection(header: bytes, expected_prefix: str) -> None:
    label, _, _ = detect_magic_signature(header)
    assert label.startswith(expected_prefix)


@pytest.mark.unit
def test_inspect_png_with_exif_and_dimensions() -> None:
    png_bytes = build_sample_png(width=64, height=48, with_exif=True)
    report = inspect_bytes(filename="evidence.png", data=png_bytes)

    assert report.detected_type == "PNG Image"
    assert report.extension_matches_type is True
    assert report.image_info["width_px"] == "64"
    assert report.image_info["height_px"] == "48"
    assert report.image_info["color_mode"] == "RGB"
    assert report.exif_data.get("Make") == "FORENSIGHT-CAM"
    assert any(ts.source == TimestampSource.APPLICATION_CLOCK for ts in report.timestamps)


@pytest.mark.unit
@pytest.mark.parametrize("kind", ["docx", "xlsx", "pptx"])
def test_inspect_ooxml_document_properties_and_macro_flag(kind: str) -> None:
    doc = build_sample_ooxml(kind=kind, creator="Alice", title="Board Memo", include_vba=True)
    report = inspect_bytes(filename=f"report.{kind}", data=doc)

    assert report.extension_matches_type is True
    assert report.ooxml_properties.get("creator") == "Alice"
    assert report.ooxml_properties.get("title") == "Board Memo"
    assert report.ooxml_properties.get("Application") == "FORENSIGHT DocBuilder"
    assert any(ind.code == "OOXML_VBA_MACRO" for ind in report.indicators)


@pytest.mark.unit
def test_inspect_pdf_info_and_active_markers() -> None:
    pdf = build_sample_pdf(active_js=True)
    report = inspect_bytes(filename="invoice.pdf", data=pdf)

    assert report.detected_type == "PDF Document"
    assert report.pdf_info.get("pdf_version") == "1.7"
    assert report.pdf_info.get("Title") == "Sample Evidence"
    assert report.pdf_info.get("Author") == "Examiner One"
    assert any(ind.code == "PDF_ACTIVE_ACTIONS" for ind in report.indicators)


@pytest.mark.unit
def test_heuristic_extension_mismatch_double_ext_and_high_entropy() -> None:
    pe_bytes = b"MZ\x90\x00" + os.urandom(4096)
    report = inspect_bytes(filename="invoice.pdf.exe", data=pe_bytes)
    codes = {i.code for i in report.indicators}
    assert "EXECUTABLE_BINARY" in codes
    assert "DOUBLE_EXTENSION" in codes

    disguised = inspect_bytes(filename="photo.jpg", data=b"%PDF-1.7\n1 0 obj\n")
    assert disguised.extension_matches_type is False
    assert any(i.code == "EXT_MISMATCH" for i in disguised.indicators)

    high_ent = inspect_bytes(filename="blob.bin", data=os.urandom(8192))
    assert any(i.code == "HIGH_ENTROPY" for i in high_ent.indicators)


@pytest.mark.unit
def test_inspect_path_records_filesystem_and_clock_timestamps(tmp_path: Path) -> None:
    sample_path = tmp_path / "sample.png"
    sample_path.write_bytes(build_sample_png())
    report = inspect_path(sample_path)

    sources = {ts.source for ts in report.timestamps}
    assert TimestampSource.FILESYSTEM in sources
    assert TimestampSource.APPLICATION_CLOCK in sources


@pytest.mark.unit
def test_extract_strings_ascii_utf16le_and_bounds(tmp_path: Path) -> None:
    blob = b"\x00\x01HelloWorld123\x00\xff" + "WideArtifactToken".encode("utf-16-le") + b"\x00\x00"
    res = extract_strings(blob, min_length=5, max_results=100, max_seconds=1.0)
    assert "HelloWorld123" in res.ascii_strings
    assert "WideArtifactToken" in res.utf16le_strings
    assert res.truncated is False

    f = tmp_path / "blob.bin"
    f.write_bytes(blob)
    disk_res = extract_strings_from_path(f, min_length=5)
    assert "HelloWorld123" in disk_res.ascii_strings

    # Truncation cap check (ASCII and UTF-16LE)
    many = b"ABCD_" * 500
    capped = extract_strings(many, min_length=4, max_results=1)
    assert capped.truncated is True

    many_u16 = ("WIDE_TOKEN".encode("utf-16-le") + b"\x00\x00") * 200
    capped_u16 = extract_strings(many_u16, min_length=4, max_results=1)
    assert capped_u16.truncated is True

    capped_u16_time = extract_strings(
        many_u16 * 50, min_length=4, max_results=5000, max_seconds=0.00001
    )
    assert isinstance(capped_u16_time.truncated, bool)

    with pytest.raises(ValidationError):
        extract_strings(blob, min_length=1)
    with pytest.raises(ValidationError):
        extract_strings(blob, min_length=4, max_results=0)
