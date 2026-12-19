"""Shared pytest fixtures and synthetic benign/hostile artifact builders."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from PIL import Image

from forensight.config import ForensightConfig
from forensight.services.workbench_service import WorkbenchService


@pytest.fixture
def tmp_config(tmp_path: Path) -> ForensightConfig:
    """Return an isolated ForensightConfig rooted in tmp_path."""
    base = tmp_path / "forensight_data"
    return ForensightConfig(
        base_dir=base,
        db_path=base / "forensight.db",
        evidence_dir=base / "evidence_store",
        keys_dir=base / ".keys",
        rate_limit_max_calls=100,
    )


@pytest.fixture
def service(tmp_config: ForensightConfig) -> WorkbenchService:
    """Return an initialized WorkbenchService backed by temporary storage."""
    return WorkbenchService(config=tmp_config)


def build_sample_png(*, width: int = 32, height: int = 24, with_exif: bool = True) -> bytes:
    """Build a valid in-memory PNG image with optional EXIF metadata."""
    img = Image.new("RGB", (width, height), color=(16, 35, 68))
    buf = io.BytesIO()
    if with_exif:
        exif = img.getexif()
        exif[0x010F] = "FORENSIGHT-CAM"
        exif[0x0131] = "FORENSIGHT Test Generator"
        img.save(buf, format="PNG", exif=exif)
    else:
        img.save(buf, format="PNG")
    return buf.getvalue()


def build_sample_ooxml(
    *,
    kind: str = "docx",
    creator: str = "Analyst A",
    title: str = "Incident Triage",
    include_vba: bool = False,
    core_xml_override: bytes | None = None,
) -> bytes:
    """Build a minimal valid OOXML container (DOCX/XLSX/PPTX) in memory."""
    prefix_map = {"docx": "word", "xlsx": "xl", "pptx": "ppt"}
    folder = prefix_map[kind]
    buf = io.BytesIO()
    core_xml = (
        core_xml_override
        or (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            "<cp:coreProperties "
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            f"<dc:title>{title}</dc:title>"
            f"<dc:creator>{creator}</dc:creator>"
            "</cp:coreProperties>"
        ).encode()
    )
    app_xml = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
        b"<Application>FORENSIGHT DocBuilder</Application>"
        b"</Properties>"
    )

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr(f"{folder}/document.xml", "<doc>Sample</doc>")
        zf.writestr("docProps/core.xml", core_xml)
        zf.writestr("docProps/app.xml", app_xml)
        if include_vba:
            zf.writestr(f"{folder}/vbaProject.bin", b"VBA_MARKER_DUMMY")
    return buf.getvalue()


def build_sample_pdf(*, active_js: bool = False) -> bytes:
    """Build a minimal bounded PDF header/info object for parser testing."""
    extra = b"\n/OpenAction << /S /JavaScript /JS (app.alert) >>\n" if active_js else b"\n"
    return (
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        b"2 0 obj\n<< /Title (Sample Evidence) /Author (Examiner One) "
        b"/Producer (FORENSIGHT PDF) /CreationDate (D:20261218120000Z) >>\nendobj\n"
        + extra
        + b"%%EOF\n"
    )
