"""Bounded magic-byte, metadata, EXIF, OOXML, PDF, and heuristic file inspection."""

from __future__ import annotations

import contextlib
import hashlib
import io
import math
import re
import time
import warnings
import zipfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from defusedxml import ElementTree as DefusedET
from PIL import ExifTags, Image, UnidentifiedImageError

from forensight.config import (
    DEFAULT_MAX_IMAGE_PIXELS,
    DEFAULT_MAX_UPLOAD_BYTES,
    DEFAULT_ZIP_MAX_MEMBERS,
    DEFAULT_ZIP_MAX_RATIO,
    DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES,
)
from forensight.domain.exceptions import SecurityLimitError, ZipBombError
from forensight.domain.models import (
    IndicatorFinding,
    MetadataReport,
    TimestampRecord,
    TimestampSource,
)
from forensight.forensics.hashing import CHUNK_SIZE
from forensight.security.validation import sanitize_filename, validate_byte_size

MAX_OOXML_XML_BYTES = 512 * 1024  # 512 KiB max per XML property part
MAX_PDF_SCAN_BYTES = 256 * 1024  # 256 KiB header/trailer bounded slice

_MAGIC_SIGNATURES: tuple[tuple[bytes, str, str, tuple[str, ...]], ...] = (
    (b"\x89PNG\r\n\x1a\n", "PNG Image", "image/png", (".png",)),
    (b"\xff\xd8\xff", "JPEG Image", "image/jpeg", (".jpg", ".jpeg", ".jpe")),
    (b"GIF87a", "GIF Image (87a)", "image/gif", (".gif",)),
    (b"GIF89a", "GIF Image (89a)", "image/gif", (".gif",)),
    (b"BM", "BMP Image", "image/bmp", (".bmp",)),
    (b"II*\x00", "TIFF Image (Little-Endian)", "image/tiff", (".tif", ".tiff")),
    (b"MM\x00*", "TIFF Image (Big-Endian)", "image/tiff", (".tif", ".tiff")),
    (b"%PDF-", "PDF Document", "application/pdf", (".pdf",)),
    (
        b"PK\x03\x04",
        "ZIP Archive / OOXML Container",
        "application/zip",
        (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".odt"),
    ),
    (b"PK\x05\x06", "ZIP Archive (Empty)", "application/zip", (".zip",)),
    (b"\x1f\x8b\x08", "GZIP Compressed Data", "application/gzip", (".gz", ".tgz")),
    (b"BZh", "BZIP2 Compressed Data", "application/x-bzip2", (".bz2",)),
    (b"\xfd7zXZ\x00", "XZ Compressed Data", "application/x-xz", (".xz",)),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive", "application/x-7z-compressed", (".7z",)),
    (b"Rar!\x1a\x07", "RAR Archive", "application/vnd.rar", (".rar",)),
    (
        b"SQLite format 3\x00",
        "SQLite 3 Database",
        "application/vnd.sqlite3",
        (".db", ".sqlite", ".sqlite3"),
    ),
    (
        b"MZ",
        "Windows PE / DOS Executable",
        "application/vnd.microsoft.portable-executable",
        (".exe", ".dll", ".sys", ".scr", ".ocx"),
    ),
    (b"\x7fELF", "Linux/Unix ELF Binary", "application/x-elf", ("", ".elf", ".so", ".bin")),
)

_PDF_INFO_KEYS: tuple[str, ...] = (
    "Title",
    "Author",
    "Subject",
    "Keywords",
    "Creator",
    "Producer",
    "CreationDate",
    "ModDate",
)
_PDF_KV_PATTERNS: dict[str, re.Pattern[bytes]] = {
    key: re.compile(rf"/{key}\s*\(([^()\\]{{0,240}}(?:\\.[^()\\]{{0,240}})*)\)".encode("ascii"))
    for key in _PDF_INFO_KEYS
}
_PDF_ACTIVE_MARKERS: tuple[bytes, ...] = (b"/JavaScript", b"/JS", b"/OpenAction", b"/Launch")
_TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".txt",
        ".log",
        ".csv",
        ".json",
        ".xml",
        ".html",
        ".htm",
        ".md",
        ".py",
        ".ps1",
        ".sh",
        ".yaml",
        ".yml",
    }
)
_EXEC_EXTENSIONS: frozenset[str] = frozenset(
    {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js"}
)


def detect_magic_signature(header: bytes) -> tuple[str, str, tuple[str, ...]]:
    """Identify file format from leading magic bytes only (no full-file read)."""
    if len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP":
        return ("WebP Image", "image/webp", (".webp",))

    for magic, label, mime, exts in _MAGIC_SIGNATURES:
        if header.startswith(magic):
            return (label, mime, exts)

    stripped = header.lstrip(b"\xef\xbb\xbf\r\n\t ")
    if stripped.startswith((b"<?xml", b"<svg", b"<!DOCTYPE", b"<html")):
        return ("XML / Markup Document", "application/xml", (".xml", ".svg", ".html", ".htm"))
    if stripped.startswith((b"{", b"[")):
        return ("JSON / Structured Text", "application/json", (".json", ".txt"))

    if header and _looks_like_text(header):
        return ("Plain Text / ASCII-UTF8", "text/plain", tuple(_TEXT_EXTENSIONS))

    return ("Unknown Binary Data", "application/octet-stream", ())


def _looks_like_text(sample: bytes) -> bool:
    if b"\x00" in sample:
        return False
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126 or b >= 128)
    return (printable / max(1, len(sample))) >= 0.90


def _shannon_entropy(sample: bytes) -> float:
    if not sample:
        return 0.0
    counts = Counter(sample)
    length = len(sample)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def _inspect_image(
    stream: BinaryIO,
    *,
    max_image_pixels: int,
) -> tuple[dict[str, str], dict[str, str], list[str]]:
    image_info: dict[str, str] = {}
    exif_data: dict[str, str] = {}
    notes: list[str] = []

    previous_limit = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = max_image_pixels
    stream.seek(0)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(stream) as img:
                image_info["format"] = str(img.format or "Unknown")
                image_info["width_px"] = str(img.width)
                image_info["height_px"] = str(img.height)
                image_info["color_mode"] = str(img.mode)
                image_info["pixel_count"] = str(img.width * img.height)

                raw_exif = img.getexif()
                if raw_exif:
                    for tag_id, value in raw_exif.items():
                        tag_name = str(ExifTags.TAGS.get(tag_id, f"Tag_{tag_id}"))
                        rendered = str(value)
                        if len(rendered) > 160:
                            rendered = f"{rendered[:157]}..."
                        exif_data[tag_name] = rendered
                    with contextlib.suppress(Exception):
                        gps_ifd = raw_exif.get_ifd(0x8825)
                        if gps_ifd:
                            exif_data["GPSInfo_Tags"] = ", ".join(
                                str(ExifTags.GPSTAGS.get(k, k)) for k in gps_ifd
                            )
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise SecurityLimitError(
            f"Image exceeds safe pixel ceiling ({max_image_pixels} pixels): {exc}",
            user_message=(
                f"Image rejected by decompression-bomb protection "
                f"(exceeds {max_image_pixels:,} pixel ceiling)."
            ),
        ) from exc
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        notes.append(f"Image header could not be parsed cleanly: {type(exc).__name__}.")
    finally:
        Image.MAX_IMAGE_PIXELS = previous_limit

    return image_info, exif_data, notes


def _validate_zip_safety(
    zf: zipfile.ZipFile,
    *,
    max_members: int,
    max_uncompressed: int,
    max_ratio: float,
) -> list[zipfile.ZipInfo]:
    infos = zf.infolist()
    if len(infos) > max_members:
        raise ZipBombError(
            f"Archive contains {len(infos)} entries (limit {max_members}).",
            user_message=(
                f"Archive rejected by zip-bomb guard: {len(infos)} members "
                f"exceeds limit of {max_members}."
            ),
        )

    total_uncompressed = 0
    for info in infos:
        if info.file_size < 0 or info.compress_size < 0:
            raise ZipBombError(
                "Archive member reports negative size.",
                user_message="Archive header contains invalid negative sizes.",
            )
        total_uncompressed += info.file_size
        if total_uncompressed > max_uncompressed:
            raise ZipBombError(
                f"Archive uncompressed size {total_uncompressed} exceeds {max_uncompressed}.",
                user_message=(
                    f"Archive rejected by zip-bomb guard: total uncompressed size "
                    f"exceeds {max_uncompressed // (1024 * 1024)} MiB."
                ),
            )
        if info.file_size > 65536:
            denom = max(1, info.compress_size)
            ratio = info.file_size / denom
            if ratio > max_ratio:
                raise ZipBombError(
                    f"Archive member compression ratio {ratio:.1f}x exceeds {max_ratio:.1f}x.",
                    user_message=(
                        f"Archive rejected by zip-bomb guard: compression ratio {ratio:.1f}x "
                        f"exceeds safety ceiling ({max_ratio:.0f}x)."
                    ),
                )
    return infos


def _read_bounded_zip_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    with zf.open(info, "r") as member:
        chunk = member.read(limit + 1)
    if len(chunk) > limit:
        raise ZipBombError(
            f"Archive XML member '{info.filename}' exceeded {limit} bytes.",
            user_message="Archive metadata XML exceeds safe size limit.",
        )
    return chunk


def _inspect_ooxml_or_zip(
    stream: BinaryIO,
    *,
    zip_max_members: int,
    zip_max_uncompressed: int,
    zip_max_ratio: float,
) -> tuple[str | None, dict[str, str], bool, list[str]]:
    props: dict[str, str] = {}
    notes: list[str] = []
    has_vba_macros = False
    ooxml_subtype: str | None = None

    stream.seek(0)
    try:
        with zipfile.ZipFile(stream, "r") as zf:
            infos = _validate_zip_safety(
                zf,
                max_members=zip_max_members,
                max_uncompressed=zip_max_uncompressed,
                max_ratio=zip_max_ratio,
            )
            names = {info.filename for info in infos}
            info_map = {info.filename: info for info in infos}

            if any(n.startswith("word/") for n in names):
                ooxml_subtype = "OOXML Word Document (DOCX)"
            elif any(n.startswith("xl/") for n in names):
                ooxml_subtype = "OOXML Excel Workbook (XLSX)"
            elif any(n.startswith("ppt/") for n in names):
                ooxml_subtype = "OOXML PowerPoint Presentation (PPTX)"

            if any("vbaproject.bin" in n.lower() for n in names):
                has_vba_macros = True

            props["archive_member_count"] = str(len(infos))
            props["archive_uncompressed_bytes"] = str(sum(i.file_size for i in infos))

            for prop_path in ("docProps/core.xml", "docProps/app.xml"):
                if prop_path in info_map:
                    xml_bytes = _read_bounded_zip_member(
                        zf, info_map[prop_path], MAX_OOXML_XML_BYTES
                    )
                    try:
                        root = DefusedET.fromstring(xml_bytes)
                    except Exception as exc:
                        notes.append(
                            f"Rejected or malformed XML in {prop_path}: {type(exc).__name__}."
                        )
                        continue
                    for elem in root.iter():
                        local_tag = elem.tag.split("}")[-1]
                        if elem.text and elem.text.strip():
                            props[local_tag] = elem.text.strip()[:200]
    except ZipBombError:
        raise
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        notes.append(f"Archive structure could not be parsed: {type(exc).__name__}.")

    return ooxml_subtype, props, has_vba_macros, notes


def _inspect_pdf_bounded(stream: BinaryIO, file_size: int) -> tuple[dict[str, str], bool]:
    pdf_info: dict[str, str] = {}
    stream.seek(0)
    head = stream.read(min(file_size, MAX_PDF_SCAN_BYTES))
    tail = b""
    if file_size > MAX_PDF_SCAN_BYTES:
        stream.seek(max(0, file_size - MAX_PDF_SCAN_BYTES))
        tail = stream.read(MAX_PDF_SCAN_BYTES)
    combined = head + b"\n" + tail

    version_match = re.search(rb"%PDF-(\d\.\d)", head)
    if version_match:
        pdf_info["pdf_version"] = version_match.group(1).decode("ascii", errors="replace")

    for key, pattern in _PDF_KV_PATTERNS.items():
        match = pattern.search(combined)
        if match:
            decoded = match.group(1).decode("latin-1", errors="replace").strip()
            if decoded:
                pdf_info[key] = decoded[:200]

    has_active_markers = any(marker in combined for marker in _PDF_ACTIVE_MARKERS)
    return pdf_info, has_active_markers


def inspect_stream(
    *,
    filename: str,
    stream: BinaryIO,
    byte_size: int,
    filesystem_timestamps: tuple[TimestampRecord, ...] = (),
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
    zip_max_members: int = DEFAULT_ZIP_MAX_MEMBERS,
    zip_max_uncompressed_bytes: int = DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES,
    zip_max_ratio: float = DEFAULT_ZIP_MAX_RATIO,
) -> MetadataReport:
    """Inspect an untrusted binary stream within strict bounds and safety controls."""
    start = time.perf_counter()
    clean_name, _ = sanitize_filename(filename)
    validate_byte_size(byte_size, max_upload_bytes)

    stream.seek(0)
    header = stream.read(512)
    detected_type, detected_mime, expected_exts = detect_magic_signature(header)
    magic_hex_preview = " ".join(f"{b:02x}" for b in header[:16])

    # Single-pass chunked SHA-256 + bounded 1 MiB entropy sample (no full-file copy in RAM).
    stream.seek(0)
    sha256 = hashlib.sha256()
    entropy_sample = b""
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        if not entropy_sample:
            entropy_sample = chunk[: 1024 * 1024]
        sha256.update(chunk)
    digest_sha256 = sha256.hexdigest()

    extension = Path(clean_name).suffix.lower()
    image_info: dict[str, str] = {}
    exif_data: dict[str, str] = {}
    ooxml_props: dict[str, str] = {}
    pdf_info: dict[str, str] = {}
    notes: list[str] = []
    has_vba_macros = False
    has_pdf_active = False

    if detected_mime.startswith("image/"):
        image_info, exif_data, img_notes = _inspect_image(stream, max_image_pixels=max_image_pixels)
        notes.extend(img_notes)
    elif detected_mime == "application/zip":
        subtype, ooxml_props, has_vba_macros, zip_notes = _inspect_ooxml_or_zip(
            stream,
            zip_max_members=zip_max_members,
            zip_max_uncompressed=zip_max_uncompressed_bytes,
            zip_max_ratio=zip_max_ratio,
        )
        if subtype:
            detected_type = subtype
        notes.extend(zip_notes)
    elif detected_mime == "application/pdf":
        pdf_info, has_pdf_active = _inspect_pdf_bounded(stream, byte_size)

    extension_matches = _check_extension_match(
        extension=extension,
        detected_type=detected_type,
        expected_exts=expected_exts,
    )

    indicators = _build_indicators(
        clean_name=clean_name,
        extension=extension,
        detected_type=detected_type,
        detected_mime=detected_mime,
        extension_matches=extension_matches,
        has_vba_macros=has_vba_macros,
        has_pdf_active=has_pdf_active,
        exif_data=exif_data,
        entropy=_shannon_entropy(entropy_sample),
    )

    inspection_ts = TimestampRecord(
        value_utc=datetime.now(UTC).isoformat(),
        source=TimestampSource.APPLICATION_CLOCK,
        note="Time when FORENSIGHT ran this inspection (local system clock, UTC).",
    )
    timestamps = (*filesystem_timestamps, inspection_ts)

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return MetadataReport(
        filename=clean_name,
        extension=extension or "(none)",
        byte_size=byte_size,
        sha256=digest_sha256,
        detected_type=detected_type,
        detected_mime=detected_mime,
        extension_matches_type=extension_matches,
        magic_hex_preview=magic_hex_preview,
        timestamps=timestamps,
        image_info=image_info,
        exif_data=exif_data,
        ooxml_properties=ooxml_props,
        pdf_info=pdf_info,
        indicators=tuple(indicators),
        parser_notes=tuple(notes),
        elapsed_ms=elapsed_ms,
    )


def inspect_bytes(
    *,
    filename: str,
    data: bytes,
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
    zip_max_members: int = DEFAULT_ZIP_MAX_MEMBERS,
    zip_max_uncompressed_bytes: int = DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES,
    zip_max_ratio: float = DEFAULT_ZIP_MAX_RATIO,
) -> MetadataReport:
    """Inspect an in-memory file upload safely."""
    validate_byte_size(len(data), max_upload_bytes)
    return inspect_stream(
        filename=filename,
        stream=io.BytesIO(data),
        byte_size=len(data),
        max_upload_bytes=max_upload_bytes,
        max_image_pixels=max_image_pixels,
        zip_max_members=zip_max_members,
        zip_max_uncompressed_bytes=zip_max_uncompressed_bytes,
        zip_max_ratio=zip_max_ratio,
    )


def inspect_path(
    path: Path,
    *,
    display_filename: str | None = None,
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    max_image_pixels: int = DEFAULT_MAX_IMAGE_PIXELS,
    zip_max_members: int = DEFAULT_ZIP_MAX_MEMBERS,
    zip_max_uncompressed_bytes: int = DEFAULT_ZIP_MAX_UNCOMPRESSED_BYTES,
    zip_max_ratio: float = DEFAULT_ZIP_MAX_RATIO,
) -> MetadataReport:
    """Inspect a file on disk without loading the full payload into memory."""
    stat_result = path.stat()
    fs_timestamps = (
        TimestampRecord(
            value_utc=datetime.fromtimestamp(stat_result.st_mtime, tz=UTC).isoformat(),
            source=TimestampSource.FILESYSTEM,
            note=(
                "Filesystem mtime converted to UTC. Filesystem timestamps can be altered "
                "by tools or copies and do not prove when an event occurred."
            ),
        ),
        TimestampRecord(
            value_utc=datetime.fromtimestamp(stat_result.st_ctime, tz=UTC).isoformat(),
            source=TimestampSource.FILESYSTEM,
            note=(
                "Filesystem ctime/birth metadata converted to UTC. Interpretation varies "
                "between NTFS and POSIX filesystems."
            ),
        ),
    )
    with path.open("rb") as handle:
        return inspect_stream(
            filename=display_filename or path.name,
            stream=handle,
            byte_size=stat_result.st_size,
            filesystem_timestamps=fs_timestamps,
            max_upload_bytes=max_upload_bytes,
            max_image_pixels=max_image_pixels,
            zip_max_members=zip_max_members,
            zip_max_uncompressed_bytes=zip_max_uncompressed_bytes,
            zip_max_ratio=zip_max_ratio,
        )


def _check_extension_match(
    *,
    extension: str,
    detected_type: str,
    expected_exts: tuple[str, ...],
) -> bool:
    if detected_type.startswith("OOXML Word"):
        return extension == ".docx"
    if detected_type.startswith("OOXML Excel"):
        return extension == ".xlsx"
    if detected_type.startswith("OOXML PowerPoint"):
        return extension == ".pptx"
    if not expected_exts:
        return True
    if not extension:
        return False
    return extension in expected_exts


def _build_indicators(
    *,
    clean_name: str,
    extension: str,
    detected_type: str,
    detected_mime: str,
    extension_matches: bool,
    has_vba_macros: bool,
    has_pdf_active: bool,
    exif_data: dict[str, str],
    entropy: float,
) -> list[IndicatorFinding]:
    indicators: list[IndicatorFinding] = []

    if not extension_matches:
        indicators.append(
            IndicatorFinding(
                code="EXT_MISMATCH",
                severity="HIGH",
                title="Extension vs. Magic-Byte Mismatch",
                observed_evidence=(
                    f"Filename extension is '{extension or '(none)'}', "
                    f"but leading bytes match '{detected_type}' ({detected_mime})."
                ),
                explanation=(
                    "Renamed files or disguised payloads often keep a benign extension while "
                    "carrying a different container or executable header."
                ),
            )
        )

    suffixes = Path(clean_name).suffixes
    if len(suffixes) >= 2 and suffixes[-1].lower() in _EXEC_EXTENSIONS:
        indicators.append(
            IndicatorFinding(
                code="DOUBLE_EXTENSION",
                severity="HIGH",
                title="Double Extension Ending in Executable Type",
                observed_evidence=f"Filename uses chained suffixes {''.join(suffixes)}.",
                explanation=(
                    "Double extensions (such as .pdf.exe) can mislead users when file managers "
                    "hide known trailing extensions."
                ),
            )
        )

    if detected_mime in {
        "application/vnd.microsoft.portable-executable",
        "application/x-elf",
    }:
        indicators.append(
            IndicatorFinding(
                code="EXECUTABLE_BINARY",
                severity="MEDIUM",
                title="Executable Binary Header Detected",
                observed_evidence=f"Magic bytes identify '{detected_type}'.",
                explanation=(
                    "FORENSIGHT performs static header inspection only and never executes "
                    "binaries. Handle executables in an isolated VM if dynamic review is needed."
                ),
            )
        )

    if has_vba_macros:
        indicators.append(
            IndicatorFinding(
                code="OOXML_VBA_MACRO",
                severity="HIGH",
                title="Embedded VBA Macro Project Marker",
                observed_evidence="Archive contains a 'vbaProject.bin' member.",
                explanation=(
                    "Office documents containing VBA macro storage can execute code if opened "
                    "with macros enabled; inspect macro streams safely offline."
                ),
            )
        )

    if has_pdf_active:
        indicators.append(
            IndicatorFinding(
                code="PDF_ACTIVE_ACTIONS",
                severity="MEDIUM",
                title="PDF Active Action / JavaScript Marker",
                observed_evidence=(
                    "Bounded PDF scan found /JavaScript, /JS, /OpenAction, or /Launch."
                ),
                explanation=(
                    "Active PDF action dictionaries may trigger script execution or automatic "
                    "actions in vulnerable PDF viewers."
                ),
            )
        )

    if "GPSInfo_Tags" in exif_data:
        indicators.append(
            IndicatorFinding(
                code="EXIF_GPS_PRESENT",
                severity="INFO",
                title="Embedded EXIF GPS Metadata Present",
                observed_evidence=(
                    f"Image EXIF contains GPS IFD tags ({exif_data['GPSInfo_Tags']})."
                ),
                explanation=(
                    "EXIF GPS fields may reflect capture device coordinates, though EXIF tags "
                    "can be stripped, copied, or forged and do not prove provenance."
                ),
            )
        )

    if entropy >= 7.5 and detected_mime not in {
        "image/png",
        "image/jpeg",
        "image/webp",
        "application/zip",
        "application/gzip",
        "application/x-xz",
        "application/x-7z-compressed",
    }:
        indicators.append(
            IndicatorFinding(
                code="HIGH_ENTROPY",
                severity="MEDIUM",
                title="High Byte Entropy in Leading Sample",
                observed_evidence=f"Shannon entropy measured at {entropy:.2f} bits/byte (max 8.0).",
                explanation=(
                    "High entropy outside standard compressed containers can indicate encryption, "
                    "obfuscated payloads, or packed executable sections."
                ),
            )
        )

    return indicators
