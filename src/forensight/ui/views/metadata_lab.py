"""Module 1 UI — Metadata & File Investigation."""

from __future__ import annotations

import streamlit as st

from forensight.domain.exceptions import ForensightError
from forensight.forensics.hashing import export_manifest_csv, export_manifest_json
from forensight.services.workbench_service import WorkbenchService
from forensight.ui.cache import cached_extract_strings, cached_inspect_bytes, sha256_cache_key
from forensight.ui.components import render_metadata_report, render_safe_error


def render(service: WorkbenchService) -> None:
    """Render Module 1: Metadata & File Investigation."""
    st.header("Module 1 // Metadata & File Investigation")
    st.markdown(
        "Inspect untrusted files using bounded static parsers (`defusedxml`, Pillow pixel limits, "
        "zip-bomb guards). Uploaded files are never executed."
    )

    tab_inspect, tab_strings, tab_manifest = st.tabs(
        [
            "File & Metadata Inspection",
            "Strings Extraction (ASCII / UTF-16LE)",
            "Batch Hash-Manifest Generator",
        ]
    )

    with tab_inspect:
        uploaded = st.file_uploader(
            "Select file to inspect (max 25 MiB)",
            key="m1_inspect_upload",
            help=(
                "Supports images (EXIF), DOCX/XLSX/PPTX (OOXML), PDF, "
                "executables (header only), and archives."
            ),
        )
        if uploaded is not None:
            raw = uploaded.getvalue()
            if len(raw) == 0:
                st.error("Input file is empty (0 bytes) and cannot be inspected.")
            elif len(raw) > service.config.max_upload_bytes:
                st.error("File exceeds the 25.0 MiB application limit.")
            else:
                try:
                    digest_key = sha256_cache_key(raw)
                    report = cached_inspect_bytes(
                        digest_key,
                        uploaded.name,
                        raw,
                        max_upload_bytes=service.config.max_upload_bytes,
                        max_image_pixels=service.config.max_image_pixels,
                        zip_max_members=service.config.zip_max_members,
                        zip_max_uncompressed_bytes=service.config.zip_max_uncompressed_bytes,
                        zip_max_ratio=service.config.zip_max_ratio,
                    )
                    render_metadata_report(report)
                except ForensightError as exc:
                    render_safe_error(exc)
                except Exception as exc:
                    render_safe_error(exc)

    with tab_strings:
        str_file = st.file_uploader(
            "Select file for bounded string extraction (max 25 MiB)",
            key="m1_strings_upload",
        )
        col_len, col_filter = st.columns([1, 2])
        with col_len:
            min_len = int(
                st.number_input(
                    "Minimum string length",
                    min_value=2,
                    max_value=32,
                    value=4,
                    step=1,
                    key="m1_strings_min_len",
                )
            )
        with col_filter:
            substring_filter = st.text_input(
                "Filter extracted strings (case-insensitive)",
                key="m1_strings_filter",
                placeholder="e.g. http, flag{, Microsoft, .dll",
            )

        if str_file is not None:
            raw = str_file.getvalue()
            if len(raw) == 0:
                st.error("Input file is empty (0 bytes).")
            elif len(raw) > service.config.max_upload_bytes:
                st.error("File exceeds the 25.0 MiB application limit.")
            else:
                try:
                    digest_key = sha256_cache_key(raw)
                    result = cached_extract_strings(
                        digest_key,
                        raw,
                        min_length=min_len,
                        max_results=service.config.strings_max_results,
                        max_seconds=service.config.strings_max_seconds,
                    )
                    needle = substring_filter.strip().lower()
                    ascii_list = [
                        s for s in result.ascii_strings if not needle or needle in s.lower()
                    ]
                    utf16_list = [
                        s for s in result.utf16le_strings if not needle or needle in s.lower()
                    ]

                    m1, m2, m3, m4 = st.columns(4)
                    m1.metric("ASCII Strings", f"{len(ascii_list):,}")
                    m2.metric("UTF-16LE Strings", f"{len(utf16_list):,}")
                    m3.metric("Bounded / Truncated", "Yes" if result.truncated else "No")
                    m4.metric("Elapsed", f"{result.elapsed_ms:.1f} ms")

                    c_ascii, c_utf16 = st.columns(2)
                    with c_ascii:
                        st.subheader("ASCII Preview (top 500)")
                        st.code("\n".join(ascii_list[:500]) or "(none matched)", language="text")
                    with c_utf16:
                        st.subheader("UTF-16LE Preview (top 500)")
                        st.code("\n".join(utf16_list[:500]) or "(none matched)", language="text")

                    combined_txt = (
                        "=== ASCII ===\n"
                        + "\n".join(ascii_list)
                        + "\n\n=== UTF-16LE ===\n"
                        + "\n".join(utf16_list)
                        + "\n"
                    )
                    st.download_button(
                        "Download Extracted Strings (.txt)",
                        data=combined_txt.encode("utf-8"),
                        file_name=f"{str_file.name}.strings.txt",
                        mime="text/plain",
                        key="m1_dl_strings",
                    )
                except ForensightError as exc:
                    render_safe_error(exc)
                except Exception as exc:
                    render_safe_error(exc)

    with tab_manifest:
        batch_files = st.file_uploader(
            "Select one or more files to build a hash manifest (max 25 MiB each)",
            accept_multiple_files=True,
            key="m1_batch_upload",
        )
        if batch_files and st.button(
            "Generate Hash Manifest", type="primary", key="m1_gen_manifest_btn"
        ):
            try:
                payload = [(f.name, f.getvalue()) for f in batch_files]
                entries = service.generate_hash_manifest(payload)
                rows = [
                    {
                        "Filename": e.filename,
                        "Size (B)": e.byte_size,
                        "MD5": e.md5,
                        "SHA-1": e.sha1,
                        "SHA-256": e.sha256,
                    }
                    for e in entries
                ]
                st.dataframe(rows, use_container_width=True, hide_index=True)
                dl_col1, dl_col2 = st.columns(2)
                with dl_col1:
                    st.download_button(
                        "Download Manifest (JSON)",
                        data=export_manifest_json(entries).encode("utf-8"),
                        file_name="forensight_manifest.json",
                        mime="application/json",
                        key="m1_dl_json",
                    )
                with dl_col2:
                    st.download_button(
                        "Download Manifest (CSV)",
                        data=export_manifest_csv(entries).encode("utf-8"),
                        file_name="forensight_manifest.csv",
                        mime="text/csv",
                        key="m1_dl_csv",
                    )
            except ForensightError as exc:
                render_safe_error(exc)
            except Exception as exc:
                render_safe_error(exc)
