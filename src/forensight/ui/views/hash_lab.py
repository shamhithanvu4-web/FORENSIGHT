"""Module 2 UI — Hash Laboratory."""

from __future__ import annotations

import streamlit as st

from forensight.domain.exceptions import ForensightError
from forensight.forensics.hashing import (
    CURATED_REFERENCE_WORDS,
    HASH_VS_ENCRYPTION_NOTES,
    constant_time_compare_digests,
    controlled_dictionary_lookup,
    export_manifest_csv,
    export_manifest_json,
    hash_text,
    identify_hash_format,
    import_manifest,
)
from forensight.services.workbench_service import WorkbenchService
from forensight.ui.cache import cached_hash_bytes, sha256_cache_key
from forensight.ui.components import render_kv_grid, render_safe_error


def render(service: WorkbenchService) -> None:
    """Render Module 2: Hash Laboratory."""
    st.header("Module 2 // Hash Laboratory")
    st.markdown(
        "Compute MD5, SHA-1, and SHA-256 digests, verify file integrity in constant time, "
        "inspect hash format ambiguity, and manage hash manifests."
    )

    tab_gen, tab_verify, tab_id, tab_manifest = st.tabs(
        [
            "Generate Digests",
            "Verify & Compare",
            "Identify & Controlled Lookup",
            "Manifest Import / Export & Reference",
        ]
    )

    with tab_gen:
        col_text, col_file = st.columns(2)
        with col_text:
            st.subheader("Text Hashing (UTF-8)")
            raw_text = st.text_area(
                "Input text",
                key="m2_text_input",
                height=130,
                placeholder="Enter text to hash...",
            )
            if st.button("Compute Text Digests", type="primary", key="m2_hash_text_btn"):
                if not raw_text:
                    st.warning("Enter text to hash.")
                else:
                    dig = hash_text(raw_text)
                    render_kv_grid(
                        [
                            ("UTF-8 Bytes", f"{dig.byte_size:,}"),
                            ("Elapsed", f"{dig.elapsed_ms:.2f} ms"),
                            ("MD5 (legacy)", dig.md5),
                            ("SHA-1 (legacy)", dig.sha1),
                            ("SHA-256", dig.sha256),
                        ]
                    )

        with col_file:
            st.subheader("File Hashing (Single-Pass Chunked)")
            up_file = st.file_uploader(
                "Select file to hash (max 25 MiB)",
                key="m2_hash_file_upload",
            )
            if up_file is not None:
                data = up_file.getvalue()
                if len(data) == 0:
                    st.error("Empty files (0 bytes) are rejected by policy.")
                elif len(data) > service.config.max_upload_bytes:
                    st.error("File exceeds 25.0 MiB limit.")
                else:
                    dig = cached_hash_bytes(sha256_cache_key(data), data)
                    render_kv_grid(
                        [
                            ("Filename", up_file.name),
                            ("Byte Size", f"{dig.byte_size:,}"),
                            ("Elapsed", f"{dig.elapsed_ms:.2f} ms"),
                            ("MD5 (legacy)", dig.md5),
                            ("SHA-1 (legacy)", dig.sha1),
                            ("SHA-256", dig.sha256),
                        ]
                    )

    with tab_verify:
        st.subheader("Constant-Time Digest Comparison")
        c1, c2 = st.columns(2)
        with c1:
            dig_a = st.text_input("Digest A (hex)", key="m2_cmp_a")
        with c2:
            dig_b = st.text_input("Digest B (hex)", key="m2_cmp_b")
        if st.button("Compare Digests (Constant-Time)", key="m2_cmp_btn"):
            try:
                matched = constant_time_compare_digests(dig_a, dig_b)
                if matched:
                    st.success("MATCH: Digests are identical (verified via hmac.compare_digest).")
                else:
                    st.error("MISMATCH: Digests differ.")
            except ForensightError as exc:
                render_safe_error(exc)

        st.divider()
        st.subheader("File-Integrity Verification Against Expected Digest")
        ver_file = st.file_uploader("Upload file to verify", key="m2_verify_file")
        expected_digest = st.text_input(
            "Expected MD5, SHA-1, or SHA-256 digest",
            key="m2_verify_expected",
        )
        if st.button("Verify File Integrity", type="primary", key="m2_verify_file_btn"):
            if ver_file is None:
                st.warning("Upload a file first.")
            else:
                data = ver_file.getvalue()
                if len(data) == 0:
                    st.error("Input file is empty (0 bytes).")
                elif len(data) > service.config.max_upload_bytes:
                    st.error("File exceeds 25.0 MiB limit.")
                else:
                    try:
                        dig = cached_hash_bytes(sha256_cache_key(data), data)
                        norm = expected_digest.strip().lower()
                        target_map = {
                            32: ("MD5", dig.md5),
                            40: ("SHA-1", dig.sha1),
                            64: ("SHA-256", dig.sha256),
                        }
                        if len(norm) not in target_map:
                            st.error(
                                "Expected digest must be 32 (MD5), 40 (SHA-1), or 64 (SHA-256) hex."
                            )
                        else:
                            algo, actual = target_map[len(norm)]
                            if constant_time_compare_digests(actual, norm):
                                st.success(
                                    f"VERIFIED ({algo}): File matches expected digest ({actual})."
                                )
                            else:
                                st.error(
                                    f"INTEGRITY FAILURE ({algo}): Expected {norm}, "
                                    f"observed {actual}."
                                )
                    except ForensightError as exc:
                        render_safe_error(exc)

    with tab_id:
        st.subheader("Hash-Format Identification")
        id_input = st.text_input(
            "Hash string to inspect",
            key="m2_id_input",
            placeholder="Paste hex digest, bcrypt, Argon2, or scrypt string",
        )
        if st.button("Identify Format", key="m2_id_btn"):
            try:
                res = identify_hash_format(id_input)
                st.caption(res.disclaimer)
                rows = [
                    {
                        "Candidate Algorithm": c.algorithm,
                        "Confidence / Ambiguity": c.confidence,
                        "Technical Note": c.note,
                    }
                    for c in res.candidates
                ]
                st.dataframe(rows, use_container_width=True, hide_index=True)
            except ForensightError as exc:
                render_safe_error(exc)

        st.divider()
        st.subheader("Controlled Dictionary Lookup (Curated Reference Set)")
        st.caption(
            f"Checks strictly against {len(CURATED_REFERENCE_WORDS)} curated benign/CTF sample "
            "terms. No brute-force cracking is performed; cryptographic hashes cannot be "
            "universally reversed."
        )
        dict_hash = st.text_input(
            "MD5 / SHA-1 / SHA-256 digest for reference lookup",
            key="m2_dict_hash",
        )
        if st.button("Run Controlled Lookup", key="m2_dict_btn"):
            try:
                lookup = controlled_dictionary_lookup(dict_hash)
                if lookup.matched:
                    st.success(
                        f"Matched ({lookup.algorithm}): `{lookup.plaintext}` — {lookup.note}"
                    )
                else:
                    st.info(f"Checked {lookup.entries_checked} curated terms. {lookup.note}")
            except ForensightError as exc:
                render_safe_error(exc)

    with tab_manifest:
        st.subheader("Import & Validate Hash Manifest (JSON or CSV)")
        manifest_text = st.text_area(
            "Paste JSON or CSV manifest",
            height=150,
            key="m2_manifest_input",
            placeholder="filename,byte_size,md5,sha1,sha256\nsample.txt,12,...,...,<64-hex>",
        )
        if st.button("Validate & Parse Manifest", key="m2_manifest_parse_btn"):
            try:
                parsed = import_manifest(manifest_text)
                st.success(f"Validated {len(parsed)} manifest entry/entries.")
                st.dataframe(
                    [
                        {
                            "Filename": e.filename,
                            "Bytes": e.byte_size,
                            "MD5": e.md5,
                            "SHA-1": e.sha1,
                            "SHA-256": e.sha256,
                        }
                        for e in parsed
                    ],
                    use_container_width=True,
                    hide_index=True,
                )
                c_exp1, c_exp2 = st.columns(2)
                with c_exp1:
                    st.download_button(
                        "Export Normalized JSON",
                        data=export_manifest_json(parsed).encode("utf-8"),
                        file_name="normalized_manifest.json",
                        mime="application/json",
                        key="m2_exp_json",
                    )
                with c_exp2:
                    st.download_button(
                        "Export Normalized CSV",
                        data=export_manifest_csv(parsed).encode("utf-8"),
                        file_name="normalized_manifest.csv",
                        mime="text/csv",
                        key="m2_exp_csv",
                    )
            except ForensightError as exc:
                render_safe_error(exc)

        st.divider()
        st.subheader("Hashing vs. Encryption — Technical Distinction")
        st.table([{"Dimension": k, "Forensic Reality": v} for k, v in HASH_VS_ENCRYPTION_NOTES])
