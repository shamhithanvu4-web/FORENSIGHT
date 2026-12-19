"""Reusable UI components with path-redacted error handling and accessible markup."""

from __future__ import annotations

import html

import streamlit as st

from forensight.domain.exceptions import ForensightError
from forensight.domain.models import EvidenceState, MetadataReport
from forensight.security.validation import redact_path_for_ui


def render_safe_error(exc: Exception) -> None:
    """Display an exception without disclosing local filesystem paths or stack traces."""
    if isinstance(exc, ForensightError):
        safe_msg = redact_path_for_ui(exc.user_message)
        st.error(safe_msg)
    else:
        st.error("Operation halted safely due to an internal validation or parsing error.")


def render_header(*, active_module: str, examiner: str, loopback_only: bool) -> None:
    """Render the retro-futuristic top telemetry bar."""
    net_badge = (
        '<span class="fs-badge fs-badge-emerald">BIND: 127.0.0.1 LOCALHOST</span>'
        if loopback_only
        else '<span class="fs-badge fs-badge-crimson">BIND: NON-LOOPBACK OVERRIDE</span>'
    )
    markup = (
        '<div class="fs-topbar">'
        "<div>"
        '<p class="fs-brand-title">FORENSIGHT // 2.0</p>'
        f'<p class="fs-brand-sub">DIGITAL FORENSICS &amp; CYBER INVESTIGATION WORKBENCH · '
        f"MODULE: {html.escape(active_module.upper())}</p>"
        "</div>"
        "<div>"
        f'<span class="fs-badge fs-badge-info">EXAMINER: {html.escape(examiner)}</span> '
        f"{net_badge}"
        "</div>"
        "</div>"
    )
    st.markdown(markup, unsafe_allow_html=True)


def render_state_badge(state: EvidenceState) -> str:
    """Return an HTML status pill for an evidence lifecycle state."""
    label = html.escape(str(state).upper())
    css_class = f"fs-badge fs-badge-{html.escape(str(state).lower())}"
    return f'<span class="{css_class}">{label}</span>'


def render_kv_grid(items: list[tuple[str, str]]) -> None:
    """Render a responsive precision telemetry grid."""
    cells = "".join(
        '<div class="fs-kv-cell">'
        f'<div class="fs-kv-label">{html.escape(label)}</div>'
        f'<div class="fs-kv-val">{html.escape(val)}</div>'
        "</div>"
        for label, val in items
    )
    st.markdown(f'<div class="fs-kv-grid">{cells}</div>', unsafe_allow_html=True)


def render_metadata_report(report: MetadataReport) -> None:
    """Render a structured MetadataReport with clear separation of facts vs heuristics."""
    match_text = "MATCHES" if report.extension_matches_type else "MISMATCH"
    render_kv_grid(
        [
            ("Filename", report.filename),
            ("Extension", report.extension),
            ("Byte Size", f"{report.byte_size:,} B"),
            ("Detected Type", report.detected_type),
            ("MIME / Match", f"{report.detected_mime} ({match_text})"),
            ("Magic Bytes (16B)", report.magic_hex_preview or "(empty)"),
            ("SHA-256", report.sha256),
            ("Inspection Time", f"{report.elapsed_ms:.1f} ms"),
        ]
    )

    st.caption(f"Forensic Scope Note: {report.forensic_disclaimer}")

    with st.expander("Timestamps & Provenance", expanded=True):
        ts_rows = [
            {
                "Timestamp (UTC)": ts.value_utc,
                "Provenance Source": str(ts.source),
                "Forensic Reliability Note": ts.note,
            }
            for ts in report.timestamps
        ]
        st.dataframe(ts_rows, use_container_width=True, hide_index=True)

    if report.indicators:
        st.subheader("Heuristic Indicators (Requires Examiner Interpretation)")
        for ind in report.indicators:
            sev_cls = f"fs-badge-{ind.severity.lower()}"
            st.markdown(
                f'<div class="fs-panel">'
                f'<span class="fs-badge {sev_cls}">{html.escape(ind.severity)}</span> '
                f"<strong>{html.escape(ind.title)}</strong> <code>{html.escape(ind.code)}</code>"
                f"<br/><small><strong>Observed:</strong> "
                f"{html.escape(ind.observed_evidence)}</small>"
                f"<br/><small><strong>Interpretation:</strong> "
                f"{html.escape(ind.explanation)}</small>"
                f"</div>",
                unsafe_allow_html=True,
            )
    else:
        st.markdown(
            '<div class="fs-panel fs-panel-emerald">'
            '<span class="fs-badge fs-badge-emerald">NO HEURISTIC FLAGS</span> '
            "No common static anomalies detected by bounded header/container rules."
            "</div>",
            unsafe_allow_html=True,
        )

    if report.image_info:
        with st.expander("Image Properties (Pillow Bounded Inspection)", expanded=True):
            render_kv_grid([(k, v) for k, v in report.image_info.items()])

    if report.exif_data:
        with st.expander("Extracted EXIF Metadata", expanded=False):
            exif_rows = [{"Tag": k, "Value": v} for k, v in report.exif_data.items()]
            st.dataframe(exif_rows, use_container_width=True, hide_index=True)

    if report.ooxml_properties:
        with st.expander("OOXML Container & Document Properties (defusedxml)", expanded=True):
            oo_rows = [{"Property": k, "Value": v} for k, v in report.ooxml_properties.items()]
            st.dataframe(oo_rows, use_container_width=True, hide_index=True)

    if report.pdf_info:
        with st.expander("PDF Header & Info Dictionary (Bounded Scan)", expanded=True):
            pdf_rows = [{"Key": k, "Value": v} for k, v in report.pdf_info.items()]
            st.dataframe(pdf_rows, use_container_width=True, hide_index=True)

    if report.parser_notes:
        st.info("Parser notes: " + " | ".join(report.parser_notes))
