"""Module 4 UI — Evidence Workspace (Cases, Atomic Store, Audit Chain, Signed Reports)."""

from __future__ import annotations

import streamlit as st

from forensight.domain.exceptions import ForensightError
from forensight.domain.models import EvidenceState
from forensight.services.workbench_service import WorkbenchService
from forensight.ui.components import (
    render_kv_grid,
    render_metadata_report,
    render_safe_error,
    render_state_badge,
)


def render(service: WorkbenchService, *, current_examiner: str) -> None:
    """Render Module 4: Evidence Workspace."""
    st.header("Module 4 // Evidence Workspace")
    st.markdown(
        "Manage forensic cases, atomically register read-only evidence, verify integrity and "
        "hash-chained activity logs, and export Ed25519-signed reports."
    )

    tab_cases, tab_evidence, tab_timeline, tab_reports, tab_recovery = st.tabs(
        [
            "Cases & Creation",
            "Evidence Inventory & Verification",
            "Activity Timeline & Audit Chain",
            "Reports & Signature Verifier",
            "Recovery Diagnostics",
        ]
    )

    with tab_cases:
        col_create, col_list = st.columns([1, 1.4])
        with col_create:
            st.subheader("Initialize New Case")
            with st.form("m4_create_case_form", clear_on_submit=True):
                c_title = st.text_input("Case Title", placeholder="e.g. Phishing Attachment Triage")
                c_examiner = st.text_input("Lead Examiner", value=current_examiner)
                c_scope = st.text_input(
                    "Investigation Scope",
                    placeholder="e.g. Static triage of 3 submitted artifacts",
                )
                c_desc = st.text_area("Case Description", height=90)
                submitted = st.form_submit_button("Create Case", type="primary")
                if submitted:
                    try:
                        created = service.create_case(
                            title=c_title,
                            examiner=c_examiner,
                            scope=c_scope,
                            description=c_desc,
                        )
                        st.session_state["active_case_id"] = created.case_id
                        st.success(f"Case initialized: {created.case_id}")
                    except ForensightError as exc:
                        render_safe_error(exc)

        with col_list:
            st.subheader("Registered Cases")
            cases_page = service.list_cases(page=1, page_size=50)
            if not cases_page.items:
                st.info("No forensic cases exist yet. Create a case on the left to begin.")
            else:
                case_options = {
                    f"{c.case_id} — {c.title} ({c.examiner})": c.case_id for c in cases_page.items
                }
                labels = list(case_options.keys())
                active_id = st.session_state.get("active_case_id")
                default_idx = 0
                if active_id:
                    for idx, lbl in enumerate(labels):
                        if case_options[lbl] == active_id:
                            default_idx = idx
                            break
                chosen_label = st.selectbox(
                    "Active Case", options=labels, index=default_idx, key="m4_case_select"
                )
                selected_case_id = case_options[chosen_label]
                st.session_state["active_case_id"] = selected_case_id
                active_case = service.get_case(selected_case_id)
                render_kv_grid(
                    [
                        ("Case ID", active_case.case_id),
                        ("Lead Examiner", active_case.examiner),
                        ("Scope", active_case.scope),
                        (
                            "Created (UTC)",
                            f"{active_case.created_at_utc} ({active_case.timestamp_source})",
                        ),
                    ]
                )
                if active_case.description:
                    st.caption(f"Description: {active_case.description}")

    active_case_id_val: str | None = st.session_state.get("active_case_id")
    if not active_case_id_val:
        cases_check = service.list_cases(page=1, page_size=1)
        if cases_check.items:
            active_case_id_val = cases_check.items[0].case_id
            st.session_state["active_case_id"] = active_case_id_val

    with tab_evidence:
        if not active_case_id_val:
            st.info("Create or select a case in 'Cases & Creation' first.")
        else:
            st.subheader(f"Register Evidence into {active_case_id_val}")
            with st.form("m4_register_evidence_form", clear_on_submit=True):
                ev_file = st.file_uploader(
                    "Upload evidence artifact (max 25 MiB, stored immutable read-only)",
                    key="m4_ev_upload",
                )
                ev_examiner = st.text_input("Registering Examiner", value=current_examiner)
                ev_desc = st.text_input(
                    "Artifact Description",
                    placeholder="Source context, acquisition note, or ticket ID",
                )
                reg_submit = st.form_submit_button("Register Evidence Atomically", type="primary")
                if reg_submit:
                    if ev_file is None:
                        st.warning("Select a file to register.")
                    else:
                        try:
                            rec = service.register_evidence(
                                case_id=active_case_id_val,
                                filename=ev_file.name,
                                data=ev_file.getvalue(),
                                examiner=ev_examiner,
                                description=ev_desc,
                            )
                            st.success(
                                f"Registered {rec.evidence_id} ({rec.original_filename}) · "
                                f"SHA-256: {rec.sha256}"
                            )
                        except ForensightError as exc:
                            render_safe_error(exc)

            st.divider()
            st.subheader("Evidence Inventory (Search, Filter & Integrity Actions)")
            f_col1, f_col2, f_col3 = st.columns([2, 1, 1])
            with f_col1:
                search_q = st.text_input(
                    "Search filename, ID, SHA-256, or description",
                    key="m4_ev_search",
                )
            with f_col2:
                state_choice = st.selectbox(
                    "Filter by state",
                    options=["ALL", *[str(s) for s in EvidenceState]],
                    key="m4_ev_state_filter",
                )
            with f_col3:
                ev_page_num = int(
                    st.number_input("Page", min_value=1, value=1, step=1, key="m4_ev_page")
                )

            state_obj = None if state_choice == "ALL" else EvidenceState(state_choice)
            ev_page = service.query_evidence(
                case_id=active_case_id_val,
                search_query=search_q,
                state_filter=state_obj,
                page=ev_page_num,
                page_size=15,
            )
            st.caption(
                f"Showing {len(ev_page.items)} of {ev_page.total_count} item(s) "
                f"(Page {ev_page.page} of {ev_page.total_pages})"
            )

            for item in ev_page.items:
                with st.container():
                    st.markdown(
                        f"**`{item.evidence_id}`** — `{item.original_filename}` "
                        f"({item.byte_size:,} B) · {render_state_badge(item.state)}<br/>"
                        f"<small><code>SHA-256: {item.sha256}</code> · "
                        f"Registered: {item.registered_at_utc} ({item.timestamp_source})</small>",
                        unsafe_allow_html=True,
                    )
                    b1, b2 = st.columns(2)
                    with b1:
                        if st.button("Verify Integrity", key=f"ver_{item.evidence_id}"):
                            try:
                                out = service.verify_evidence_integrity(
                                    evidence_id=item.evidence_id,
                                    examiner=current_examiner,
                                )
                                if out.state == EvidenceState.VERIFIED:
                                    st.success(f"{out.evidence_id}: {out.detail}")
                                else:
                                    st.error(f"{out.evidence_id} [{out.state}]: {out.detail}")
                            except ForensightError as exc:
                                render_safe_error(exc)
                    with b2:
                        if st.button("Examine (Read-Only)", key=f"ex_{item.evidence_id}"):
                            try:
                                report = service.examine_stored_evidence(
                                    evidence_id=item.evidence_id,
                                    examiner=current_examiner,
                                )
                                st.session_state["m4_last_examined_report"] = report
                            except ForensightError as exc:
                                render_safe_error(exc)

            last_report = st.session_state.get("m4_last_examined_report")
            if last_report is not None:
                st.divider()
                st.subheader(f"Read-Only Inspection Result — {last_report.filename}")
                render_metadata_report(last_report)

    with tab_timeline:
        if not active_case_id_val:
            st.info("Create or select a case first.")
        else:
            c_ver, c_note = st.columns([1, 1.5])
            with c_ver:
                st.subheader("Hash-Chain Audit Verification")
                if st.button("Verify Audit Chain Integrity", type="primary", key="m4_verify_chain"):
                    try:
                        chain_res = service.verify_case_audit_chain(active_case_id_val)
                        if chain_res.valid:
                            st.success(f"{chain_res.reason} Head hash: `{chain_res.head_hash}`")
                        else:
                            st.error(f"AUDIT CHAIN TAMPER ALERT: {chain_res.reason}")
                    except ForensightError as exc:
                        render_safe_error(exc)

            with c_note:
                st.subheader("Append Examiner Observation")
                with st.form("m4_note_form", clear_on_submit=True):
                    note_txt = st.text_input("Observation / action note")
                    if st.form_submit_button("Append Hash-Chained Note"):
                        try:
                            evt = service.log_examiner_note(
                                case_id=active_case_id_val,
                                evidence_id=None,
                                actor=current_examiner,
                                note=note_txt,
                            )
                            st.success(f"Logged seq #{evt.seq_id} ({evt.event_id}).")
                        except ForensightError as exc:
                            render_safe_error(exc)

            st.divider()
            tl_page_num = int(
                st.number_input("Timeline page", min_value=1, value=1, step=1, key="m4_tl_page")
            )
            newest_first = st.checkbox("Newest events first", value=True, key="m4_tl_order")
            tl_page = service.list_audit_events(
                case_id=active_case_id_val,
                page=tl_page_num,
                page_size=25,
                newest_first=newest_first,
            )
            st.caption(
                f"Page {tl_page.page} of {tl_page.total_pages} "
                f"({tl_page.total_count} total audit records)"
            )
            if tl_page.items:
                st.dataframe(
                    [
                        {
                            "Seq": ev.seq_id,
                            "Timestamp (UTC)": ev.timestamp_utc,
                            "Source": str(ev.timestamp_source),
                            "Actor": ev.actor,
                            "Action": ev.action,
                            "Evidence": ev.evidence_id or "—",
                            "Detail": ev.detail,
                            "Event Hash": ev.event_hash[:16] + "...",
                        }
                        for ev in tl_page.items
                    ],
                    use_container_width=True,
                    hide_index=True,
                )

    with tab_reports:
        if not active_case_id_val:
            st.info("Create or select a case first.")
        else:
            st.subheader("Generate Signed Case Report & Export Bundle")
            examiner_notes = st.text_area(
                "Examiner Interpretation & Findings (separated from observed technical records)",
                height=100,
                key="m4_report_notes",
            )
            if st.button(
                "Build & Sign Export Bundle (Ed25519)", type="primary", key="m4_export_btn"
            ):
                try:
                    bundle, bundle_json = service.export_case_bundle(
                        case_id=active_case_id_val,
                        examiner=current_examiner,
                        examiner_notes=examiner_notes,
                    )
                    st.session_state["m4_last_bundle"] = (bundle, bundle_json)
                    st.success(
                        "Signed manifest generated. "
                        f"Report SHA-256: `{bundle.manifest.report_sha256}`"
                    )
                except ForensightError as exc:
                    render_safe_error(exc)

            last_bundle_pair = st.session_state.get("m4_last_bundle")
            if last_bundle_pair is not None:
                bundle, bundle_json = last_bundle_pair
                render_kv_grid(
                    [
                        ("Report SHA-256", bundle.manifest.report_sha256),
                        ("Event Chain Head", bundle.manifest.event_chain_head),
                        ("Public Key (Ed25519 B64)", bundle.manifest.public_key_b64),
                        ("Signature (B64 prefix)", bundle.manifest.signature_b64[:32] + "..."),
                    ]
                )
                d1, d2 = st.columns(2)
                with d1:
                    st.download_button(
                        "Download Markdown Report (.md)",
                        data=bundle.report_markdown.encode("utf-8"),
                        file_name=f"{bundle.case.case_id}_report.md",
                        mime="text/markdown",
                        key="m4_dl_md",
                    )
                with d2:
                    st.download_button(
                        "Download Signed Case Bundle (.json)",
                        data=bundle_json.encode("utf-8"),
                        file_name=f"{bundle.case.case_id}_bundle.json",
                        mime="application/json",
                        key="m4_dl_json",
                    )
                with st.expander("Preview Markdown Report", expanded=False):
                    st.markdown(bundle.report_markdown)

        st.divider()
        st.subheader("Standalone Bundle Signature & Chain Verifier")
        verify_upload = st.file_uploader(
            "Upload exported case bundle (.json) to verify signature, digest, and chain",
            type=["json"],
            key="m4_verify_bundle_upload",
        )
        if verify_upload is not None and st.button(
            "Verify Uploaded Bundle", key="m4_verify_bundle_btn"
        ):
            try:
                raw_text = verify_upload.getvalue().decode("utf-8")
                res = service.verify_exported_bundle_json(raw_text)
                if res.valid:
                    st.success(f"PASS: {res.summary}")
                else:
                    st.error(f"FAIL: {res.summary}")
                render_kv_grid(
                    [
                        ("Ed25519 Signature", "VALID" if res.signature_valid else "INVALID"),
                        ("Report SHA-256", "VALID" if res.report_digest_valid else "MISMATCH"),
                        ("Audit Chain Links", "VALID" if res.chain_valid else "BROKEN"),
                        ("Manifest Head Match", "VALID" if res.chain_head_matches else "MISMATCH"),
                    ]
                )
            except (UnicodeDecodeError, ForensightError) as exc:
                render_safe_error(exc)

    with tab_recovery:
        st.subheader("Database vs. Evidence Store Consistency Check")
        st.caption(
            "Detects database rows whose evidence files are missing or orphaned store files "
            "lacking database registration."
        )
        if st.button("Run Consistency Diagnostics", key="m4_recovery_btn"):
            rep = service.check_recovery_consistency()
            if rep.healthy:
                st.success("Healthy: All SQLite evidence records and store artifacts match.")
            else:
                st.warning(f"Detected {len(rep.issues)} consistency issue(s):")
                for issue in rep.issues:
                    st.error(
                        f"[{issue.kind}] {issue.evidence_id or '(no DB ID)'} / "
                        f"`{issue.storage_filename}` — {issue.guidance}"
                    )
