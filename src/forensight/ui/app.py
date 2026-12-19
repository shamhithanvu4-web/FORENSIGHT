"""Main Streamlit entrypoint for FORENSIGHT 2.0."""

from __future__ import annotations

import streamlit as st

from forensight.config import ForensightConfig
from forensight.domain.exceptions import AuthenticationError
from forensight.services.workbench_service import WorkbenchService
from forensight.ui.components import render_header, render_safe_error
from forensight.ui.theme import inject_theme
from forensight.ui.views import ctf_lab, evidence_workspace, hash_lab, metadata_lab

MODULES: tuple[str, ...] = (
    "Metadata & File Investigation",
    "Hash Laboratory",
    "CTF & Encoding Lab",
    "Evidence Workspace",
)


def get_service() -> WorkbenchService:
    """Create or retrieve the dependency-injected WorkbenchService for this session."""
    if "forensight_service" not in st.session_state:
        config = ForensightConfig.from_env()
        st.session_state["forensight_service"] = WorkbenchService(config=config)
    service: WorkbenchService = st.session_state["forensight_service"]
    return service


def main() -> None:
    """Configure page, enforce optional auth, and route to the active forensic module."""
    st.set_page_config(
        page_title="FORENSIGHT // 2.0",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_theme()
    service = get_service()

    if service.authenticator.enabled and not st.session_state.get("authenticated_examiner"):
        render_header(
            active_module="Examiner Authentication",
            examiner="Unauthenticated",
            loopback_only=not service.config.allow_non_loopback,
        )
        st.subheader("Examiner Sign-In Required")
        with st.form("auth_login_form"):
            username = st.text_input("Examiner Username", value=service.config.auth_username)
            password = st.text_input("Passphrase", type="password")
            if st.form_submit_button("Unlock Workbench", type="primary"):
                try:
                    examiner_id = service.authenticator.authenticate(username, password)
                    st.session_state["authenticated_examiner"] = examiner_id
                    st.rerun()
                except AuthenticationError as exc:
                    render_safe_error(exc)
        return

    with st.sidebar:
        st.markdown("### FORENSIGHT // NAV")
        active_module = st.radio(
            "Select Investigation Module",
            options=MODULES,
            key="nav_active_module",
        )
        st.divider()
        default_examiner = st.session_state.get(
            "authenticated_examiner", service.config.auth_username
        )
        current_examiner = (
            st.text_input(
                "Active Examiner ID",
                value=str(default_examiner),
                key="sidebar_examiner_id",
            ).strip()
            or "examiner"
        )
        st.divider()
        st.caption(
            "Scope: Local Forensic Workbench\n"
            "• 25 MiB upload ceiling\n"
            "• Static inspection only (no execution)\n"
            "• Not a malware isolation sandbox"
        )

    render_header(
        active_module=active_module,
        examiner=current_examiner,
        loopback_only=not service.config.allow_non_loopback,
    )

    if active_module == MODULES[0]:
        metadata_lab.render(service)
    elif active_module == MODULES[1]:
        hash_lab.render(service)
    elif active_module == MODULES[2]:
        ctf_lab.render(service)
    else:
        evidence_workspace.render(service, current_examiner=current_examiner)


if __name__ == "__main__":
    main()
