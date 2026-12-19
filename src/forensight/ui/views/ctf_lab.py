"""Module 3 UI — CTF & Encoding Lab."""

from __future__ import annotations

import streamlit as st

from forensight.domain.exceptions import ForensightError
from forensight.forensics.ctf import (
    caesar_bruteforce,
    caesar_shift,
    controlled_xor,
    decode_base64,
    decode_binary,
    decode_hex,
    decode_url,
    encode_base64,
    encode_binary,
    encode_hex,
    encode_url,
    inspect_string_stats,
    list_ctf_challenges,
    rot13,
    verify_ctf_flag,
)
from forensight.services.workbench_service import WorkbenchService
from forensight.ui.components import render_kv_grid, render_safe_error


def render(service: WorkbenchService) -> None:
    """Render Module 3: CTF & Encoding Lab."""
    _ = service
    st.header("Module 3 // CTF & Encoding Lab")
    st.markdown(
        "Validated encoding transformations, classical cipher inspection, controlled XOR analysis, "
        "and interactive CTF encoding challenges."
    )

    tab_bench, tab_ctf = st.tabs(["Encoding & Cipher Workbench", "Interactive CTF Challenges"])

    with tab_bench:
        op = st.selectbox(
            "Select transformation",
            options=[
                "Base64 Encode",
                "Base64 Decode",
                "Base64 Encode (URL-safe)",
                "Base64 Decode (URL-safe)",
                "Hex Encode",
                "Hex Decode",
                "Binary Encode (8-bit)",
                "Binary Decode",
                "URL Encode",
                "URL Decode",
                "ROT13",
                "Caesar Shift",
                "Caesar Brute-Force Inspector (0-25)",
                "Controlled XOR",
                "String & Entropy Inspector",
            ],
            key="m3_operation",
        )

        input_text = st.text_area(
            "Input payload",
            height=130,
            key="m3_input_text",
            placeholder="Paste encoded artifact or plaintext here...",
        )

        shift_val = 3
        xor_in_fmt = "hex"
        xor_key = "42"
        xor_key_fmt = "hex"

        if op == "Caesar Shift":
            shift_val = int(
                st.slider("Rotation shift", min_value=-25, max_value=25, value=3, key="m3_shift")
            )
        elif op == "Controlled XOR":
            xc1, xc2, xc3 = st.columns(3)
            with xc1:
                xor_in_fmt = st.selectbox("Input format", ["hex", "utf-8"], key="m3_xor_infmt")
            with xc2:
                xor_key_fmt = st.selectbox("Key format", ["hex", "utf-8"], key="m3_xor_keyfmt")
            with xc3:
                xor_key = st.text_input("XOR key", value="42", key="m3_xor_key")

        if st.button("Execute Transformation", type="primary", key="m3_exec_btn"):
            try:
                if op == "Base64 Encode":
                    res = encode_base64(input_text, url_safe=False)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "Base64 Decode":
                    res = decode_base64(input_text, url_safe=False)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "Base64 Encode (URL-safe)":
                    res = encode_base64(input_text, url_safe=True)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "Base64 Decode (URL-safe)":
                    res = decode_base64(input_text, url_safe=True)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "Hex Encode":
                    res = encode_hex(input_text)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "Hex Decode":
                    res = decode_hex(input_text)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "Binary Encode (8-bit)":
                    res = encode_binary(input_text)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "Binary Decode":
                    res = decode_binary(input_text)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "URL Encode":
                    res = encode_url(input_text)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "URL Decode":
                    res = decode_url(input_text)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "ROT13":
                    res = rot13(input_text)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "Caesar Shift":
                    res = caesar_shift(input_text, shift_val)
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "Caesar Brute-Force Inspector (0-25)":
                    candidates = caesar_bruteforce(input_text)
                    st.dataframe(
                        [{"Shift": f"+{s}", "Candidate Output": txt} for s, txt in candidates],
                        use_container_width=True,
                        hide_index=True,
                    )
                elif op == "Controlled XOR":
                    res = controlled_xor(
                        input_text=input_text,
                        input_format=xor_in_fmt,
                        key_text=xor_key,
                        key_format=xor_key_fmt,
                    )
                    _show_transform_result(res.operation, res.output_text, res.detail)
                elif op == "String & Entropy Inspector":
                    stats = inspect_string_stats(input_text)
                    render_kv_grid([(k.replace("_", " ").title(), v) for k, v in stats.items()])
            except ForensightError as exc:
                render_safe_error(exc)

    with tab_ctf:
        if "ctf_solved" not in st.session_state:
            st.session_state["ctf_solved"] = set()

        challenges = list_ctf_challenges()
        solved_set: set[str] = st.session_state["ctf_solved"]
        st.metric("Challenges Solved (Session)", f"{len(solved_set)} / {len(challenges)}")

        for ch in challenges:
            is_solved = ch.challenge_id in solved_set
            badge = "SOLVED" if is_solved else ch.difficulty.upper()
            with st.expander(
                f"{ch.challenge_id} — {ch.title} [{ch.category} · {badge}]",
                expanded=not is_solved and ch.challenge_id == "CTF-01",
            ):
                st.write(ch.prompt)
                st.code(ch.artifact, language="text")

                for idx, hint in enumerate(ch.hints, start=1):
                    if st.checkbox(f"Reveal Hint {idx}", key=f"hint_{ch.challenge_id}_{idx}"):
                        st.info(hint)

                flag_guess = st.text_input(
                    "Submit flag",
                    key=f"flag_{ch.challenge_id}",
                    placeholder="flag{...}",
                )
                if st.button("Verify Flag", key=f"submit_{ch.challenge_id}"):
                    try:
                        attempt = verify_ctf_flag(ch.challenge_id, flag_guess)
                        if attempt.correct:
                            solved_set.add(ch.challenge_id)
                            st.success(attempt.message)
                            if attempt.explanation:
                                st.caption(f"Explanation: {attempt.explanation}")
                        else:
                            st.error(attempt.message)
                    except ForensightError as exc:
                        render_safe_error(exc)


def _show_transform_result(title: str, output_text: str, detail: str) -> None:
    st.caption(f"{title} — {detail}")
    st.code(output_text, language="text")
