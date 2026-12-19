"""Command-line entrypoint for FORENSIGHT workbench and standalone bundle verification."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from forensight.config import ForensightConfig, resolve_bind_host
from forensight.domain.exceptions import ForensightError
from forensight.forensics.reporting import parse_bundle_json, verify_case_bundle


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forensight",
        description="FORENSIGHT Digital Forensics & Cyber Investigation Workbench",
    )
    sub = parser.add_subparsers(dest="command", required=False)

    run_cmd = sub.add_parser("run", help="Launch the Streamlit workbench locally.")
    run_cmd.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1).")
    run_cmd.add_argument("--port", type=int, default=8501, help="Bind port (default 8501).")

    verify_cmd = sub.add_parser(
        "verify", help="Verify an exported JSON case bundle (Ed25519 + hash chain)."
    )
    verify_cmd.add_argument("bundle_path", type=Path, help="Path to exported case bundle JSON.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.command or "run"

    if cmd == "verify":
        try:
            raw = args.bundle_path.read_text(encoding="utf-8")
            bundle = parse_bundle_json(raw)
            result = verify_case_bundle(bundle)
        except (OSError, ForensightError) as exc:
            print(f"[FAIL] {exc}", file=sys.stderr)
            return 2
        status = "PASS" if result.valid else "FAIL"
        print(f"[{status}] {result.summary}")
        print(f"  signature_valid={result.signature_valid}")
        print(f"  report_digest_valid={result.report_digest_valid}")
        print(f"  chain_valid={result.chain_valid}")
        print(f"  chain_head_matches={result.chain_head_matches}")
        return 0 if result.valid else 1

    config = ForensightConfig.from_env()
    host = getattr(args, "host", "127.0.0.1")
    port = getattr(args, "port", 8501)
    try:
        safe_host = resolve_bind_host(host, allow_non_loopback=config.allow_non_loopback)
    except ForensightError as exc:
        print(f"[SECURITY BLOCK] {exc.user_message}", file=sys.stderr)
        return 2

    app_path = Path(__file__).resolve().parent / "ui" / "app.py"
    from streamlit.web import cli as stcli

    sys.argv = [
        "streamlit",
        "run",
        str(app_path),
        f"--server.address={safe_host}",
        f"--server.port={port}",
        "--server.maxUploadSize=25",
        "--server.headless=true",
    ]
    return int(stcli.main() or 0)


if __name__ == "__main__":
    raise SystemExit(main())
