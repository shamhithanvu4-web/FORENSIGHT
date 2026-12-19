"""Run a sample investigation walkthrough and capture real screenshots of the live UI."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

import websockets
from PIL import Image

from forensight.config import ForensightConfig
from forensight.services.workbench_service import WorkbenchService


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _find_browser() -> str | None:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
    ]
    for path in candidates:
        if Path(path).is_file():
            return path
    for name in ("msedge", "google-chrome", "chromium"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _build_demo_artifacts() -> dict[str, bytes]:
    img = Image.new("RGB", (128, 96), color=(16, 35, 68))
    exif = img.getexif()
    exif[0x010F] = "FORENSIGHT-OPTICS"
    exif[0x0131] = "Demo Capture v2"
    img_buf = io.BytesIO()
    img.save(img_buf, format="PNG", exif=exif)

    docx_buf = io.BytesIO()
    with zipfile.ZipFile(docx_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types></Types>")
        zf.writestr("word/document.xml", "<w:document>Quarterly Dispatch</w:document>")
        zf.writestr(
            "docProps/core.xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<cp:coreProperties "
                'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/'
                'core-properties" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/">'
                "<dc:title>Q4 Security Audit Memo</dc:title>"
                "<dc:creator>Operations Desk</dc:creator>"
                "</cp:coreProperties>"
            ),
        )

    pdf_bytes = (
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        b"2 0 obj\n<< /Title (External Vendor Invoice) /Author (Billing Automation) "
        b"/Producer (FORENSIGHT Demo) >>\nendobj\n%%EOF\n"
    )
    return {
        "capture_preview.png": img_buf.getvalue(),
        "audit_memo.docx": docx_buf.getvalue(),
        "vendor_invoice.pdf": pdf_bytes,
    }


async def _cdp_capture_modules(cdp_port: int, app_url: str, assets_dir: Path) -> None:
    targets_url = f"http://127.0.0.1:{cdp_port}/json/list"
    ws_url = ""
    for _ in range(30):
        try:
            with urllib.request.urlopen(targets_url, timeout=1.0) as resp:
                pages = json.loads(resp.read().decode("utf-8"))
                page_targets = [p for p in pages if p.get("type") == "page"]
                if page_targets:
                    ws_url = str(page_targets[0]["webSocketDebuggerUrl"])
                    break
        except Exception:
            await asyncio.sleep(0.25)

    if not ws_url:
        raise RuntimeError("Could not connect to browser CDP endpoint.")

    msg_id = 1

    async def cdp(
        ws: websockets.ClientConnection, method: str, params: dict[str, object] | None = None
    ) -> dict[str, object]:
        nonlocal msg_id
        cid = msg_id
        msg_id += 1
        await ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
        while True:
            raw = await ws.recv()
            data = json.loads(raw)
            if data.get("id") == cid:
                return dict(data.get("result", {}))

    async with websockets.connect(ws_url, max_size=20 * 1024 * 1024) as ws:
        await cdp(ws, "Page.enable")
        await cdp(ws, "Runtime.enable")
        await cdp(
            ws,
            "Emulation.setDeviceMetricsOverride",
            {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False},
        )
        await cdp(ws, "Page.navigate", {"url": app_url})

        # Wait for .fs-topbar to render cleanly
        ready_expr = (
            "Boolean(document.querySelector('.fs-topbar') && "
            "document.querySelector('[data-testid=\"stSidebar\"]'))"
        )
        for _ in range(60):
            res = await cdp(
                ws,
                "Runtime.evaluate",
                {"expression": ready_expr, "returnByValue": True},
            )
            if res.get("result", {}).get("value") is True:
                break
            await asyncio.sleep(0.25)
        await asyncio.sleep(1.0)

        captures = [
            ("Metadata & File Investigation", "module1_metadata_lab.png"),
            ("Hash Laboratory", "module2_hash_lab.png"),
            ("CTF & Encoding Lab", "module3_ctf_lab.png"),
            ("Evidence Workspace", "module4_evidence_workspace.png"),
        ]
        for label, filename in captures:
            click_js = f"""
            (() => {{
                const labels = Array.from(
                    document.querySelectorAll('[data-testid="stSidebar"] label')
                );
                const target = labels.find(el => el.innerText.includes({json.dumps(label)}));
                if (target) target.click();
                return Boolean(target);
            }})()
            """
            await cdp(ws, "Runtime.evaluate", {"expression": click_js, "returnByValue": True})
            check_expr = f"document.body.innerText.includes({json.dumps(label.upper())})"
            for _ in range(40):
                check = await cdp(
                    ws,
                    "Runtime.evaluate",
                    {"expression": check_expr, "returnByValue": True},
                )
                if check.get("result", {}).get("value") is True:
                    break
                await asyncio.sleep(0.2)
            await asyncio.sleep(0.8)
            shot = await cdp(ws, "Page.captureScreenshot", {"format": "png"})
            png_bytes = base64.b64decode(str(shot["data"]))
            (assets_dir / filename).write_bytes(png_bytes)
            print(f"Captured screenshot: {assets_dir / filename}")


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    assets_dir = root / "docs" / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    demo_dir = root / "docs" / "sample_walkthrough"
    demo_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="forensight_demo_") as tmp:
        tmp_path = Path(tmp)
        cfg = ForensightConfig.from_env(tmp_path)
        svc = WorkbenchService(config=cfg)

        case = svc.create_case(
            title="Demo Case — Phishing Attachment & Metadata Triage",
            examiner="examiner_dj",
            scope="Static header, OOXML/EXIF metadata, integrity baseline, and signed export",
            description="Reproducible sample investigation demonstrating FORENSIGHT 2.0.",
        )

        artifacts = _build_demo_artifacts()
        for fname, data in artifacts.items():
            ev = svc.register_evidence(
                case_id=case.case_id,
                filename=fname,
                data=data,
                examiner="examiner_dj",
                description=f"Sample artifact {fname}",
            )
            svc.verify_evidence_integrity(evidence_id=ev.evidence_id, examiner="examiner_dj")
            svc.examine_stored_evidence(evidence_id=ev.evidence_id, examiner="examiner_dj")

        svc.log_examiner_note(
            case_id=case.case_id,
            evidence_id=None,
            actor="examiner_dj",
            note=(
                "All three artifacts matched baseline SHA-256 and showed no active script markers."
            ),
        )
        bundle, bundle_json = svc.export_case_bundle(
            case_id=case.case_id,
            examiner="examiner_dj",
            examiner_notes=(
                "Static inspection completed cleanly. Observed metadata properties are "
                "documented as technical artifacts only."
            ),
        )
        ver = svc.verify_exported_bundle_json(bundle_json)
        assert ver.valid

        (demo_dir / "sample_case_report.md").write_text(bundle.report_markdown, encoding="utf-8")
        (demo_dir / "sample_case_bundle.json").write_text(bundle_json, encoding="utf-8")
        print(f"Sample investigation exported to {demo_dir}")

        browser = _find_browser()
        if browser is None:
            print("No headless Chromium/Edge binary found; skipping live screenshot capture.")
            return 0

        port = _free_port()
        cdp_port = _free_port()
        env = os.environ.copy()
        env["FORENSIGHT_HOME"] = str(tmp_path)
        app_path = root / "src" / "forensight" / "ui" / "app.py"
        st_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "streamlit",
                "run",
                str(app_path),
                f"--server.port={port}",
                "--server.address=127.0.0.1",
                "--server.headless=true",
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        browser_proc: subprocess.Popen[bytes] | None = None
        user_data_dir = tmp_path / "browser_profile"
        try:
            url = f"http://127.0.0.1:{port}"
            ready = False
            for _ in range(40):
                try:
                    with urllib.request.urlopen(url, timeout=1.0) as resp:
                        if resp.status == 200:
                            ready = True
                            break
                except Exception:
                    time.sleep(0.5)
            if not ready:
                print("Streamlit server did not become ready in time.")
                return 1

            browser_proc = subprocess.Popen(
                [
                    browser,
                    "--headless",
                    "--disable-gpu",
                    f"--remote-debugging-port={cdp_port}",
                    f"--user-data-dir={user_data_dir}",
                    "about:blank",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            asyncio.run(_cdp_capture_modules(cdp_port, url, assets_dir))
            old_shot = assets_dir / "workbench_live.png"
            if old_shot.exists():
                old_shot.unlink()
        finally:
            if browser_proc is not None:
                browser_proc.terminate()
                browser_proc.wait(timeout=10)
            st_proc.terminate()
            st_proc.wait(timeout=10)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
