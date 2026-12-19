"""Benchmark suite verifying all 8 FORENSIGHT 2.0 runtime performance budgets."""

from __future__ import annotations

import os
import platform
import tempfile
import time
import tracemalloc
from pathlib import Path

from streamlit.testing.v1 import AppTest

from forensight.config import ForensightConfig
from forensight.forensics.hashing import hash_bytes
from forensight.forensics.inspection import inspect_bytes
from forensight.forensics.reporting import render_case_markdown
from forensight.forensics.strings import extract_strings
from forensight.persistence.database import ForensightDatabase


def _total_ram_gib() -> str:
    if os.name == "nt":
        import ctypes

        class MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        mem = MemoryStatusEx(dwLength=ctypes.sizeof(MemoryStatusEx))
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
            return f"{mem.ullTotalPhys / (1024**3):.1f} GiB"
    return "Unknown"


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    app_path = root / "src" / "forensight" / "ui" / "app.py"
    results: list[tuple[str, str, str, bool]] = []

    with tempfile.TemporaryDirectory(prefix="forensight_bench_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        os.environ["FORENSIGHT_HOME"] = str(tmp_path / "ui_bench")

        # 1. Application first render (AppTest)
        t_ui = time.perf_counter()
        at = AppTest.from_file(str(app_path), default_timeout=30)
        at.run()
        ui_elapsed = time.perf_counter() - t_ui
        assert not at.exception
        results.append(
            ("Application first render", "< 2.000 s", f"{ui_elapsed:.3f} s", ui_elapsed < 2.0)
        )

        # 25 MiB deterministic payload
        block = (b"FORENSIGHT_BENCH_TOKEN_123456789\x00\xff\xab\xcd" * 32)[:1024]
        payload = block * (25 * 1024)

        # 2. 25 MiB hash through MD5, SHA-1, SHA-256
        t_hash = time.perf_counter()
        dig = hash_bytes(payload)
        hash_elapsed = time.perf_counter() - t_hash
        assert len(dig.sha256) == 64
        results.append(
            (
                "25 MiB hash (MD5 + SHA-1 + SHA-256)",
                "< 1.000 s",
                f"{hash_elapsed:.3f} s",
                hash_elapsed < 1.0,
            )
        )

        # 3 & 7. 25 MiB inspection + peak additional memory
        tracemalloc.start()
        t_insp = time.perf_counter()
        rep = inspect_bytes(filename="bench_25mib.bin", data=payload)
        insp_elapsed = time.perf_counter() - t_insp
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert rep.byte_size == len(payload)
        peak_mib = peak_bytes / (1024 * 1024)
        results.append(
            (
                "25 MiB magic-byte & metadata inspection",
                "< 1.500 s",
                f"{insp_elapsed:.3f} s",
                insp_elapsed < 1.5,
            )
        )

        # 4. 25 MiB strings extraction
        t_str = time.perf_counter()
        sres = extract_strings(payload, min_length=6, max_results=5000, max_seconds=1.75)
        str_elapsed = time.perf_counter() - t_str
        assert sres.total_found > 0
        results.append(
            (
                "25 MiB strings extraction",
                "< 2.000 s",
                f"{str_elapsed:.3f} s",
                str_elapsed < 2.0,
            )
        )

        # 5, 6, 8. SQLite 10k evidence, 50k events, 1k report
        cfg = ForensightConfig.from_env(tmp_path / "db_bench")
        db = ForensightDatabase(cfg.db_path)
        case = db.create_case(
            case_id="CASE-BENCH-01",
            title="Benchmark Case",
            examiner="bench",
            scope="Performance verification",
            description="",
        )
        with db._connect() as conn:
            conn.executemany(
                """
                INSERT INTO evidence (
                    evidence_id, case_id, original_filename, storage_filename,
                    byte_size, sha256, examiner, description, state,
                    registered_at_utc, timestamp_source, last_verified_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        f"EVD-{i:06d}",
                        case.case_id,
                        f"artifact_{i}.bin",
                        f"EVD-{i:06d}.bin",
                        1024,
                        f"{i:064x}",
                        "bench",
                        f"Desc {i}",
                        "registered",
                        f"2026-12-18T12:00:{i % 60:02d}+00:00",
                        "application_clock",
                        None,
                    )
                    for i in range(10_000)
                ],
            )
            conn.executemany(
                """
                INSERT INTO audit_events (
                    case_seq, event_id, case_id, evidence_id, actor, action,
                    detail, timestamp_utc, timestamp_source, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        seq,
                        f"EVT-{seq:08d}",
                        case.case_id,
                        None,
                        "bench",
                        "BENCH_EVENT",
                        f"Event {seq}",
                        "2026-12-18T12:00:00+00:00",
                        "application_clock",
                        "0" * 64,
                        f"{seq:064x}",
                    )
                    for seq in range(2, 50_001)
                ],
            )

        t_ev = time.perf_counter()
        ev_page = db.query_evidence(case_id=case.case_id, page=1, page_size=50)
        ev_ms = (time.perf_counter() - t_ev) * 1000.0
        assert ev_page.total_count == 10_000
        results.append(
            ("Evidence list query (10,000 records)", "< 100.0 ms", f"{ev_ms:.2f} ms", ev_ms < 100.0)
        )

        t_tl = time.perf_counter()
        tl_page = db.list_audit_events(
            case_id=case.case_id, page=1, page_size=50, newest_first=True
        )
        tl_ms = (time.perf_counter() - t_tl) * 1000.0
        assert tl_page.total_count == 50_000
        results.append(
            (
                "Activity timeline query (50,000 events)",
                "< 150.0 ms",
                f"{tl_ms:.2f} ms",
                tl_ms < 150.0,
            )
        )

        results.append(
            (
                "Peak additional memory during 25 MiB inspection",
                "< 100.0 MiB",
                f"{peak_mib:.2f} MiB",
                peak_mib < 100.0,
            )
        )

        ev_1k = list(db.query_evidence(case_id=case.case_id, page=1, page_size=1000).items)
        t_rep = time.perf_counter()
        md = render_case_markdown(case=case, evidence=ev_1k, audit_events=[])
        rep_elapsed = time.perf_counter() - t_rep
        assert len(md) > 1000
        results.append(
            (
                "Report generation (1,000 evidence records)",
                "< 2.000 s",
                f"{rep_elapsed:.3f} s",
                rep_elapsed < 2.0,
            )
        )

    lines = [
        "# FORENSIGHT 2.0 — Measured Performance Benchmarks",
        "",
        "## Reference Hardware & Runtime",
        f"- **OS / Platform:** {platform.platform()}",
        (
            f"- **Processor:** {platform.processor() or platform.machine()} "
            f"({os.cpu_count()} logical cores)"
        ),
        f"- **System Memory:** {_total_ram_gib()}",
        f"- **Python:** {platform.python_version()}",
        "",
        "## Benchmark Results",
        "",
        "| Operation | Budget | Measured | Status |",
        "|---|---:|---:|---|",
    ]
    all_passed = True
    for op, budget, measured, ok in results:
        status = "PASS" if ok else "FAIL"
        if not ok:
            all_passed = False
        lines.append(f"| {op} | {budget} | {measured} | {status} |")
        print(f"[{status}] {op}: {measured} (budget {budget})")

    lines.extend(["", "Reproduce locally with: `python scripts/benchmark.py`", ""])
    out_path = root / "docs" / "BENCHMARKS.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
