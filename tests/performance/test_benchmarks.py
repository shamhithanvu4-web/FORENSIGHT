"""Performance regression tests enforcing documented runtime budgets."""

from __future__ import annotations

import os
import time
import tracemalloc
from pathlib import Path

import pytest

from forensight.config import ForensightConfig
from forensight.forensics.hashing import hash_bytes
from forensight.forensics.inspection import inspect_bytes
from forensight.forensics.reporting import render_case_markdown
from forensight.forensics.strings import extract_strings
from forensight.persistence.database import ForensightDatabase


@pytest.mark.performance
def test_25mib_hashing_inspection_strings_and_memory_budgets() -> None:
    # 25 MiB deterministic compressible+printable payload
    block = (b"FORENSIGHT_BENCH_TOKEN_123456789\x00\xff\xab\xcd" * 32)[:1024]
    payload = block * (25 * 1024)
    assert len(payload) == 25 * 1024 * 1024

    t0 = time.perf_counter()
    dig = hash_bytes(payload)
    hash_elapsed = time.perf_counter() - t0
    assert len(dig.sha256) == 64
    assert hash_elapsed < 1.0, f"25 MiB 3-algo hash took {hash_elapsed:.3f}s (budget <1.0s)"

    tracemalloc.start()
    t1 = time.perf_counter()
    report = inspect_bytes(filename="bench_25mib.bin", data=payload)
    inspect_elapsed = time.perf_counter() - t1
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert report.byte_size == len(payload)
    assert inspect_elapsed < 1.5, f"25 MiB inspection took {inspect_elapsed:.3f}s (budget <1.5s)"
    assert peak_bytes < 100 * 1024 * 1024, (
        f"Peak additional memory {peak_bytes / (1024 * 1024):.1f} MiB exceeded 100 MiB"
    )

    t2 = time.perf_counter()
    str_res = extract_strings(payload, min_length=6, max_results=5000, max_seconds=1.75)
    str_elapsed = time.perf_counter() - t2
    assert len(str_res.ascii_strings) > 0
    assert str_elapsed < 2.0, f"25 MiB strings took {str_elapsed:.3f}s (budget <2.0s)"


@pytest.mark.performance
def test_sqlite_query_and_report_generation_budgets(tmp_path: Path) -> None:
    cfg = ForensightConfig.from_env(tmp_path / "perf")
    db = ForensightDatabase(cfg.db_path)
    case = db.create_case(
        case_id="CASE-PERF-01",
        title="Scale Benchmark Case",
        examiner="bench",
        scope="Scale test",
        description="",
    )

    # Bulk-insert 10,000 evidence rows and 50,000 audit events cleanly via SQLite transaction
    with db._connect() as conn:
        ev_rows = [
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
        ]
        conn.executemany(
            """
            INSERT INTO evidence (
                evidence_id, case_id, original_filename, storage_filename,
                byte_size, sha256, examiner, description, state,
                registered_at_utc, timestamp_source, last_verified_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ev_rows,
        )

        evt_rows = [
            (
                seq,
                f"EVT-{seq:08d}",
                case.case_id,
                None,
                "bench",
                "BENCH_EVENT",
                f"Benchmark event {seq}",
                "2026-12-18T12:00:00+00:00",
                "application_clock",
                "0" * 64,
                f"{seq:064x}",
            )
            for seq in range(2, 50_001)
        ]
        conn.executemany(
            """
            INSERT INTO audit_events (
                case_seq, event_id, case_id, evidence_id, actor, action,
                detail, timestamp_utc, timestamp_source, prev_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            evt_rows,
        )

    t_ev = time.perf_counter()
    ev_page = db.query_evidence(case_id=case.case_id, page=1, page_size=50)
    ev_ms = (time.perf_counter() - t_ev) * 1000.0
    assert ev_page.total_count == 10_000
    assert ev_ms < 100.0, f"10k evidence query took {ev_ms:.1f}ms (budget <100ms)"

    t_tl = time.perf_counter()
    tl_page = db.list_audit_events(case_id=case.case_id, page=1, page_size=50, newest_first=True)
    tl_ms = (time.perf_counter() - t_tl) * 1000.0
    assert tl_page.total_count == 50_000
    assert tl_ms < 150.0, f"50k timeline query took {tl_ms:.1f}ms (budget <150ms)"

    sample_ev = list(db.query_evidence(case_id=case.case_id, page=1, page_size=1000).items)
    t_rep = time.perf_counter()
    md = render_case_markdown(case=case, evidence=sample_ev, audit_events=[])
    rep_s = time.perf_counter() - t_rep
    assert len(sample_ev) == 1000
    assert "FORENSIGHT Case Report" in md
    assert rep_s < 2.0, f"1,000-evidence report generation took {rep_s:.3f}s (budget <2.0s)"
    _ = os.getpid()
