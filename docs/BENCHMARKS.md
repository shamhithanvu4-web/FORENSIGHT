# FORENSIGHT 2.0 — Measured Performance Benchmarks

## Reference Hardware & Runtime
- **OS / Platform:** Windows-11-10.0.26300-SP0
- **Processor:** AMD64 Family 25 Model 124 Stepping 0, AuthenticAMD (12 logical cores)
- **System Memory:** 15.2 GiB
- **Python:** 3.12.15

## Benchmark Results

| Operation | Budget | Measured | Status |
|---|---:|---:|---|
| Application first render | < 2.000 s | 0.413 s | PASS |
| 25 MiB hash (MD5 + SHA-1 + SHA-256) | < 1.000 s | 0.049 s | PASS |
| 25 MiB magic-byte & metadata inspection | < 1.500 s | 0.347 s | PASS |
| 25 MiB strings extraction | < 2.000 s | 0.005 s | PASS |
| Evidence list query (10,000 records) | < 100.0 ms | 3.74 ms | PASS |
| Activity timeline query (50,000 events) | < 150.0 ms | 5.12 ms | PASS |
| Peak additional memory during 25 MiB inspection | < 100.0 MiB | 3.00 MiB | PASS |
| Report generation (1,000 evidence records) | < 2.000 s | 0.001 s | PASS |

Reproduce locally with: `python scripts/benchmark.py`
