# FORENSIGHT 2.0 — Digital Forensics & Cyber Investigation Workbench

![CI Status](https://img.shields.io/badge/CI-Ruff%20%7C%20Mypy%20%7C%20Pytest%20%7C%20pip--audit-16A477?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.11%2B-102344?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-E83B50?style=flat-square)

**FORENSIGHT** is a local, modular digital-forensics and cyber investigation workbench built for security practitioners, incident triage, CTF analysis, and verifiable evidence handling.

> **Scope Statement:** FORENSIGHT is engineered as a **local single-operator forensic workbench**. It is **not** an isolated malware detonation sandbox, a court-certified acquisition appliance, or a multi-tenant production service. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

---

## Core Modules

### 1. Metadata & File Investigation
![Module 1 — Metadata & File Investigation](docs/assets/module1_metadata_lab.png)
- Header-only magic-byte detection (PNG, JPEG, GIF, WebP, TIFF, BMP, PDF, ZIP/OOXML, PE/MZ, ELF, SQLite, GZIP, XZ, 7z, RAR, XML/JSON/Text).
- Extension vs. detected magic-byte comparison and heuristic indicators (`EXT_MISMATCH`, `DOUBLE_EXTENSION`, `EXECUTABLE_BINARY`, `OOXML_VBA_MACRO`, `PDF_ACTIVE_ACTIONS`, `EXIF_GPS_PRESENT`, `HIGH_ENTROPY`) clearly separated from observed metadata.
- Pillow image dimensions, color mode, and EXIF inspection protected by a 40 MP decompression-bomb ceiling (`Image.MAX_IMAGE_PIXELS`).
- Bounded OOXML property extraction (`DOCX`, `XLSX`, `PPTX`) using `defusedxml` and zip-bomb guards (`<= 256` members, `<= 50 MiB` uncompressed, `<= 50:1` ratio).
- Bounded PDF header/trailer Info-dictionary extraction (`/Title`, `/Author`, `/Producer`, `/CreationDate`, `/ModDate`).
- Timestamp provenance tracking (`filesystem`, `application_clock`, `external`) with explicit non-claim disclaimers.
- Bounded ASCII & UTF-16LE string extraction with configurable minimum length and batch MD5/SHA-1/SHA-256 hash-manifest generation.

### 2. Hash Laboratory
![Module 2 — Hash Laboratory](docs/assets/module2_hash_lab.png)
- Single-pass 1 MiB chunked generation of MD5, SHA-1, and SHA-256 for text and files up to 25 MiB.
- Constant-time digest comparison and file-integrity verification (`hmac.compare_digest`).
- Hash-format identification highlighting structural ambiguity (e.g., 32-hex MD5 vs. NTLM vs. MD4).
- Controlled dictionary lookup against a small curated benign/CTF reference list (never arbitrary brute-force cracking).
- JSON and CSV hash-manifest import, schema validation, and export, plus a Hashing vs. Encryption reference table.

### 3. CTF & Encoding Lab
![Module 3 — CTF & Encoding Lab](docs/assets/module3_ctf_lab.png)
- Validated transformations: Base64 (standard and URL-safe), Hexadecimal, 8-bit Binary, URL percent-encoding, ROT13, Caesar cipher with shift slider and 26-shift brute-force inspector, controlled XOR (`utf-8`/`hex`), and string Shannon entropy statistics.
- Six interactive CTF encoding/crypto challenges (`CTF-01` through `CTF-06`) with progressive hints, SHA-256 flag verification, and post-solve technical explanations.

### 4. Evidence Workspace
![Module 4 — Evidence Workspace](docs/assets/module4_evidence_workspace.png)
- Case creation and selection backed by SQLite (`PRAGMA foreign_keys = ON`, WAL mode, indexed pagination).
- Atomic evidence ingestion (`temp file -> flush -> os.fsync -> os.replace -> chmod 0o444 -> post-move SHA-256 re-hash`).
- Non-user-controlled storage filenames (`<EVIDENCE_ID>.bin`) while preserving original filenames strictly as metadata.
- Consistent evidence lifecycle state model: `registered`, `examined`, `verified`, `modified`, `missing`, `failed`.
- Append-only, SHA-256 hash-chained `audit_events` log with case sequence continuity checks.
- Structured Markdown case reports and JSON export bundles signed with **Ed25519**, including public key, report digest, and audit chain head.
- Standalone verification via UI or CLI (`forensight verify <bundle.json>`) plus DB-vs-store recovery consistency diagnostics.

---

## Technology Stack

- **Runtime:** Python 3.11+ (verified on Python 3.12.15)
- **UI & Visualization:** Streamlit + custom retro-futuristic CSS (`#050B18` midnight navy, `#102344` deep blue, `#E83B50` crimson, `#16A477` emerald, Chakra Petch + IBM Plex Mono)
- **Persistence:** SQLite 3 with foreign keys and composite indexes + read-only local evidence store
- **Security & Parsing:** `cryptography` (Ed25519), `hashlib.scrypt` (optional auth), `defusedxml` (XXE-safe XML), `Pillow` (bounded image/EXIF inspection)
- **Quality & Tooling:** `pytest`, `pytest-cov` (branch coverage), `ruff`, `mypy`, `pip-audit`, `pre-commit`, GitHub Actions

---

## Installation & Execution

```bash
git clone <repository-url>
cd forensight
python -m venv .venv

# Windows PowerShell
.venv\Scripts\python -m pip install -e ".[dev]"

# Linux / macOS
source .venv/bin/activate
pip install -e ".[dev]"
```

### Launch Workbench (Localhost Only by Default)

```bash
# Binds strictly to 127.0.0.1:8501
.venv\Scripts\python -m forensight run
```

To bind outside loopback intentionally, `FORENSIGHT_ALLOW_NON_LOOPBACK=1` must be set explicitly; otherwise startup is blocked.

### Optional Examiner Authentication

```bash
# 1. Generate a scrypt password hash (never commit hashes or keys to git)
.venv\Scripts\python -c "from forensight.security.auth import hash_password; print(hash_password('YourStrongPassphrase'))"

# 2. Export environment variables before launch
set FORENSIGHT_AUTH_ENABLED=1
set FORENSIGHT_AUTH_USER=examiner
set FORENSIGHT_AUTH_HASH=<generated-scrypt-hash>
```

### Standalone Case Bundle Verification

```bash
.venv\Scripts\python -m forensight verify docs/sample_walkthrough/sample_case_bundle.json
```

---

## Architecture & Security Documentation

- **Architecture, ADRs & Evidence-Flow Diagrams:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Threat Model, Controls & Residual Risks:** [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- **Forensic Methodology & Limitations:** [docs/METHODOLOGY.md](docs/METHODOLOGY.md)
- **Usage & Vercel Web Deployment Guide:** [docs/VERCEL_DEPLOYMENT_GUIDE.md](docs/VERCEL_DEPLOYMENT_GUIDE.md)
- **Sample Walkthrough Output:** [docs/sample_walkthrough/sample_case_report.md](docs/sample_walkthrough/sample_case_report.md) and [docs/sample_walkthrough/sample_case_bundle.json](docs/sample_walkthrough/sample_case_bundle.json)

---

## Performance Benchmarks

Measured locally via `python scripts/benchmark.py` (full report in [docs/BENCHMARKS.md](docs/BENCHMARKS.md)):

- **Reference Hardware:** Windows 11 (`Windows-11-10.0.26300-SP0`), AMD64 12 logical cores, 15.2 GiB RAM, Python 3.12.15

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

---

## Verification & Testing

Run the full verification suite:

```bash
.venv\Scripts\ruff format --check src tests scripts
.venv\Scripts\ruff check src tests scripts
.venv\Scripts\python -m mypy src
.venv\Scripts\python -m pip_audit --skip-editable
.venv\Scripts\python -m pytest --cov=forensight --cov-report=term-missing
```

Reproduce the sample walkthrough and portable build artifact (`dist/forensight_portable.py`):

```bash
.venv\Scripts\python scripts/capture_demo.py
.venv\Scripts\python scripts/build_single_file.py
```

---

## Known Limitations & Roadmap

### Known Limitations
- Static parsing only; uploaded executables, scripts, and macros are never detonated or sandboxed.
- Local SQLite and local `.keys/` files depend on workstation OS integrity against privileged local attackers; exported bundles must be stored off-host for independent custody.
- Windows `os.chmod(0o444)` marks files read-only at the file-attribute layer; OS administrators retain override privileges.
- 25 MiB per-file upload limit targets triage artifacts rather than full disk images or memory dumps.

### Roadmap
- Optional external RFC 3161 timestamp authority client for `TimestampSource.EXTERNAL` anchoring.
- Streaming disk-path ingestion CLI for large local artifacts without web-upload buffering.
- Additional bounded static parsers (e.g., PE section table header summary without executing code).

---

## Contributing, Changelog & License

- Contribution guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Release history: [CHANGELOG.md](CHANGELOG.md)
- License: [MIT](LICENSE)
