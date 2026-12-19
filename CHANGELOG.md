# Changelog

All notable changes to FORENSIGHT are documented in this file.

## [2.0.0] - 2026-12-18

### Added
- Modular layered architecture separating `domain`, `forensics`, `security`, `persistence`, `services`, `ui`, and `cli`.
- **Module 1 (Metadata & File Investigation):** Header-only magic-byte detection, extension mismatch indicators, Pillow EXIF & dimension extraction with 40 MP decompression-bomb limits, OOXML (`DOCX`/`XLSX`/`PPTX`) property extraction via `defusedxml` and zip-bomb guards, bounded PDF info-dictionary scanning, ASCII & UTF-16LE string extraction, and batch hash-manifest generation.
- **Module 2 (Hash Laboratory):** Single-pass chunked MD5/SHA-1/SHA-256 hashing, constant-time `hmac.compare_digest` verification, hash-format identification with explicit ambiguity notes, controlled curated dictionary lookup, and JSON/CSV manifest import/export.
- **Module 3 (CTF & Encoding Lab):** Validated Base64 (standard and URL-safe), Hex, Binary, URL encoding/decoding, Caesar shift and 26-shift brute-force inspector, ROT13, controlled XOR, string entropy stats, and six interactive CTF challenges with progressive hints.
- **Module 4 (Evidence Workspace):** SQLite persistence with foreign keys and indexed pagination, atomic `temp -> flush -> fsync -> replace -> chmod 0o444 -> re-hash` evidence ingestion, SHA-256 hash-chained append-only audit log, Ed25519-signed Markdown/JSON case bundles, standalone `forensight verify` CLI verifier, and DB-vs-store consistency recovery diagnostics.
- Retro-futuristic midnight-navy and crimson technical instrument UI with WCAG AA contrast, focus indicators, reduced-motion support, and SHA-256-keyed `st.cache_data`.
- Full automated test suite (unit, integration, security, UI smoke, performance regression), Ruff, Mypy, `pip-audit`, pre-commit hooks, benchmark script, and portable single-file build generator.
