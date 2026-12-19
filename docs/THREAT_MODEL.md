# FORENSIGHT 2.0 — Threat Model & Security Controls

## 1. Explicit Security Scope & Limitations

FORENSIGHT is a **local single-operator digital-forensics workbench** designed to inspect untrusted artifacts statically.

- **Not a malware sandbox:** FORENSIGHT never executes uploaded files, macros, scripts, or binaries, and does **not** provide OS/hypervisor/container isolation. Dynamic malware analysis must be performed in a separate isolated VM.
- **Not multi-tenant or internet-facing:** The service binds to `127.0.0.1` by default and refuses non-loopback binding unless `FORENSIGHT_ALLOW_NON_LOOPBACK=1` is set intentionally.
- **Not a court-certified acquisition appliance:** Hash-chained audit logs and Ed25519 manifests provide strong local tamper-evidence, not hardware-backed HSM custody or legal chain-of-custody certification.

## 2. Threat Matrix, Mitigations & Residual Risks

| Threat Vector | Target | Implemented Mitigation | Residual Risk |
|---|---|---|---|
| **Malicious / Polyglot Uploads** | File & Metadata parsers | 25 MiB ceiling at Streamlit & service layers; empty/invalid input rejection; magic-byte inspection; zero file execution | Parser bugs in third-party C libraries (Pillow) remain mitigated by pixel limits and local non-sandbox scope |
| **Zip Bombs / Billion Laughs XXE** | OOXML (`docx`/`xlsx`/`pptx`) & ZIP inspection | Pre-read `infolist()` checks: `<= 256` members, `<= 50 MiB` uncompressed, `<= 50:1` ratio; bounded 512 KiB XML read; `defusedxml` blocks DTD/XXE | Low: bounded memory/CPU even on crafted archives |
| **Image Decompression Bombs** | Pillow image inspection | `Image.MAX_IMAGE_PIXELS = 40,000,000` + `DecompressionBombWarning` promoted to exception | Moderate RAM spike up to 40 MP RGB buffer if valid 40 MP image uploaded |
| **Path Traversal & Reserved Names** | Evidence Store & Temp Files | Strict filename sanitizer (`..`, slashes, null/control bytes, Windows `CON`/`NUL`/`COM*` blocked); storage uses `<EVD-ID>.bin`; `ensure_within_directory()` check | None on storage path; original name stored only as SQLite text metadata |
| **SQLite Injection & DB Tampering** | SQLite Persistence | Parameterized queries only; `PRAGMA foreign_keys = ON`; SHA-256 hash-chained `audit_events` with `case_seq` continuity verification | Local OS root/admin can rewrite both DB and signing key if workstation is compromised |
| **Signing Key Compromise** | Ed25519 Report Manifests | Keys never committed to repo; loaded from `FORENSIGHT_SIGNING_PRIVATE_KEY_B64` or `0o600` local `.keys/` dir; public key embedded for standalone verification | If local attacker steals `.keys/ed25519_private.pem`, they can sign forged future bundles (but cannot forge past immutable exports held offline) |
| **Unauthorized Local Access** | Workbench UI | Loopback-only default bind (`127.0.0.1`), XSRF protection enabled, CORS disabled, optional `scrypt` examiner auth (`FORENSIGHT_AUTH_HASH`) | If auth is disabled and workstation is shared, local processes on loopback can access the UI |
| **CPU / DoS Flooding** | Strings extraction & repeated hashing | Bounded 1.75 s / 5,000-string cap; 25 MiB cap; sliding-window `OperationRateLimiter` | Rapid legitimate large uploads still consume local CPU within single-process bounds |

## 3. Recommended Local Deployment Hardening

1. Keep `FORENSIGHT_ALLOW_NON_LOOPBACK` unset so Streamlit binds strictly to `127.0.0.1`.
2. For shared workstations, enable examiner authentication by generating a `scrypt` digest (`python -c "from forensight.security.auth import hash_password; print(hash_password('...'))"`) and setting `FORENSIGHT_AUTH_ENABLED=1` and `FORENSIGHT_AUTH_HASH`.
3. Store exported `.json` case bundles and `.md` reports outside the workstation (or read-only media) immediately after export so offline verification remains independent of local disk state.
4. Run `pip-audit` regularly in CI to catch vulnerable transitive dependencies.
