# FORENSIGHT 2.0 — Usage & Vercel Web Deployment Guide

This guide covers two things:

1. **How to use FORENSIGHT 2.0 locally** across all four modules and the CLI.
2. **How to deploy FORENSIGHT as a website with Vercel**, including the exact architectural split required because Streamlit + SQLite cannot run natively inside Vercel's stateless serverless runtime.

---

## Part 1 — How to Use FORENSIGHT 2.0 Locally

### 1.1 Setup & Launch

```powershell
cd C:\Users\shamh_0s65iko\forensight
.venv\Scripts\python.exe -m forensight run
```

Open `http://127.0.0.1:8501` in your browser. By default, FORENSIGHT refuses non-loopback hosts (`0.0.0.0`) unless `FORENSIGHT_ALLOW_NON_LOOPBACK=1` is set explicitly.

### 1.2 Using the Four Modules

1. **Module 1 — Metadata & File Investigation**
   - **File & Metadata Inspection:** Upload any file up to 25 MiB (PNG/JPEG/WebP/TIFF, DOCX/XLSX/PPTX, PDF, PE/ELF headers, archives). Inspect magic bytes vs. extension mismatches, EXIF tags, OOXML properties (`defusedxml`), bounded PDF info dictionaries, timestamps with provenance (`filesystem` vs. `application_clock`), and heuristic indicators.
   - **Strings Extraction:** Extract bounded ASCII and UTF-16LE strings with a configurable minimum length (`2`–`32`), filter results live, and download `.strings.txt`.
   - **Batch Hash-Manifest Generator:** Upload multiple files to compute MD5, SHA-1, and SHA-256 in one pass and export as JSON or CSV.

2. **Module 2 — Hash Laboratory**
   - **Generate Digests:** Hash UTF-8 text or files up to 25 MiB into MD5, SHA-1, and SHA-256.
   - **Verify & Compare:** Run constant-time (`hmac.compare_digest`) comparisons between two digests or verify an uploaded file against an expected digest.
   - **Identify & Controlled Lookup:** Inspect hash format candidates (with ambiguity warnings) or test against the curated benign/CTF reference dictionary.
   - **Manifest Import / Export:** Paste JSON or CSV manifests to validate schemas and re-export normalized files.

3. **Module 3 — CTF & Encoding Lab**
   - **Encoding & Cipher Workbench:** Run Base64 (standard/URL-safe), Hex, 8-bit Binary, URL encoding, ROT13, Caesar shift, 26-shift brute-force inspection, controlled XOR (`hex` or `utf-8`), and Shannon entropy stats.
   - **Interactive CTF Challenges:** Work through `CTF-01`–`CTF-06`, reveal progressive hints, and submit `flag{...}` answers.

4. **Module 4 — Evidence Workspace**
   - **Cases & Creation:** Create a case (`Title`, `Lead Examiner`, `Scope`, `Description`).
   - **Evidence Inventory & Verification:** Register artifacts atomically (`temp -> fsync -> atomic move -> chmod 0o444 -> post-move SHA-256 re-hash`). Search/filter by state, click **Verify Integrity** to detect tampering or missing files, or **Examine (Read-Only)** for static metadata inspection.
   - **Activity Timeline & Audit Chain:** Append examiner notes and click **Verify Audit Chain Integrity** to verify every SHA-256 hash-linked event from genesis (`0 * 64`).
   - **Reports & Signature Verifier:** Export a structured Markdown report and Ed25519-signed `.json` bundle, or upload any exported `.json` bundle to verify its Ed25519 signature, report digest, and audit chain.
   - **Recovery Diagnostics:** Detect orphaned `.bin` files in `evidence_store/` or missing backing files referenced by SQLite.

### 1.3 CLI Verification

```powershell
.venv\Scripts\python.exe -m forensight verify docs\sample_walkthrough\sample_case_bundle.json
```

---

## Part 2 — Why Vercel Alone Cannot Host Full Streamlit + SQLite

Vercel is a **stateless serverless and static edge platform**:

| Requirement in FORENSIGHT 2.0 | Vercel Serverless Constraint | Impact |
|---|---|---|
| Streamlit persistent WebSocket (`/_stcore/stream`) | No long-lived WebSocket server processes; serverless functions time out after 10–60 s | Streamlit UI cannot execute directly inside a Vercel function |
| SQLite + immutable `evidence_store/` + `.keys/` | Ephemeral read-only deployment filesystem (only temporary `/tmp` is writable per invocation) | Registered evidence and audit logs disappear between cold starts |
| 25 MiB file upload ceiling | Vercel Serverless Functions cap HTTP request bodies at **4.5 MiB** | Files > 4.5 MiB are rejected by Vercel's edge proxy before Python runs |

Because FORENSIGHT's domain logic (`src/forensight/forensics/`, `security/`, `services/`) has **zero Streamlit dependency**, you have two clean deployment architectures with Vercel:

- **Architecture A (Recommended — Full 4-Module Workbench):** Host the public project website + landing/docs/bundle-verifier on **Vercel**, and host the live Streamlit + SQLite workbench on a persistent-disk container host (**Render**, **Railway**, or **Fly.io**) linked at `app.<your-domain>` (or via an authenticated portal).
- **Architecture B (100% Native on Vercel — Stateless API):** Deploy a static web UI (`public/index.html`) + Python Serverless API (`api/forensight.py`) directly on Vercel using `forensight.forensics.*` for stateless Modules 1–3 and Bundle Verification (capped at 4.5 MiB uploads, no local SQLite evidence store).

---

## Part 3 — Architecture A: Vercel Website + Stateful Streamlit Backend (Recommended)

### Step 1: Prepare Container & Environment for Backend Host (Render / Railway / Fly.io)

Create a `Dockerfile` at the repository root:

```dockerfile
FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY .streamlit ./.streamlit

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir .

ENV FORENSIGHT_HOME=/data/forensight \
    FORENSIGHT_ALLOW_NON_LOOPBACK=1 \
    PYTHONUNBUFFERED=1

EXPOSE 8501

CMD ["python", "-m", "forensight", "run", "--host", "0.0.0.0", "--port", "8501"]
```

### Step 2: Generate Production Secrets Locally (Never Commit to Git)

Generate an examiner `scrypt` password hash and an Ed25519 signing private key:

```powershell
# 1. Examiner password hash
.venv\Scripts\python.exe -c "from forensight.security.auth import hash_password; print(hash_password('ReplaceWithStrongPassphrase!'))"

# 2. Base64-encoded 32-byte Ed25519 private key
.venv\Scripts\python.exe -c "import base64; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; from cryptography.hazmat.primitives import serialization; k = Ed25519PrivateKey.generate(); print(base64.b64encode(k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())).decode())"
```

Set these environment variables on your backend host (Render / Railway / Fly.io) and mount a **persistent volume** at `/data/forensight`:

- `FORENSIGHT_HOME=/data/forensight`
- `FORENSIGHT_ALLOW_NON_LOOPBACK=1`
- `FORENSIGHT_AUTH_ENABLED=1`
- `FORENSIGHT_AUTH_USER=examiner`
- `FORENSIGHT_AUTH_HASH=<scrypt-hash-from-step-2>`
- `FORENSIGHT_SIGNING_PRIVATE_KEY_B64=<base64-ed25519-key-from-step-2>`

### Step 3: Deploy the Project Website on Vercel

Create a `public/` folder with a project landing page (`public/index.html`) that presents FORENSIGHT, links to your live backend URL (`https://workbench.yourdomain.com`), and includes a `vercel.json` at the repo root:

```json
{
  "$schema": "https://openapi.vercel.sh/vercel.json",
  "version": 2,
  "buildCommand": "",
  "outputDirectory": "public",
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" }
      ]
    }
  ]
}
```

Deploy to Vercel:

```bash
npm i -g vercel
vercel --prod
```

Every push to `main` automatically updates the Vercel website while your persistent Streamlit workbench stays stateful on `/data/forensight`.

---

## Part 4 — Architecture B: 100% Native on Vercel (Stateless Web App)

If you want everything served solely from Vercel without a second host, expose FORENSIGHT's Streamlit-free `forensics` functions through Vercel's Python runtime (`api/index.py`).

### Limitations of Pure-Vercel Mode
- **Modules supported:** Module 1 (Metadata & Strings), Module 2 (Hashing & Format ID), Module 3 (CTF & Encodings), and Standalone Bundle Verification (`verify_case_bundle`).
- **Module 4 (Persistent Evidence Store):** Requires an external database (e.g., Turso/Postgres) and object storage (e.g., Vercel Blob / S3); local SQLite does not persist on Vercel.
- **Upload cap:** Enforce `<= 4 MiB` in client/server checks to stay under Vercel's 4.5 MiB request body limit.

### Example Vercel Setup (`vercel.json` + `requirements.txt` + `api/inspect.py`)

1. Add a minimal `requirements.txt` for Vercel Python functions (omit `streamlit` to keep bundle size small):

```text
pillow>=13.0.0
cryptography>=50.0.0
defusedxml>=0.7.1
```

2. Add `api/inspect.py` calling `forensight.forensics.inspection.inspect_bytes`:

```python
import base64
import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from forensight.domain.exceptions import ForensightError
from forensight.forensics.inspection import inspect_bytes

MAX_VERCEL_BYTES = 4 * 1024 * 1024  # Respect Vercel 4.5 MiB payload ceiling


class handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > MAX_VERCEL_BYTES:
            self._send_json(413, {"error": "Payload must be between 1 byte and 4 MiB on Vercel."})
            return

        body = json.loads(self.rfile.read(length).decode("utf-8"))
        try:
            raw = base64.b64decode(body["content_b64"])
            report = inspect_bytes(
                filename=body["filename"],
                data=raw,
                max_upload_bytes=MAX_VERCEL_BYTES,
            )
            self._send_json(
                200,
                {
                    "filename": report.filename,
                    "byte_size": report.byte_size,
                    "sha256": report.sha256,
                    "detected_type": report.detected_type,
                    "detected_mime": report.detected_mime,
                    "extension_matches_type": report.extension_matches_type,
                    "indicators": [
                        {"code": i.code, "severity": i.severity, "title": i.title}
                        for i in report.indicators
                    ],
                },
            )
        except (KeyError, ValueError, ForensightError) as exc:
            msg = exc.user_message if isinstance(exc, ForensightError) else "Invalid request payload."
            self._send_json(400, {"error": msg})

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
```

3. Build `public/index.html` using `fetch("/api/inspect", ...)` (and mirror endpoints `/api/hash`, `/api/ctf`, `/api/verify`) and run `vercel --prod`.

---

## Part 5 — Mandatory Security Checklist Before Public Deployment

- **Enable authentication:** Never expose an unauthenticated Evidence Workspace to the public internet. Always set `FORENSIGHT_AUTH_ENABLED=1` and `FORENSIGHT_AUTH_HASH`.
- **Use HTTPS only:** Terminate TLS via Vercel and your backend host so `scrypt` login credentials and uploaded artifacts are encrypted in transit.
- **Pin signing keys in secrets:** Never auto-generate ephemeral signing keys inside stateless containers; provide `FORENSIGHT_SIGNING_PRIVATE_KEY_B64` via host secret management.
- **Do not treat as a public malware sandbox:** FORENSIGHT performs bounded static parsing only; restrict public access to trusted/authenticated examiners.
