# FORENSIGHT 2.0 — Architecture & Data Flow

## 1. Layered Architecture

FORENSIGHT enforces strict separation of concerns across four layers so forensic logic remains deterministic, testable, and independent of Streamlit:

```mermaid
flowchart TB
    UI["Presentation Layer (src/forensight/ui/)\nStreamlit views, theme CSS, SHA-256 st.cache_data"]
    SVC["Application Service Layer (src/forensight/services/)\nWorkbenchService, error sanitization, orchestration"]
    DOM["Forensic Domain & Security (src/forensight/forensics/, security/, domain/)\nHashing, magic/OOXML/PDF/EXIF inspection, strings, CTF, audit chain, Ed25519"]
    PER["Persistence Layer (src/forensight/persistence/)\nSQLite (WAL, FKs, indexed pagination) + Atomic Read-Only EvidenceStore"]

    UI --> SVC
    SVC --> DOM
    SVC --> PER
    PER --> DOM
```

### Architecture Decisions (ADRs)

1. **Zero Streamlit Imports in Domain & Persistence:**
   `forensics/`, `security/`, `persistence/`, `domain/`, and `services/` contain zero imports from `streamlit`. All forensic parsing, hashing, audit chaining, and signing execute cleanly via CLI (`forensight verify`), unit tests, and benchmarks.
2. **Dependency Injection (`ForensightConfig`):**
   Database paths, evidence store roots, signing key directories, upload ceilings, and parser safety limits are injected through `ForensightConfig`, enabling isolated temporary test sandboxes and deterministic configuration.
3. **Single-Pass Chunked & Bounded I/O:**
   Hashing reads 1 MiB chunks (`MD5`, `SHA-1`, `SHA-256` simultaneously). Magic-byte detection inspects only the first 512 bytes. PDF scanning inspects bounded 256 KiB head/tail slices. String extraction scans 4 MiB chunks (or `mmap` on disk) under a 1.75 s / 5,000-string ceiling.
4. **Non-User-Controlled Evidence Storage Names:**
   Original filenames are preserved strictly as metadata in SQLite while physical artifacts are stored as `<EVIDENCE_ID>.bin` inside the evidence store.

## 2. Evidence Flow & Integrity Lifecycle

```mermaid
sequenceDiagram
    participant E as Examiner / UI
    participant S as WorkbenchService
    participant ES as EvidenceStore
    participant DB as SQLite (Audit Chain)

    E->>S: Upload artifact (<= 25 MiB) + filename
    S->>S: Sanitize filename & validate byte ceiling
    S->>ES: ingest_bytes(evidence_id, data)
    ES->>ES: Write restricted temp file + flush + os.fsync()
    ES->>ES: Atomic os.replace() -> <evidence_id>.bin
    ES->>ES: chmod read-only (0o444) & re-hash from disk
    alt Re-hash mismatch
        ES-->>S: Raise EvidenceIntegrityError & delete corrupt file
    else Re-hash verified
        ES-->>S: Return (storage_filename, sha256, byte_size)
        S->>DB: Insert evidence (REGISTERED) + append hash-chained event
    end
```

## 3. Evidence State Machine

```mermaid
stateDiagram-v2
    [*] --> registered : Atomic ingest + post-move SHA-256 match
    registered --> verified : Explicit integrity re-hash matches
    registered --> examined : Integrity check + read-only inspection
    verified --> examined : Read-only inspection
    examined --> verified : Subsequent integrity re-hash matches
    registered --> modified : Re-hash mismatch (tamper alert)
    verified --> modified : Re-hash mismatch (tamper alert)
    examined --> modified : Re-hash mismatch (tamper alert)
    registered --> missing : Backing .bin file absent on disk
    verified --> missing : Backing .bin file absent on disk
    examined --> missing : Backing .bin file absent on disk
    registered --> failed : Bounded parser halted safely
```
