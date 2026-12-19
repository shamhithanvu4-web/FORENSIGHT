# FORENSIGHT 2.0 — Forensic Methodology & Provenance Standards

## 1. Core Forensic Principles

1. **Original Evidence Preservation:** Every artifact registered into a case is written atomically (`temp -> flush -> fsync -> os.replace`), chmodded read-only, and immediately re-hashed from disk. Examination opens the stored file strictly read-only (`rb`) and verifies its SHA-256 baseline before reading.
2. **Separation of Observation vs. Interpretation:**
   - *Observed facts*: byte size, magic-byte hex preview, SHA-256 digest, EXIF tags, OOXML XML properties, PDF trailer dictionaries, and hash-chained audit events.
   - *Interpreted / heuristic findings*: extension mismatches, double extensions, embedded macro markers, high entropy, and examiner narrative notes.
3. **Explicit Non-Claims:**
   - A **hash** verifies bit-level identity between byte sequences. It **never** proves authorship, ownership, or authenticity.
   - A **timestamp** records a value alongside its source (`filesystem`, `application_clock`, or `external`). It **never** proves independently that an event occurred at that wall-clock instant.
   - **Metadata** (EXIF, OOXML `dc:creator`, PDF `/Author`) can be forged, stripped, or inherited from templates and does **not** prove identity or document history.

## 2. Cryptographic Integrity & Standalone Verification

Every case export produces:
- A structured Markdown report (`report_markdown`).
- Complete case metadata, evidence baseline records, and ordered `audit_events`.
- A `ReportManifest` signed with **Ed25519**, binding:
  - `report_sha256`
  - `event_chain_head` (final SHA-256 hash of the ordered `audit_events` chain)
  - `event_count` & `evidence_count`
  - `public_key_b64` & `signature_b64`

Verification (`forensight verify <bundle.json>` or UI Verifier) independently checks:
1. Ed25519 signature over canonical manifest JSON.
2. `SHA-256(report_markdown) == manifest.report_sha256`.
3. Every `audit_event` starting from `GENESIS_HASH` (`"0" * 64`), confirming strict `case_seq` continuity (`1..N`), `prev_hash` linkage, and recomputed `event_hash`.
4. `chain_head == manifest.event_chain_head` and matching record counts.
