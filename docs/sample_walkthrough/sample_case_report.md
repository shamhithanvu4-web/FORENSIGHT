# FORENSIGHT Case Report — Demo Case — Phishing Attachment & Metadata Triage

## 1. Case Metadata
- **Case ID:** `CASE-20261218-95E06F`
- **Lead Examiner:** examiner_dj
- **Scope:** Static header, OOXML/EXIF metadata, integrity baseline, and signed export
- **Created (UTC):** 2026-12-18T14:06:54.129944+00:00 *(source: `application_clock`)*
- **Report Generated (UTC):** 2026-12-18T14:06:54.330378+00:00 *(source: `application_clock`)*
- **Description:** Reproducible sample investigation demonstrating FORENSIGHT 2.0.

## 2. Forensic Methodology & Limitations
- **Evidence Handling:** Registered artifacts are copied atomically through a temporary file, flushed/synced, stored read-only under non-user-controlled names, and re-hashed immediately after storage.
- **Hash Semantics:** SHA-256 digests verify bit-level identity against the stored copy; a hash does **not** prove authorship, ownership, or legal provenance.
- **Timestamp Semantics:** Every timestamp records its provenance (`filesystem`, `application_clock`, or `external`). A recorded timestamp does **not** independently prove that a real-world event occurred at that instant.
- **Scope Boundary:** FORENSIGHT is a local investigation workbench, not an isolated malware detonation sandbox or court-certified acquisition suite.

## 3. Observed Evidence Inventory
| Evidence ID | Original Filename | Size (Bytes) | State | SHA-256 | Registered (UTC / Source) | Last Verified (UTC) |
|---|---|---:|---|---|---|---|
| `EVD-D5DB4F6536` | `capture_preview.png` | 379 | `examined` | `4bf88862a24802b81a3b6febf4532e2f0e46bd961c8af1cbea69949bef1234db` | 2026-12-18T14:06:54.153699+00:00 (`application_clock`) | 2026-12-18T14:06:54.174333+00:00 |
| `EVD-88B6683E13` | `audit_memo.docx` | 601 | `examined` | `46a526cb197b90b0c7fd79c6a7581ab0b669ead27e4c2619869723259236509f` | 2026-12-18T14:06:54.210158+00:00 (`application_clock`) | 2026-12-18T14:06:54.231853+00:00 |
| `EVD-E3A28D3463` | `vendor_invoice.pdf` | 162 | `examined` | `ea9a31793a152682cec8958b6ca8e36fb13afd999a30618483ea92fbc93db6ec` | 2026-12-18T14:06:54.261718+00:00 (`application_clock`) | 2026-12-18T14:06:54.284844+00:00 |

## 4. Observed Artifacts vs. Examiner Interpretation
### Observed Integrity & Chain State (Technical Record)
- **Evidence Count:** 3
- **Audit Chain Status:** VERIFIED (15 events, head `c94b9c08df379cf6463ec6f1c633486fa5713bfde2acc44af34a9603d42acef1`)

### Examiner Interpretation / Notes (Non-Automated Finding)
Static inspection completed cleanly. Observed metadata properties are documented as technical artifacts only.

## 5. Chronological Activity Log (Hash-Chained)
| Seq | Timestamp (UTC) | Source | Actor | Action | Evidence ID | Detail | Event Hash (prefix) |
|---:|---|---|---|---|---|---|---|
| 1 | 2026-12-18T14:06:54.129944+00:00 | `application_clock` | examiner_dj | `CASE_CREATED` | — | Case 'Demo Case — Phishing Attachment & Metadata Triage' initialized (scope: Static header, OOXML/EXIF metadata, integrity baseline, and signed export). | `c9287a486658c69e` |
| 2 | 2026-12-18T14:06:54.153699+00:00 | `application_clock` | examiner_dj | `EVIDENCE_REGISTERED` | `EVD-D5DB4F6536` | Registered 'capture_preview.png' (379 bytes) SHA-256=4bf88862a24802b81a3b6febf4532e2f0e46bd961c8af1cbea69949bef1234db. | `e1c3271324e50b7a` |
| 3 | 2026-12-18T14:06:54.163933+00:00 | `application_clock` | examiner_dj | `INTEGRITY_VERIFIED` | `EVD-D5DB4F6536` | SHA-256 re-verification succeeded (4bf88862a24802b81a3b6febf4532e2f0e46bd961c8af1cbea69949bef1234db). | `43648a2664d0dea8` |
| 4 | 2026-12-18T14:06:54.176190+00:00 | `application_clock` | examiner_dj | `INTEGRITY_VERIFIED` | `EVD-D5DB4F6536` | SHA-256 re-verification succeeded (4bf88862a24802b81a3b6febf4532e2f0e46bd961c8af1cbea69949bef1234db). | `0856b3575a1cda54` |
| 5 | 2026-12-18T14:06:54.192546+00:00 | `application_clock` | examiner_dj | `EVIDENCE_EXAMINED` | `EVD-D5DB4F6536` | Read-only metadata inspection completed: PNG Image, 0 indicator(s). | `1ef3fc1847b51019` |
| 6 | 2026-12-18T14:06:54.210158+00:00 | `application_clock` | examiner_dj | `EVIDENCE_REGISTERED` | `EVD-88B6683E13` | Registered 'audit_memo.docx' (601 bytes) SHA-256=46a526cb197b90b0c7fd79c6a7581ab0b669ead27e4c2619869723259236509f. | `a342898bb6c9415d` |
| 7 | 2026-12-18T14:06:54.221315+00:00 | `application_clock` | examiner_dj | `INTEGRITY_VERIFIED` | `EVD-88B6683E13` | SHA-256 re-verification succeeded (46a526cb197b90b0c7fd79c6a7581ab0b669ead27e4c2619869723259236509f). | `c8cfd01e20642d0f` |
| 8 | 2026-12-18T14:06:54.232853+00:00 | `application_clock` | examiner_dj | `INTEGRITY_VERIFIED` | `EVD-88B6683E13` | SHA-256 re-verification succeeded (46a526cb197b90b0c7fd79c6a7581ab0b669ead27e4c2619869723259236509f). | `eccd9b39f3bec4bf` |
| 9 | 2026-12-18T14:06:54.247606+00:00 | `application_clock` | examiner_dj | `EVIDENCE_EXAMINED` | `EVD-88B6683E13` | Read-only metadata inspection completed: OOXML Word Document (DOCX), 0 indicator(s). | `eadd27139ff5fe8c` |
| 10 | 2026-12-18T14:06:54.261718+00:00 | `application_clock` | examiner_dj | `EVIDENCE_REGISTERED` | `EVD-E3A28D3463` | Registered 'vendor_invoice.pdf' (162 bytes) SHA-256=ea9a31793a152682cec8958b6ca8e36fb13afd999a30618483ea92fbc93db6ec. | `7c02ece22c134588` |
| 11 | 2026-12-18T14:06:54.271697+00:00 | `application_clock` | examiner_dj | `INTEGRITY_VERIFIED` | `EVD-E3A28D3463` | SHA-256 re-verification succeeded (ea9a31793a152682cec8958b6ca8e36fb13afd999a30618483ea92fbc93db6ec). | `e64075f3887fd7f3` |
| 12 | 2026-12-18T14:06:54.285845+00:00 | `application_clock` | examiner_dj | `INTEGRITY_VERIFIED` | `EVD-E3A28D3463` | SHA-256 re-verification succeeded (ea9a31793a152682cec8958b6ca8e36fb13afd999a30618483ea92fbc93db6ec). | `573bcc5df7c7796f` |
| 13 | 2026-12-18T14:06:54.298570+00:00 | `application_clock` | examiner_dj | `EVIDENCE_EXAMINED` | `EVD-E3A28D3463` | Read-only metadata inspection completed: PDF Document, 0 indicator(s). | `d56776d1084a5192` |
| 14 | 2026-12-18T14:06:54.309003+00:00 | `application_clock` | examiner_dj | `EXAMINER_NOTE` | — | All three artifacts matched baseline SHA-256 and exhibited no active script markers. | `6a946d908782099b` |
| 15 | 2026-12-18T14:06:54.316630+00:00 | `application_clock` | examiner_dj | `CASE_REPORT_EXPORTED` | — | Generated structured Markdown report and Ed25519 signed manifest. | `c94b9c08df379cf6` |
