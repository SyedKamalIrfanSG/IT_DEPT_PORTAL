# Build notes — document workflows

## Added

- A local, offline document-to-MCQ workflow for professors and the HOD under **Tests → Generate quiz from document**.
- A question-count prompt (1–50 per batch), source excerpts, individual question selection, Select All/Clear Selection, repeat generation, selection preservation between batches, and the **Publish All Generated Questions** action.
- A test is created only from approved questions. It remains a draft unless the staff member explicitly checks **Publish test immediately**.
- A bulk student roster workflow under **Manage Students → Bulk add students**, with extracted-row review, editable fields, selection, duplicate checks, class authorization and secure random initial passwords when no password column is provided.
- Existing manual test creation and individual manual student registration remain available.

## Local processing and supported formats

- Quiz/source text extraction: PDF, DOCX, PPTX, TXT, CSV, TSV, XLSX, XLS and XLSM. Legacy DOC uses antiword or LibreOffice; legacy PPT uses LibreOffice.
- Student roster extraction: the same document/spreadsheet formats, with a header-based parser and a simple PDF-style whitespace-row fallback.
- No paid API, API key, hosted LLM or external inference call is used.
- The question engine is lightweight rule-based NLP (definition-pattern detection, key-term extraction and sentence completion). It is not equivalent to a large generative language model. It may produce fewer questions than requested when the source lacks enough distinct facts. Professors must review all questions and answers.
- Scanned/image-only PDFs and images are not OCR processed. Convert them to searchable text/PDF before uploading. Legacy formats require the optional local utilities noted above.

## Data protection and compatibility

- The new workflows do not add database tables or columns and do not rewrite existing records.
- Drafts and import previews are stored as temporary JSON files under `instance/document_staging`, protected by a random 128-bit token and an owner check. Abandoned staging files older than 24 hours are cleaned when another stage is written.
- Student records are not inserted until the user confirms the preview. Existing DNos, duplicate rows, invalid class values and professor access violations are skipped.
- Back up the existing database and upload folder before replacing the application code, as described in README.md.

## Validation performed in this build environment

- Python syntax compilation passed.
- Five document-tools unit tests passed.
- All Jinja templates parsed successfully.
- Flask route-level integration is now exercised by `tests/test_phase4_5_workflows.py` and the existing role-access suite in GitHub Actions. The successful main-branch run on 2026-12-15 executed all 36 tests, including the Phase 4/5 workflows, with no failures. This verifies repository behavior against isolated SQLite fixtures; it does not replace production acceptance against the college's PostgreSQL instance, HTTPS domain, persistent file volume and real user accounts.


## Phase 6 — final integration and deployment readiness

- Added `deployment_check.py`, a production preflight utility that checks production mode, secret length, PostgreSQL, secure cookies, writable upload storage, database connectivity, required tables and an active HOD account.
- Added smoke coverage for the database health endpoint and the deployment preflight requirements.
- Documented the ordered release procedure, existing-data backup precautions, role-based acceptance walkthrough and the explicit boundary between repository verification and college-hosted production acceptance.
- The preflight checker is intended to run after environment configuration and database initialization; it does not create accounts, modify academic records, migrate data or perform a backup restore.
