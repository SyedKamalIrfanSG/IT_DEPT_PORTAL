# IT Department Academic Portal

A role-based academic portal for a college IT department. The existing Flask/Jinja application has been retained rather than replaced with React/Next.js: it already has a large set of integrated academic workflows, and a frontend rewrite would add deployment and maintenance risk without improving the core workflows. The UI uses Bootstrap 5, responsive custom CSS, and Chart.js.

## Main capabilities

- **Super Administrator / HOD:** department dashboard, account administration, professor-class assignments, department-wide academic records, analytics, audit logs, and HOD handover.
- **Professor:** assigned-class dashboard, student account administration within assigned classes, MCQ tests, question bank, assignment creation and grading, resources, announcements, calendar events, and class analytics.
- **Student:** class-scoped dashboard, tests, assignment submission/resubmission, notes and study materials, announcements, calendar, notifications, and released results.
- **Assessment:** server-side MCQ scoring, one attempt per student/test, time-limited attempts, draft/publish controls, result release controls, answer review, manual test creation, and a local document-to-quiz generator.
- **Local NLP quiz generation:** authorized professors and the HOD can upload PDF, DOCX, PPTX, TXT, CSV, TSV and Excel study material, request batches of MCQs, review/select questions, generate additional batches, and create a test from selected or all generated questions. No paid AI API or external network model is called.
- **Bulk student registration:** authorized staff can upload CSV/TSV, XLS/XLSX, PDF, DOCX, PPTX or TXT rosters, review and correct extracted student details, and confirm selected records. Individual manual student registration remains available.
- **Analytics:** role-scoped examination analytics with bar, line, and doughnut/pie visualizations. No pass/fail classification is invented because the system has no configured pass threshold.
- **Security:** password hashing, CSRF protection, role and class authorization, active-account checks on each request, secure cookie settings in production, audit records, and authenticated upload downloads.
- **Database:** SQLite for local development and PostgreSQL support for hosted multi-user deployments.

## Important: first installation does not use a default password

The old hard-coded `ADMIN001 / Admin@12345` bootstrap credential has been removed. A new installation creates its first HOD account interactively so no shared default password is shipped in source code.

## Local setup on Windows 10/11

Install Python 3.10 or newer (Python 3.13 is supported). Open PowerShell in the extracted project directory.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Open `.env` and replace `SECRET_KEY` with a long random value. Generate one with:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Copy the generated value into `.env`. For a local installation, keep `APP_ENV=development` and `DATABASE_URL=sqlite:///department_portal.db`.

Initialize the database and create the first HOD account:

```powershell
flask --app app init-db
flask --app app bootstrap-admin
```

Run the development server:

```powershell
flask --app app run
```

Open `http://127.0.0.1:5000`. The `/health` endpoint reports whether the application can connect to its configured database.

For a production-like Windows deployment, use Waitress rather than Flask's development server:

```powershell
waitress-serve --listen=0.0.0.0:8000 wsgi:app
```

## HOD changes / Super Administrator succession

The Super Administrator is the current HOD. When the HOD changes:

1. The incoming HOD must already have an active professor account. Create it first from **Manage Users → Professors → Add professor**, if necessary.
2. The current HOD signs in and opens **HOD Handover** in the navigation bar.
3. Select the incoming HOD's professor account and enter the current HOD's password.
4. Confirm the handover. The incoming professor account becomes Super Administrator; the outgoing HOD account becomes a professor. Both keep their DNo. and passwords. Existing professor-class mappings and academic records remain attached to their respective accounts.
5. The outgoing HOD is signed out. The incoming HOD signs in with their existing credentials. The action is recorded in the audit log.

This design avoids hard-coding a person's name or account as the permanent HOD. Only the current Super Administrator can perform a handover. Keep at least one trusted, active Super Administrator account and secure its credentials. If the only HOD account is inaccessible and no configured recovery method works, the authorized server operator can use `flask --app app reset-admin-password --dno HOD_DNO` from the server terminal; this action is audit-logged.

## Local document quiz generation and student import

The quiz generator is a lightweight, rule-based NLP pipeline, not a ChatGPT-class generative model. It extracts document text and uses definition-pattern detection, sentence completion, key-term extraction and source-derived distractors. It is strongest on clear explanatory notes and may return fewer questions than requested when the uploaded content does not contain enough distinct facts. Professors must inspect every question and answer before creating/publishing a test. It does not invent missing facts, and it does not use paid or hosted AI APIs. Scanned/image-only PDFs require OCR/selectable text; legacy `.doc` files require `antiword` installed, while legacy `.ppt` should be saved as `.pptx`.

Bulk student import accepts a header row containing DNo, Name, Course, Year and Section (Password is optional). The preview allows corrections and selection. Existing DNos, duplicate rows, invalid class values and classes outside a professor's assignments are rejected. If no password is supplied, a secure random initial password is generated and displayed during the review step; staff must distribute it securely. Manual registration remains available.

These two workflows use temporary JSON staging files under `instance/document_staging`; they do not introduce database tables or change existing records. Abandoned staging files can be removed during routine maintenance after confirming no active import/review is in progress.

## Hosted deployment (recommended college setup)

For real departmental use, deploy behind HTTPS with **PostgreSQL** and persistent file storage. SQLite is suitable for local testing, not the recommended shared production database for simultaneous departmental usage.

Set these environment variables in the hosting provider's secret/configuration panel:

| Variable | Required | Example / purpose |
|---|---:|---|
| `APP_ENV` | Yes | `production` |
| `SECRET_KEY` | Yes | Random secret with at least 32 characters |
| `DATABASE_URL` | Yes | PostgreSQL connection URL; `postgres://` is normalized automatically |
| `UPLOAD_FOLDER` | Yes | Persistent mounted directory, e.g. `/var/data/portal-uploads` |
| `MAX_CONTENT_LENGTH` | No | Defaults to `16777216` (16 MiB) |
| `TRUST_PROXY` | If behind trusted proxy | `1` only when the platform terminates HTTPS and forwards trusted proxy headers |
| `HOST` / `PORT` | Platform-dependent | Usually supplied by the hosting platform |

Build/install command:

```bash
pip install -r requirements.txt
flask --app app init-db
flask --app app bootstrap-admin
```

Start command for Linux hosting:

```bash
gunicorn --workers 3 --threads 4 --timeout 120 --bind 0.0.0.0:${PORT:-8000} wsgi:app
```

The platform must mount a persistent volume for `UPLOAD_FOLDER`; ephemeral container storage can lose student submissions and teaching materials during redeploys. Configure automated PostgreSQL backups and a separate backup policy for uploaded files. Do not commit `.env`, production credentials, database files, or uploaded student work to source control.

## Database backup

For local SQLite development:

```powershell
flask --app app backup-db
```

For PostgreSQL, use the hosting provider's managed backup facility or `pg_dump`. Back up the upload directory as well as the database; database metadata alone cannot restore submitted files.

## Existing installation / preserve current records

This distribution intentionally does **not** include the uploaded development database or uploaded documents/images. Those files can contain student accounts, password hashes, academic records, and personal material. Keep your current `instance/department_portal.db` and `uploads/` directory backed up separately. Do not overwrite or delete them while replacing application code. Before upgrading an existing installation, take a database backup and a copy of the upload directory. Run `flask --app app init-db` after copying the updated code; the portal's compatibility update adds the existing nullable resource description field when required. The new document workflows do not add database tables or alter existing academic records.

If you are moving the college from a local SQLite file to PostgreSQL, plan and test a deliberate data migration first; changing `DATABASE_URL` does not copy existing records or files automatically.

## Project layout

```text
IT_Department_Academic_Portal/
├── app.py
├── document_tools.py       # local document extraction and NLP helpers
├── tests/                  # document-processing unit tests
├── wsgi.py
├── requirements.txt
├── .env.example
├── README.md
├── templates/
├── static/css/style.css
├── uploads/              # persistent user uploads; initially empty
├── instance/             # runtime SQLite database; not shipped
└── backups/              # local database backups; not shipped
```

## Operational checklist before college-wide launch

- Use PostgreSQL and persistent upload storage for the hosted deployment.
- Set a unique production `SECRET_KEY`; enable HTTPS at the hosting platform.
- Create the HOD account using `bootstrap-admin`; remove any test accounts.
- Create professor accounts and verify their class assignments.
- Import/create student accounts and distribute initial passwords securely.
- Test each role using separate accounts, including forbidden cross-class access.
- Test uploads, downloads, resubmissions, grading, test timing, result release, and HOD handover.
- Configure database and upload backups and periodically test restoration.
- Agree with college IT on privacy, retention, access, incident response, and who may view student records.

## Phase 2 completion

- A top-right profile dropdown shows the signed-in user's name, role and username, with password change and logout actions.
- Dark/light mode can be toggled from the profile menu, persists in browser local storage, and broadcasts a theme-change event so analytics charts update without a page-specific toggle.
- The academic calendar provides month, week and upcoming-event views, previous/next navigation, a Today shortcut, event-category labels, event detail pages and a compact overflow treatment for busy dates.
- The interface uses responsive Bootstrap layouts and mobile breakpoints for smaller screens.
- Automated smoke tests protect the profile menu, persistent theme controls, calendar views and responsive/dark-theme styles.

## Phase 2 analytics and workflow hardening

- Analytics supports a direct test filter in addition to course, year, section, subject and submission-date filters. A selected test is checked against the current role's allowed test set before any results are queried.
- Professor analytics includes per-class monthly average trends and a class-average distribution chart; HOD analytics includes a class-average distribution chart. These charts use submitted, valid scored attempts and respect the active filters.
- The question-wise accuracy chart remains intentionally excluded.
- Regression tests cover test-scoped analytics, cross-professor test isolation, assignment submission/grading, and cross-class grading denial.


## Phase 3 security, reliability and deployment hardening

- Enabled Flask-Login strong session protection.
- Added browser security headers: MIME-sniffing protection, same-origin framing, strict referrer policy and disabled camera/microphone/location permissions.
- Authenticated responses use `Cache-Control: no-store` and `Pragma: no-cache` to reduce sensitive-page exposure on shared devices.
- Login and bulk student registration compare department numbers case-insensitively, preventing duplicate accounts that differ only by letter case.
- Added automated regression checks for security headers, session protection, case-insensitive login and authenticated-page cache controls.
- Added [SECURITY.md](SECURITY.md) with production configuration, data handling, backup/restore and incident-response checklists.

Run all regression tests after installing dependencies:

```powershell
python -m compileall -q app.py document_tools.py wsgi.py
python -m unittest discover -s tests -v
```

Phase 3 hardening does not migrate or rewrite existing database records and does not delete uploaded files. Production acceptance still requires validation against the college's actual PostgreSQL database, HTTPS domain, reverse proxy, persistent file volume and backup restoration.

## Known scope and production considerations

- The app supports BCA and MSc CS with configured year/section lists in `app.py`. Confirm the department's official course/year structure before importing the full student roster.
- There is no attendance module and no pass/fail threshold in this release.
- Email/SMS delivery, institutional SSO, and formal data-retention automation are not configured; add these only after the college approves the relevant integrations and policies.
- Image-only/scanned PDFs are not OCR-processed automatically. Use searchable PDFs or extract the text before upload. Legacy `.doc`/`.ppt` extraction depends on local antiword/LibreOffice availability.
- The repository includes a GitHub Actions CI workflow that installs `requirements.txt`, compiles the Python modules, runs the document/roster unit tests and role/class authorization integration tests against an isolated SQLite test database, and parses every Jinja template. The latest CI run completed successfully. This is automated regression coverage, not a certification of the college's production environment. Before launch, still test with representative HOD, professor and student accounts against the actual PostgreSQL instance, HTTPS domain, persistent storage volume and backup/restore process. No software package can be truthfully certified as “perfect” without that environment-specific acceptance testing.

Run the included document-processing unit tests with:

```powershell
python -m unittest discover -s tests -v
```

## Phase 4 academic workflow verification

The academic workflows are covered by isolated Flask integration tests using a temporary SQLite database and temporary upload directory. The regression suite verifies:

- Bulk roster upload, review, and confirmation; only selected, valid student rows are created.
- Document-to-quiz generation staging and uploader ownership checks.
- Resource upload and class-scoped visibility/download restrictions.
- Student assignment submission followed by professor grading and feedback.
- Class-targeted announcements and denial of department-wide publishing by professors.
- Calendar event creation and class-scoped event visibility.

## Phase 5 security and permission verification

The integration suite also verifies:

- Professor password recovery using the configured recovery answer.
- Rejection of disallowed upload extensions without creating a database record.
- Login throttling after repeated failed attempts (eight failed attempts trigger a temporary block).
- Student denial for staff-only calendar creation, upload tools and bulk-registration routes.
- Existing role/class authorization tests for Super Admin, professor and student access, including cross-class restrictions.
- Existing CSRF registration, session protection, security headers, secure production cookie defaults and authenticated-page cache controls.

The latest GitHub Actions run on `main` completed successfully with **36 automated tests passing**, Python compilation passing, and all Jinja templates parsing. The run is recorded at [GitHub Actions](https://github.com/SyedKamalIrfanSG/IT_DEPT_PORTAL/actions/runs/49614281806). These tests use an isolated test database and do not contain or modify live student records.

**Completion boundary:** Phases 4 and 5 are complete for repository-level implementation and automated regression verification. They do not constitute college production acceptance. Actual PostgreSQL deployment, HTTPS/reverse-proxy configuration, persistent upload storage, real-account walkthroughs and a tested backup restoration must still be completed in the college hosting environment.


## Phase 6 — final integration and deployment readiness

Phase 6 adds a repeatable production preflight check. After configuring production environment variables, deploying the code, and initializing the database, run the following from the project root:

```bash
flask --app app init-db
flask --app app bootstrap-admin
python deployment_check.py
```

The checker verifies production mode, secret-key length, PostgreSQL selection, secure session cookies, upload-directory write access, database connectivity, required application tables, and the presence of an active HOD account. It prints pass/fail results without displaying secrets or database credentials and exits with a non-zero status if any check fails. Run it again after deployment configuration or database changes.

The public `/health` endpoint performs a lightweight database connectivity check and returns HTTP 200 when the database is reachable or HTTP 503 when it is unavailable. It intentionally does not expose environment variables, connection strings, table names or user data.

### Final release procedure

1. Back up the existing SQLite database and the complete upload directory before updating a current installation.
2. Install the pinned dependencies and deploy the current `main` branch.
3. Configure `APP_ENV=production`, a unique `SECRET_KEY` (32+ characters), PostgreSQL `DATABASE_URL`, and a persistent `UPLOAD_FOLDER`.
4. Configure HTTPS at the hosting platform. Set `TRUST_PROXY=1` only for a trusted proxy configured to forward the expected headers.
5. Run `flask --app app init-db`; create the first HOD only on a genuinely new installation with `flask --app app bootstrap-admin`.
6. Run `python deployment_check.py` and require every check to pass.
7. Walk through HOD, professor and student workflows using non-production test accounts; verify class boundaries, tests/timers, result release, resources, assignments, announcements, calendar and analytics.
8. Verify that uploaded files survive a redeploy, configure database and upload backups, and perform a restoration drill before inviting students.
9. Remove test accounts and rotate any temporary credentials before launch.

### Phase 6 completion boundary

Repository-side release preparation, deployment preflight tooling, health endpoint regression coverage, Python compilation, application tests and template parsing are automated in CI. A live production deployment is deliberately not claimed: it requires the college's PostgreSQL service, HTTPS domain/reverse proxy, persistent storage, real role accounts, and an observed backup restoration. Those external services and acceptance actions cannot be completed from this repository alone.


## Optional Supabase Storage and Brevo email integrations

See [`docs/SUPABASE_BREVO_SETUP.md`](docs/SUPABASE_BREVO_SETUP.md) for server-side configuration. Supabase Storage can hold private portal uploads and Brevo can send student account activation links. Student passwords are set by students through single-use, 24-hour activation links; passwords are never emailed. Bulk roster files should include an `Email` column alongside DNo, Name, Course, Year and Section. Keep `UPLOAD_STORAGE_BACKEND=local` until the private bucket and service credentials have been configured and verified. Existing Render database and file data must be backed up and migrated separately before changing production configuration.
