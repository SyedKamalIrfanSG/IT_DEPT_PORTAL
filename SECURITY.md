# Security and operational checklist

This portal stores student identifiers, password hashes, assessment results, submissions and teaching files. Treat the database and upload directory as confidential college records.

## Application controls

- Passwords and recovery answers are stored as Werkzeug password hashes, never plaintext.
- CSRF protection is enabled for state-changing forms.
- Login attempts are rate-limited using recent failed-login records.
- Flask-Login strong session protection is enabled.
- Browser responses include MIME-sniffing, framing, referrer and permissions policy headers.
- Authenticated pages are marked `Cache-Control: no-store` to reduce exposure on shared devices.
- Production cookies are secure and HTTP-only; production startup requires a sufficiently long secret and PostgreSQL.
- Student DNo lookups and bulk-import duplicate checks are case-insensitive.
- Uploads use allowlisted extensions, sanitized original names and random stored names; downloads must remain behind authenticated, class-scoped routes.

## Required deployment practices

1. Set `APP_ENV=production`, a unique `SECRET_KEY` of at least 32 characters, PostgreSQL `DATABASE_URL`, and a persistent `UPLOAD_FOLDER`.
2. Terminate HTTPS at the hosting platform. Set `TRUST_PROXY=1` only when the proxy is trusted and correctly configured.
3. Keep `.env`, database files, backups, uploaded documents and student credentials out of Git.
4. Restrict GitHub repository access to maintainers who need it; review workflow permissions before adding third-party actions.
5. Back up PostgreSQL and the upload volume independently. Test restoration, not just backup creation.
6. Create separate HOD, professor and student test accounts. Verify assigned-class boundaries, result release, file access, password recovery and account deactivation before launch.
7. Establish college-approved retention, deletion, incident-response and access-review procedures.

## Incident response

If credentials or student data may have been exposed, restrict access, preserve relevant logs, rotate the production secret and affected credentials, inspect database and upload access, restore from a known-good backup if needed, and follow the college's reporting process. Do not publish student data or production logs in GitHub issues.

## Limits

Automated tests are regression checks, not a penetration test or a certification. The college must validate its actual hosting provider, reverse proxy, PostgreSQL permissions, persistent storage, backup restoration and privacy policy before production use.
