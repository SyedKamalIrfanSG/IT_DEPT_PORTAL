# Supabase Storage and Brevo integration

The application continues to use Flask-Login for authentication and SQLAlchemy/PostgreSQL for application data. Supabase Auth is not enabled or required.

## Supabase PostgreSQL
Create a Supabase project and use its PostgreSQL connection string for `DATABASE_URL`. For a hosted Render web service, prefer the Supabase session pooler connection string where direct IPv6 connectivity is unavailable. Preserve the current Render database until a verified backup and migration have been completed.

## Supabase Storage
1. Create a **private** Storage bucket named `portal-uploads`.
2. Add `UPLOAD_STORAGE_BACKEND=supabase`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, and `SUPABASE_STORAGE_BUCKET=portal-uploads` to the server environment.
3. Keep the service-role key server-side only. Never expose it in browser JavaScript or commit it.
4. Files are uploaded to the private bucket and downloaded using short-lived signed URLs. The application checks the user's existing class/assignment permissions before creating a signed URL.
5. Keep `UPLOAD_STORAGE_BACKEND=local` until the bucket and credentials are configured and tested.

## Brevo transactional email
1. Create/verify the sending domain or sender address in Brevo.
2. Create an API key for transactional email.
3. Set `BREVO_API_KEY`, `BREVO_SENDER_EMAIL`, and optionally `BREVO_SENDER_NAME` on the server.
4. Set `PUBLIC_APP_URL` to the canonical HTTPS portal address so activation links use the correct public hostname.
5. The mail client sends transactional messages through Brevo's HTTPS API. It does not send account passwords.

## Safety and rollout
- Do not change the production `DATABASE_URL` until a full database backup has been exported and restored into Supabase successfully.
- Do not switch file storage until test uploads, downloads, replacements, and deletions pass.
- Keep secrets in Render Environment settings or a local untracked `.env` file.
- Free-tier quotas, pausing, backups, and service availability must be reviewed before a college-wide production launch.
