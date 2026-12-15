"""Production readiness checks for a configured portal deployment.

Run after setting production environment variables and executing init-db /
bootstrap-admin:
    python deployment_check.py

This performs read-only database checks and a temporary write probe in the
configured upload directory. It never prints connection strings or secrets.
"""
import os
import sys
import tempfile

from sqlalchemy import inspect, text

from app import APP_ENV, app, db, User


REQUIRED_TABLES = {
    "user",
    "professor_class",
    "test",
    "question",
    "attempt",
    "student_answer",
    "resource",
    "assignment",
    "submission",
    "announcement",
    "academic_event",
    "login_event",
    "activity_log",
    "notification",
}


def main():
    checks = []

    def record(label, passed, detail):
        checks.append((label, bool(passed), detail))

    record("Production mode", APP_ENV == "production",
           "APP_ENV must be production.")
    record("Secret key", len(app.config.get("SECRET_KEY", "")) >= 32,
           "A secret of at least 32 characters is required.")
    record("PostgreSQL", db.engine.dialect.name == "postgresql",
           "The production database must be PostgreSQL.")
    record("Secure session cookie", app.config.get("SESSION_COOKIE_SECURE") is True,
           "Secure cookies must be enabled.")

    upload_dir = app.config["UPLOAD_FOLDER"]
    try:
        os.makedirs(upload_dir, exist_ok=True)
        with tempfile.NamedTemporaryFile(prefix=".portal-check-", dir=upload_dir,
                                          delete=True):
            pass
        upload_ok, upload_detail = True, "Configured upload directory is writable."
    except OSError:
        upload_ok, upload_detail = False, "Upload directory is not writable."
    record("Persistent upload directory", upload_ok, upload_detail)

    try:
        with app.app_context():
            db.session.execute(text("SELECT 1"))
            tables = set(inspect(db.engine).get_table_names())
            missing = sorted(REQUIRED_TABLES - tables)
            record("Database connection", True, "Database query succeeded.")
            record("Database schema", not missing,
                   "Required tables are present." if not missing
                   else "Missing tables: " + ", ".join(missing))
            admin_exists = User.query.filter_by(
                role="superadmin", is_active_account=True
            ).first() is not None
            record("Active HOD account", admin_exists,
                   "An active Super Administrator exists." if admin_exists
                   else "Run the bootstrap-admin command to create the first HOD.")
    except Exception:
        db.session.rollback()
        record("Database connection", False,
               "Database connection or schema inspection failed; check server logs.")

    failed = [item for item in checks if not item[1]]
    for label, passed, detail in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {label}: {detail}")
    print(f"\n{len(checks) - len(failed)}/{len(checks)} readiness checks passed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
