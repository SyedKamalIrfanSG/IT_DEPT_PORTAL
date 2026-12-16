import calendar as calendar_module
import json
import uuid
import re
import click
import math
import os
import secrets
import hmac
import hashlib
from datetime import date as date_type, datetime, time as time_type, timedelta
from zoneinfo import ZoneInfo
from functools import wraps
from markupsafe import escape

from flask import (
    Flask, render_template, redirect, url_for, flash,
    request, abort, send_from_directory, render_template_string
)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import Integer, cast, func, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import joinedload
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from email_validator import validate_email, EmailNotValidError


# ============================================================
# APPLICATION CONFIGURATION
# ============================================================

app = Flask(__name__)
APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
SECRET_KEY = os.getenv("SECRET_KEY")
if APP_ENV == "production" and (not SECRET_KEY or len(SECRET_KEY) < 32):
    raise RuntimeError("Production requires SECRET_KEY with at least 32 characters.")
if not SECRET_KEY:
    SECRET_KEY = secrets.token_urlsafe(48)
    app.logger.warning("No SECRET_KEY supplied; using a temporary development key. Sessions reset on restart.")
app.config.update(
    SECRET_KEY=SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=APP_ENV == "production",
    REMEMBER_COOKIE_HTTPONLY=True,
    REMEMBER_COOKIE_SECURE=APP_ENV == "production",
    PREFERRED_URL_SCHEME="https" if APP_ENV == "production" else "http",
)
if os.getenv("TRUST_PROXY", "0") == "1":
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

db_url = os.getenv("DATABASE_URL", "sqlite:///department_portal.db").strip()
if db_url.startswith("postgres://"):
    db_url = db_url.replace("postgres://", "postgresql://", 1)
if db_url.startswith("postgresql://") and "+psycopg" not in db_url:
    db_url = db_url.replace("postgresql://", "postgresql+psycopg://", 1)
if APP_ENV == "production" and not db_url.startswith("postgresql+psycopg://"):
    raise RuntimeError("Production deployments must configure PostgreSQL using DATABASE_URL.")
app.config["SQLALCHEMY_DATABASE_URI"] = db_url
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"pool_pre_ping": True, "pool_recycle": 300}
app.config["UPLOAD_FOLDER"] = os.path.abspath(os.getenv("UPLOAD_FOLDER", "uploads"))
app.config["UPLOAD_STORAGE_BACKEND"] = os.getenv("UPLOAD_STORAGE_BACKEND", "local").strip().lower()
if app.config["UPLOAD_STORAGE_BACKEND"] not in {"local", "supabase"}:
    raise RuntimeError("UPLOAD_STORAGE_BACKEND must be either local or supabase.")
app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("MAX_CONTENT_LENGTH", 16 * 1024 * 1024))
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

db = SQLAlchemy(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message_category = "warning"

csrf = CSRFProtect(app)

# Strong session protection invalidates a session when its client fingerprint
# changes materially (for example, an unexpected IP/user-agent change).
login_manager.session_protection = "strong"


@app.after_request
def add_security_headers(response):
    """Apply safe browser defaults without imposing a brittle inline-script CSP."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=()"
    )
    if APP_ENV == "production":
        response.headers.setdefault(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains"
        )
    if current_user.is_authenticated:
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("Pragma", "no-cache")
    return response


# ============================================================
# DEPARTMENT CONFIGURATION
# ============================================================

COURSES = ["BCA", "MSc CS"]

YEARS = [
    "First Year",
    "Second Year",
    "Third Year"
]

SECTIONS = ["A", "B"]

ACADEMIC_EVENT_CATEGORIES = {
    "examination": "Examination",
    "seminar": "Seminar",
    "workshop": "Workshop",
    "holiday": "Holiday",
    "department_event": "Department Event",
}

ACADEMIC_EVENT_CATEGORY_COLORS = {
    "examination": "danger",
    "seminar": "primary",
    "workshop": "success",
    "holiday": "warning",
    "department_event": "info",
}

ALLOWED_EXTENSIONS = {
    "pdf", "doc", "docx", "ppt", "pptx",
    "txt", "csv", "tsv", "xls", "xlsx", "xlsm",
    "jpg", "jpeg", "png", "zip"
}

from document_tools import (extract_document_text, generate_mcqs, parse_student_roster,
                             normalize_course, normalize_year)

STAGING_FOLDER = os.path.join(app.instance_path, "document_staging")
os.makedirs(STAGING_FOLDER, exist_ok=True)
MAX_IMPORT_ROWS = 2000

def _stage_path(token):
    if not re.fullmatch(r"[a-f0-9]{32}", str(token or "")):
        abort(404)
    return os.path.join(STAGING_FOLDER, token + ".json")

def _read_stage(token):
    path = _stage_path(token)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        abort(404)
    if payload.get("owner_id") != current_user.id:
        abort(403)
    return payload

def _write_stage(token, payload):
    # Staging may contain extracted course notes or one-time initial passwords.
    # Remove abandoned staging records after 24 hours.
    try:
        cutoff = datetime.now().timestamp() - 86400
        for entry in os.scandir(STAGING_FOLDER):
            if entry.is_file() and entry.stat().st_mtime < cutoff:
                os.remove(entry.path)
    except OSError:
        pass
    path = _stage_path(token)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False)
    try:
        os.chmod(temporary, 0o600)
    except OSError:
        pass
    os.replace(temporary, path)

def _delete_stage(token):
    try:
        os.remove(_stage_path(token))
    except OSError:
        pass



# ============================================================
# TIME CONFIGURATION
# ============================================================

# The portal uses Indian Standard Time consistently, regardless
# of the computer/server timezone. Database DateTime columns
# remain timezone-naive for compatibility with the existing DB.

IST = ZoneInfo("Asia/Kolkata")


def current_time():
    """Return the current IST time as a naive datetime for SQLite."""
    return datetime.now(IST).replace(tzinfo=None)


def datetime_to_epoch_ms(value):
    """Convert a naive IST or aware datetime to Unix milliseconds."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=IST)
    else:
        value = value.astimezone(IST)
    return int(value.timestamp() * 1000)


# ============================================================
# DATABASE MODELS
# ============================================================

class User(UserMixin, db.Model):

    id = db.Column(db.Integer, primary_key=True)

    dno = db.Column(db.String(40), unique=True, nullable=False)

    name = db.Column(db.String(120), nullable=False)

    password_hash = db.Column(db.String(255), nullable=False)

    role = db.Column(db.String(20), nullable=False)

    course = db.Column(db.String(30))
    year = db.Column(db.String(30))
    section = db.Column(db.String(5))

    subject = db.Column(db.String(120))
    email = db.Column(db.String(254), unique=True, index=True)
    email_verified = db.Column(db.Boolean, default=False, nullable=False)

    is_active_account = db.Column(
        db.Boolean,
        default=True,
        nullable=False
    )

    recovery_question = db.Column(db.String(250))
    recovery_answer_hash = db.Column(db.String(255))

    created_at = db.Column(
        db.DateTime,
        default=current_time
    )

    @property
    def is_active(self):
        return self.is_active_account


class AccountActivation(db.Model):
    """Single-use activation token; only a SHA-256 hash is stored."""
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id", ondelete="CASCADE"),
                        nullable=False, index=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    expires_at = db.Column(db.DateTime, nullable=False)
    used_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=current_time, nullable=False)
    user = db.relationship("User", backref=db.backref("activation_tokens", cascade="all, delete-orphan"))


class Notification(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    recipient_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    title = db.Column(db.String(255), nullable=False)
    message = db.Column(db.Text, nullable=False)
    link = db.Column(db.String(500))
    event_key = db.Column(db.String(255), nullable=False)

    is_read = db.Column(
        db.Boolean,
        default=False,
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        default=current_time,
        nullable=False
    )

    recipient = db.relationship(
        "User",
        foreign_keys=[recipient_id],
        backref=db.backref(
            "notifications",
            cascade="all, delete-orphan"
        )
    )

    __table_args__ = (
        db.UniqueConstraint(
            "recipient_id",
            "event_key",
            name="unique_notification_event_per_recipient"
        ),
    )


class ProfessorClass(db.Model):
    """
    Assigns one professor to one class.

    A professor can have multiple class assignments.
    Multiple professors can be assigned to the same class.
    """

    id = db.Column(db.Integer, primary_key=True)

    professor_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id", ondelete="CASCADE"),
        nullable=False
    )

    course = db.Column(db.String(30), nullable=False)
    year = db.Column(db.String(30), nullable=False)
    section = db.Column(db.String(5), nullable=False)

    assigned_at = db.Column(
        db.DateTime,
        default=current_time
    )

    professor = db.relationship(
        "User",
        foreign_keys=[professor_id],
        backref=db.backref(
            "class_assignments",
            cascade="all, delete-orphan"
        )
    )

    __table_args__ = (
        db.UniqueConstraint(
            "professor_id",
            "course",
            "year",
            "section",
            name="unique_professor_class"
        ),
    )


class LoginEvent(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=True
    )

    login_name = db.Column(db.String(40))
    event = db.Column(db.String(30), nullable=False)
    ip_address = db.Column(db.String(60))

    created_at = db.Column(
        db.DateTime,
        default=current_time
    )

    user = db.relationship("User")


class ActivityLog(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=True
    )

    action = db.Column(db.String(250), nullable=False)

    created_at = db.Column(
        db.DateTime,
        default=current_time
    )

    user = db.relationship("User")


class Test(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    title = db.Column(db.String(180), nullable=False)
    subject = db.Column(db.String(120), nullable=False)

    course = db.Column(db.String(30), nullable=False)
    year = db.Column(db.String(30), nullable=False)
    section = db.Column(db.String(5), nullable=False)

    duration_minutes = db.Column(db.Integer, default=20)
    total_marks = db.Column(db.Integer, default=0)

    start_at = db.Column(db.DateTime, nullable=True)
    end_at = db.Column(db.DateTime, nullable=True)

    published = db.Column(db.Boolean, default=False)
    release_results = db.Column(db.Boolean, default=False)

    created_by = db.Column(
        db.Integer,
        db.ForeignKey("user.id")
    )

    created_at = db.Column(
        db.DateTime,
        default=current_time
    )

    creator = db.relationship(
        "User",
        foreign_keys=[created_by]
    )

    questions = db.relationship(
        "Question",
        cascade="all, delete-orphan",
        backref="test"
    )

    attempts = db.relationship(
        "Attempt",
        cascade="all, delete-orphan",
        backref="test"
    )


class Question(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    test_id = db.Column(
        db.Integer,
        db.ForeignKey("test.id"),
        nullable=False
    )

    prompt = db.Column(db.Text, nullable=False)

    option_a = db.Column(db.String(500), nullable=False)
    option_b = db.Column(db.String(500), nullable=False)
    option_c = db.Column(db.String(500), nullable=False)
    option_d = db.Column(db.String(500), nullable=False)

    correct = db.Column(db.String(1), nullable=False)

    marks = db.Column(db.Integer, default=1)


class QuestionBankItem(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    owner_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    subject = db.Column(db.String(120), nullable=False)
    topic = db.Column(db.String(120), nullable=False)
    difficulty = db.Column(db.String(20), nullable=False)

    course = db.Column(db.String(30), nullable=False)
    year = db.Column(db.String(30), nullable=False)
    section = db.Column(db.String(5), nullable=False)

    prompt = db.Column(db.Text, nullable=False)
    option_a = db.Column(db.String(500), nullable=False)
    option_b = db.Column(db.String(500), nullable=False)
    option_c = db.Column(db.String(500), nullable=False)
    option_d = db.Column(db.String(500), nullable=False)
    correct = db.Column(db.String(1), nullable=False)
    marks = db.Column(db.Integer, nullable=False, default=1)

    created_at = db.Column(db.DateTime, default=current_time, nullable=False)
    updated_at = db.Column(
        db.DateTime,
        default=current_time,
        onupdate=current_time,
        nullable=False
    )

    owner = db.relationship(
        "User",
        foreign_keys=[owner_id],
        backref=db.backref("question_bank_items", cascade="all, delete-orphan")
    )


class Attempt(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    test_id = db.Column(
        db.Integer,
        db.ForeignKey("test.id"),
        nullable=False
    )

    student_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    started_at = db.Column(
        db.DateTime,
        default=current_time
    )

    submitted_at = db.Column(db.DateTime)

    score = db.Column(db.Integer, default=0)
    max_score = db.Column(db.Integer, default=0)

    status = db.Column(
        db.String(20),
        default="in_progress"
    )

    student = db.relationship(
        "User",
        foreign_keys=[student_id],
        backref="test_attempts"
    )

    answers = db.relationship(
        "StudentAnswer",
        cascade="all, delete-orphan",
        backref="attempt"
    )

    __table_args__ = (
        db.UniqueConstraint(
            "test_id",
            "student_id",
            name="unique_student_test_attempt"
        ),
    )


class StudentAnswer(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    attempt_id = db.Column(
        db.Integer,
        db.ForeignKey("attempt.id"),
        nullable=False
    )

    question_id = db.Column(
        db.Integer,
        db.ForeignKey("question.id"),
        nullable=False
    )

    answer = db.Column(db.String(1))
    is_correct = db.Column(db.Boolean, default=False)

    question = db.relationship("Question")


class Resource(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    title = db.Column(db.String(180), nullable=False)
    category = db.Column(db.String(30), nullable=False)

    subject = db.Column(db.String(120))
    description = db.Column(db.Text)

    course = db.Column(db.String(30), nullable=False)
    year = db.Column(db.String(30), nullable=False)
    section = db.Column(db.String(5), nullable=False)

    filename = db.Column(db.String(255), nullable=False)
    original_name = db.Column(db.String(255), nullable=False)

    uploaded_by = db.Column(
        db.Integer,
        db.ForeignKey("user.id")
    )

    created_at = db.Column(
        db.DateTime,
        default=current_time
    )

    uploader = db.relationship(
        "User",
        foreign_keys=[uploaded_by]
    )


class Assignment(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    title = db.Column(db.String(180), nullable=False)
    description = db.Column(db.Text)

    subject = db.Column(db.String(120))

    course = db.Column(db.String(30), nullable=False)
    year = db.Column(db.String(30), nullable=False)
    section = db.Column(db.String(5), nullable=False)

    due_at = db.Column(db.DateTime)

    attachment = db.Column(db.String(255))

    created_by = db.Column(
        db.Integer,
        db.ForeignKey("user.id")
    )

    created_at = db.Column(
        db.DateTime,
        default=current_time
    )

    creator = db.relationship(
        "User",
        foreign_keys=[created_by]
    )

    submissions = db.relationship(
        "Submission",
        cascade="all, delete-orphan",
        backref="assignment"
    )


class Submission(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    assignment_id = db.Column(
        db.Integer,
        db.ForeignKey("assignment.id"),
        nullable=False
    )

    student_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    filename = db.Column(db.String(255), nullable=False)
    original_name = db.Column(db.String(255), nullable=False)

    submitted_at = db.Column(
        db.DateTime,
        default=current_time
    )

    marks = db.Column(db.Float)
    feedback = db.Column(db.Text)

    student = db.relationship(
        "User",
        foreign_keys=[student_id]
    )

    __table_args__ = (
        db.UniqueConstraint(
            "assignment_id",
            "student_id",
            name="unique_assignment_submission"
        ),
    )


class Announcement(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    title = db.Column(db.String(180), nullable=False)
    body = db.Column(db.Text, nullable=False)

    course = db.Column(db.String(30))
    year = db.Column(db.String(30))
    section = db.Column(db.String(5))

    created_by = db.Column(
        db.Integer,
        db.ForeignKey("user.id")
    )

    created_at = db.Column(
        db.DateTime,
        default=current_time
    )

    creator = db.relationship(
        "User",
        foreign_keys=[created_by]
    )


class AcademicEvent(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    title = db.Column(db.String(180), nullable=False)
    description = db.Column(db.Text)
    category = db.Column(db.String(30), nullable=False)

    event_date = db.Column(db.Date, nullable=False)
    start_time = db.Column(db.Time)
    end_time = db.Column(db.Time)

    course = db.Column(db.String(30))
    year = db.Column(db.String(30))
    section = db.Column(db.String(5))

    created_by = db.Column(
        db.Integer,
        db.ForeignKey("user.id", ondelete="SET NULL")
    )

    created_at = db.Column(
        db.DateTime,
        default=current_time,
        nullable=False
    )

    creator = db.relationship(
        "User",
        foreign_keys=[created_by],
        backref="academic_events"
    )


# ============================================================
# LOGIN MANAGEMENT
# ============================================================

@login_manager.user_loader
def load_user(user_id):
    try:
        user = db.session.get(User, int(user_id))
        return user if user and user.is_active_account else None
    except (ValueError, TypeError):
        return None


# ============================================================
# GENERAL HELPER FUNCTIONS
# ============================================================

def log_activity(action):

    db.session.add(
        ActivityLog(
            user_id=(
                current_user.id
                if current_user.is_authenticated
                else None
            ),
            action=action
        )
    )


def allowed_file(filename):

    return (
        bool(filename)
        and "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def save_upload(file):

    if not file or not file.filename:
        return None

    if not allowed_file(file.filename):
        raise ValueError(
            "File type not allowed. "
            "Allowed: PDF, Office documents, TXT, images and ZIP."
        )

    safe = secure_filename(file.filename)
    if not safe:
        raise ValueError("Invalid filename.")

    stored = f"{secrets.token_hex(16)}_{safe}"

    if app.config.get("UPLOAD_STORAGE_BACKEND") == "supabase":
        from integrations import supabase_storage
        try:
            content = file.read()
            supabase_storage.upload(
                stored,
                content,
                file.mimetype or "application/octet-stream"
            )
        except Exception:
            app.logger.exception("Supabase Storage upload failed.")
            raise ValueError("File storage is temporarily unavailable. Please try again.")
    else:
        file.save(os.path.join(app.config["UPLOAD_FOLDER"], stored))

    return stored


def delete_upload(filename):

    if not filename:
        return True

    if app.config.get("UPLOAD_STORAGE_BACKEND") == "supabase":
        from integrations import supabase_storage
        remote_ok = True
        try:
            supabase_storage.delete(filename)
        except Exception:
            remote_ok = False
            app.logger.exception("Supabase Storage deletion failed.")
        # Also clean up any legacy local copy created before storage migration.
        legacy_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        try:
            if os.path.isfile(legacy_path):
                os.remove(legacy_path)
        except OSError:
            app.logger.exception("Could not remove legacy local upload.")
            return False
        return remote_ok

    if os.path.basename(filename) != filename:
        app.logger.error("Refusing to delete upload outside the upload folder.")
        return False

    path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    if not os.path.isfile(path):
        return True

    try:
        os.remove(path)
    except OSError:
        app.logger.exception("Unable to delete uploaded file.")
        return False

    return True


def roles_required(*roles):

    def decorator(fn):

        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):

            if current_user.role not in roles:
                abort(403)

            return fn(*args, **kwargs)

        return wrapped

    return decorator


def same_class(user, course, year, section):

    return (
        user.course == course
        and user.year == year
        and user.section == section
    )


def valid_class(course, year, section):

    return (
        course in COURSES
        and year in YEARS
        and section in SECTIONS
    )


def professor_has_class(professor, course, year, section):

    if professor.role == "superadmin":
        return True

    if professor.role != "professor":
        return False

    return ProfessorClass.query.filter_by(
        professor_id=professor.id,
        course=course,
        year=year,
        section=section
    ).first() is not None


def require_class_access(course, year, section):

    if current_user.role == "superadmin":
        return

    if current_user.role == "professor":

        if not professor_has_class(
            current_user,
            course,
            year,
            section
        ):
            abort(403)

        return

    if current_user.role == "student":

        if not same_class(
            current_user,
            course,
            year,
            section
        ):
            abort(403)

        return

    abort(403)


def professor_class_query(query, model):

    """
    Restricts a professor's query to their assigned classes.

    Superadmin gets the full query.
    Students are filtered separately in the relevant routes.
    """

    if current_user.role == "superadmin":
        return query

    if current_user.role == "professor":

        assignments = ProfessorClass.query.filter_by(
            professor_id=current_user.id
        ).all()

        if not assignments:
            return query.filter(False)

        conditions = [
            db.and_(
                model.course == item.course,
                model.year == item.year,
                model.section == item.section
            )
            for item in assignments
        ]

        return query.filter(db.or_(*conditions))

    return query.filter(False)


def create_notifications(
    recipient_ids,
    title,
    message,
    link,
    event_key,
    link_by_recipient=None
):

    recipient_ids = {
        recipient_id
        for recipient_id in recipient_ids
        if recipient_id is not None
    }
    if not recipient_ids:
        return

    event_keys = {
        recipient_id: f"{event_key}:{recipient_id}"
        for recipient_id in recipient_ids
    }
    event_key_values = list(event_keys.values())
    existing_keys = set()
    for offset in range(0, len(event_key_values), 500):
        existing_keys.update(
            key
            for (key,) in db.session.query(
                Notification.event_key
            ).filter(
                Notification.event_key.in_(
                    event_key_values[offset:offset + 500]
                )
            ).all()
        )

    db.session.add_all([
        Notification(
            recipient_id=recipient_id,
            title=title,
            message=message,
            link=(
                link_by_recipient.get(recipient_id, link)
                if link_by_recipient else link
            ),
            event_key=recipient_event_key
        )
        for recipient_id, recipient_event_key in event_keys.items()
        if recipient_event_key not in existing_keys
    ])


def notify_class_students(
    course,
    year,
    section,
    title,
    message,
    link,
    event_key
):

    student_ids = [
        student_id
        for (student_id,) in db.session.query(User.id).filter_by(
            role="student",
            course=course,
            year=year,
            section=section,
            is_active_account=True
        ).all()
    ]
    create_notifications(
        student_ids,
        title,
        message,
        link,
        event_key
    )


def notify_department_students(title, message, link, event_key):

    student_ids = [
        student_id
        for (student_id,) in db.session.query(User.id).filter_by(
            role="student",
            is_active_account=True
        ).all()
    ]
    create_notifications(
        student_ids,
        title,
        message,
        link,
        event_key
    )


def notify_superadmins(title, message, link, event_key):

    superadmin_ids = [
        user_id
        for (user_id,) in db.session.query(User.id).filter_by(
            role="superadmin",
            is_active_account=True
        ).all()
    ]
    create_notifications(
        superadmin_ids,
        title,
        message,
        link,
        event_key
    )


def notify_assignment_submission(assignment, submission):

    creator = assignment.creator
    if not creator or not creator.is_active_account:
        return

    if creator.role == "professor":
        if not professor_has_class(
            creator,
            assignment.course,
            assignment.year,
            assignment.section
        ):
            return
    elif creator.role != "superadmin":
        return

    event_time = (
        submission.submitted_at.isoformat()
        if submission.submitted_at else current_time().isoformat()
    )
    create_notifications(
        [creator.id],
        f"New assignment submission: {assignment.title}",
        f"{submission.student.name} submitted work for {assignment.title}.",
        url_for(
            "view_submissions",
            assignment_id=assignment.id
        ),
        f"assignment-submitted:{submission.id}:{event_time}"
    )


@app.context_processor
def inject_notification_context():

    if not current_user.is_authenticated:
        return {
            "notification_unread_count": 0,
            "recent_notifications": []
        }

    recipient_id = current_user.id
    unread_count = Notification.query.filter_by(
        recipient_id=recipient_id,
        is_read=False
    ).count()
    recent = Notification.query.filter_by(
        recipient_id=recipient_id
    ).order_by(
        Notification.created_at.desc(),
        Notification.id.desc()
    ).limit(5).all()

    return {
        "notification_unread_count": unread_count,
        "recent_notifications": recent
    }


def get_student_class_name(student):

    return (
        f"{student.course or '—'} · "
        f"{student.year or '—'} · "
        f"{student.section or '—'}"
    )


def get_professor_classes(professor):

    if professor.role == "superadmin":
        return [
            (course, year, section)
            for course in COURSES
            for year in YEARS
            for section in SECTIONS
        ]

    return [
        (item.course, item.year, item.section)
        for item in professor.class_assignments
    ]


def question_bank_query():

    query = QuestionBankItem.query
    if current_user.role == "superadmin":
        return query
    if current_user.role == "professor":
        return professor_class_query(
            query.filter_by(owner_id=current_user.id),
            QuestionBankItem
        )
    abort(403)


def can_manage_question_bank_item(item):

    if current_user.role == "superadmin":
        return True
    return (
        current_user.role == "professor"
        and item.owner_id == current_user.id
        and professor_has_class(
            current_user,
            item.course,
            item.year,
            item.section
        )
    )


def question_bank_form_data(item=None):

    if request.method == "POST":
        return request.form
    if item is None:
        return {}
    return {
        "subject": item.subject,
        "topic": item.topic,
        "difficulty": item.difficulty,
        "course": item.course,
        "year": item.year,
        "section": item.section,
        "prompt": item.prompt,
        "option_a": item.option_a,
        "option_b": item.option_b,
        "option_c": item.option_c,
        "option_d": item.option_d,
        "correct": item.correct,
        "marks": item.marks
    }


def parse_question_bank_form():

    values = {
        "subject": request.form.get("subject", "").strip(),
        "topic": request.form.get("topic", "").strip(),
        "difficulty": request.form.get("difficulty", "").strip().lower(),
        "course": request.form.get("course", "").strip(),
        "year": request.form.get("year", "").strip(),
        "section": request.form.get("section", "").strip(),
        "prompt": request.form.get("prompt", "").strip(),
        "option_a": request.form.get("option_a", "").strip(),
        "option_b": request.form.get("option_b", "").strip(),
        "option_c": request.form.get("option_c", "").strip(),
        "option_d": request.form.get("option_d", "").strip(),
        "correct": request.form.get("correct", "").strip().upper()
    }

    try:
        values["marks"] = int(request.form.get("marks", "1"))
    except (ValueError, TypeError):
        return None, "Marks must be a whole number between 1 and 1000."

    if (
        not values["subject"]
        or len(values["subject"]) > 120
        or not values["topic"]
        or len(values["topic"]) > 120
        or values["difficulty"] not in {"easy", "medium", "hard"}
    ):
        return None, "Enter a subject and topic, and choose a valid difficulty."

    if not valid_class(values["course"], values["year"], values["section"]):
        return None, "Select a valid assigned class."

    if (
        not values["prompt"]
        or len(values["prompt"]) > 5000
        or any(
            not values[field] or len(values[field]) > 500
            for field in ("option_a", "option_b", "option_c", "option_d")
        )
        or values["correct"] not in {"A", "B", "C", "D"}
        or not 1 <= values["marks"] <= 1000
    ):
        return None, "Enter a question, four options, a correct answer, and marks from 1 to 1000."

    return values, None


def announcement_visibility_query(query, user):

    query = query.options(joinedload(Announcement.creator))

    if user.role == "student":
        return query.filter(
            db.or_(
                Announcement.course.is_(None),
                db.and_(
                    Announcement.course == user.course,
                    Announcement.year == user.year,
                    Announcement.section == user.section
                )
            )
        )

    if user.role == "professor":
        class_conditions = [
            db.and_(
                Announcement.course == course,
                Announcement.year == year,
                Announcement.section == section
            )
            for course, year, section in get_professor_classes(user)
        ]
        conditions = [Announcement.course.is_(None)]
        conditions.extend(class_conditions)
        return query.filter(db.or_(*conditions))

    if user.role == "superadmin":
        return query

    abort(403)


def can_manage_announcement(announcement):

    if current_user.role == "superadmin":
        return True

    return (
        current_user.role == "professor"
        and announcement.created_by == current_user.id
        and announcement.course is not None
        and professor_has_class(
            current_user,
            announcement.course,
            announcement.year,
            announcement.section
        )
    )


def academic_event_visibility_query(query, user):

    query = query.options(joinedload(AcademicEvent.creator))

    if user.role == "student":
        return query.filter(
            db.or_(
                AcademicEvent.course.is_(None),
                db.and_(
                    AcademicEvent.course == user.course,
                    AcademicEvent.year == user.year,
                    AcademicEvent.section == user.section
                )
            )
        )

    if user.role == "professor":
        class_conditions = [
            db.and_(
                AcademicEvent.course == course,
                AcademicEvent.year == year,
                AcademicEvent.section == section
            )
            for course, year, section in get_professor_classes(user)
        ]
        conditions = [AcademicEvent.course.is_(None)]
        conditions.extend(class_conditions)
        return query.filter(db.or_(*conditions))

    if user.role == "superadmin":
        return query

    abort(403)


def can_manage_academic_event(event):

    if current_user.role == "superadmin":
        return True

    return (
        current_user.role == "professor"
        and event.created_by == current_user.id
        and event.course is not None
        and professor_has_class(
            current_user,
            event.course,
            event.year,
            event.section
        )
    )


def upcoming_academic_events(user, limit=5):

    now = current_time()
    query = academic_event_visibility_query(
        AcademicEvent.query,
        user
    ).filter(
        db.or_(
            AcademicEvent.event_date > now.date(),
            db.and_(
                AcademicEvent.event_date == now.date(),
                db.or_(
                    AcademicEvent.end_time.is_(None),
                    AcademicEvent.end_time >= now.time()
                )
            )
        )
    ).order_by(
        AcademicEvent.event_date,
        AcademicEvent.start_time,
        AcademicEvent.id
    )
    return query.limit(limit).all()


def can_access_test(test):

    if current_user.role == "superadmin":
        return True

    if current_user.role == "professor":

        return (
            test.created_by == current_user.id
            and professor_has_class(
                current_user,
                test.course,
                test.year,
                test.section
            )
        )

    if current_user.role == "student":

        return (
            test.published
            and same_class(
                current_user,
                test.course,
                test.year,
                test.section
            )
        )

    return False


def can_access_assignment(assignment):

    if current_user.role == "superadmin":
        return True

    if current_user.role == "professor":

        return (
            assignment.created_by == current_user.id
            and professor_has_class(
                current_user,
                assignment.course,
                assignment.year,
                assignment.section
            )
        )

    if current_user.role == "student":

        return same_class(
            current_user,
            assignment.course,
            assignment.year,
            assignment.section
        )

    return False


def can_manage_resource(resource):

    if current_user.role == "superadmin":
        return True

    return (
        current_user.role == "professor"
        and resource.uploaded_by == current_user.id
        and professor_has_class(
            current_user,
            resource.course,
            resource.year,
            resource.section
        )
    )


def get_submission_grading_dates(submission_ids):

    action_to_id = {
        f"Graded submission {submission_id}": submission_id
        for submission_id in submission_ids
    }

    if not action_to_id:
        return {}

    grading_logs = db.session.query(
        ActivityLog.action,
        db.func.max(ActivityLog.created_at)
    ).filter(
        ActivityLog.action.in_(action_to_id)
    ).group_by(
        ActivityLog.action
    ).all()

    return {
        action_to_id[action]: graded_at
        for action, graded_at in grading_logs
        if graded_at is not None
    }


# ============================================================
# GLOBAL TEMPLATE VARIABLES
# ============================================================

@app.context_processor
def inject_globals():

    return {
        "now": current_time(),
        "COURSES": COURSES,
        "YEARS": YEARS,
        "SECTIONS": SECTIONS,
        "timedelta": timedelta
    }


# ============================================================
# HOME
# ============================================================

@app.route("/health")
def health():
    """Lightweight deployment health check; does not expose configuration."""
    try:
        db.session.execute(text("SELECT 1"))
        return {"status": "ok", "database": "connected"}, 200
    except Exception:
        app.logger.exception("Health check database connection failed")
        db.session.rollback()
        return {"status": "degraded", "database": "unavailable"}, 503


@app.route("/")
def index():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    return render_template("landing.html")


# ============================================================
# LOGIN
# ============================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        dno = request.form.get("dno", "").strip()
        password = request.form.get("password", "")

        now = current_time()
        window_start = now - timedelta(minutes=15)
        ip_failures = LoginEvent.query.filter(
            LoginEvent.event == "failed_login",
            LoginEvent.ip_address == request.remote_addr,
            LoginEvent.created_at >= window_start
        ).count() if request.remote_addr else 0
        account_failures = LoginEvent.query.filter(
            LoginEvent.event == "failed_login",
            LoginEvent.login_name == dno,
            LoginEvent.created_at >= window_start
        ).count() if dno else 0

        if ip_failures >= 30 or account_failures >= 8:
            flash("Too many unsuccessful sign-in attempts. Wait 15 minutes before trying again.", "danger")
            return render_template("login.html"), 429

        user = User.query.filter(func.lower(User.dno) == dno.lower()).first()

        if (
            user
            and user.is_active_account
            and check_password_hash(user.password_hash, password)
        ):
            if user.role == "student" and user.email and not user.email_verified:
                flash("Activate your account using the link sent to your email before signing in.", "warning")
                return render_template("login.html"), 403

            login_user(user)

            db.session.add(
                LoginEvent(
                    user_id=user.id,
                    login_name=dno,
                    event="login",
                    ip_address=request.remote_addr
                )
            )

            log_activity("Logged in")
            db.session.commit()

            return redirect(url_for("dashboard"))

        db.session.add(
            LoginEvent(
                user_id=user.id if user else None,
                login_name=dno,
                event="failed_login",
                ip_address=request.remote_addr
            )
        )

        db.session.commit()

        flash(
            "Invalid credentials or account is blocked.",
            "danger"
        )

    return render_template("login.html")


def normalize_email_address(value):
    try:
        result = validate_email((value or "").strip(), check_deliverability=False)
        return result.normalized.lower()
    except EmailNotValidError:
        return None


def issue_account_activation(user):
    raw_token = secrets.token_urlsafe(32)
    db.session.add(AccountActivation(
        user_id=user.id,
        token_hash=hashlib.sha256(raw_token.encode("utf-8")).hexdigest(),
        expires_at=current_time() + timedelta(hours=24)
    ))
    return raw_token


def send_account_activation(user, raw_token):
    from integrations import brevo_mailer
    if not brevo_mailer.configured:
        raise RuntimeError("Brevo is not configured.")
    public_base = os.getenv("PUBLIC_APP_URL", "").strip().rstrip("/")
    activation_path = url_for("activate_account", token=raw_token)
    activation_url = f"{public_base}{activation_path}" if public_base else url_for("activate_account", token=raw_token, _external=True)
    safe_name = escape(user.name)
    safe_url = escape(activation_url)
    html = (
        f"<p>Hello {safe_name},</p>"
        "<p>Your IT Department Academic Portal account is ready.</p>"
        f'<p><a href="{safe_url}">Activate your account and set your password</a></p>'
        "<p>This one-time link expires in 24 hours. If you did not expect this email, ignore it.</p>"
    )
    return brevo_mailer.send_email(
        user.email, user.name, "Activate your IT Department Portal account",
        html, f"Hello {user.name}, activate your account and set your password: {activation_url} "
        "This link expires in 24 hours."
    )


@app.route("/activate-account/<token>", methods=["GET", "POST"])
def activate_account(token):
    if not re.fullmatch(r"[A-Za-z0-9_-]{30,100}", token or ""):
        abort(404)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    activation = AccountActivation.query.filter_by(token_hash=token_hash).first()
    if (not activation or activation.used_at is not None
            or activation.expires_at < current_time()
            or not activation.user or not activation.user.is_active_account):
        return render_template("activate_account.html", invalid=True), 400

    if request.method == "POST":
        password = request.form.get("password", "")
        confirmation = request.form.get("confirmation", "")
        if len(password) < 10:
            flash("Choose a password with at least 10 characters.", "danger")
        elif password != confirmation:
            flash("The passwords do not match.", "danger")
        else:
            activation.user.password_hash = generate_password_hash(password)
            activation.user.email_verified = True
            activation.used_at = current_time()
            db.session.commit()
            flash("Your email is verified and your account is activated. You can now sign in.", "success")
            return redirect(url_for("login"))
    return render_template("activate_account.html", invalid=False, email=activation.user.email)


@app.route("/admin/users/<int:user_id>/resend-activation", methods=["POST"])
@roles_required("superadmin", "professor")
def resend_student_activation(user_id):
    student = db.get_or_404(User, user_id)
    if student.role != "student" or not student.email:
        abort(404)
    if current_user.role == "professor":
        require_class_access(student.course, student.year, student.section)
    if student.email_verified:
        flash("This student's email is already verified.", "info")
        return redirect(url_for("manage_users", role="student"))
    from integrations import brevo_mailer
    if not brevo_mailer.configured:
        flash("Brevo is not configured. No email was sent.", "danger")
        return redirect(url_for("manage_users", role="student"))
    AccountActivation.query.filter_by(user_id=student.id, used_at=None).update({"used_at": current_time()})
    raw_token = issue_account_activation(student)
    db.session.commit()
    try:
        send_account_activation(student, raw_token)
        flash("A new activation link has been sent.", "success")
    except Exception:
        app.logger.exception("Activation resend failed.")
        flash("Could not send the activation email. Check Brevo configuration.", "danger")
    return redirect(url_for("manage_users", role="student"))


# ============================================================
# LOGOUT
# ============================================================

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    log_activity("Logged out")

    db.session.add(
        LoginEvent(
            user_id=current_user.id,
            login_name=current_user.dno,
            event="logout",
            ip_address=request.remote_addr
        )
    )

    db.session.commit()
    logout_user()

    return redirect(url_for("login"))


# ============================================================
# NOTIFICATIONS
# ============================================================

@app.route("/notifications")
@login_required
def notifications():

    user_notifications = Notification.query.filter_by(
        recipient_id=current_user.id
    ).order_by(
        Notification.created_at.desc(),
        Notification.id.desc()
    ).all()

    return render_template(
        "notifications.html",
        notifications=user_notifications
    )


@app.route("/notifications/<int:notification_id>/read", methods=["POST"])
@login_required
def mark_notification_read(notification_id):

    notification = db.get_or_404(Notification, notification_id)
    if notification.recipient_id != current_user.id:
        abort(404)

    if not notification.is_read:
        notification.is_read = True
        db.session.commit()

    return redirect(url_for("notifications"))


@app.route("/notifications/read-all", methods=["POST"])
@login_required
def mark_all_notifications_read():

    Notification.query.filter_by(
        recipient_id=current_user.id,
        is_read=False
    ).update(
        {Notification.is_read: True},
        synchronize_session=False
    )
    db.session.commit()
    return redirect(url_for("notifications"))


@app.route("/notifications/<int:notification_id>/delete", methods=["POST"])
@login_required
def delete_notification(notification_id):

    notification = db.get_or_404(Notification, notification_id)
    if notification.recipient_id != current_user.id:
        abort(404)

    db.session.delete(notification)
    db.session.commit()
    return redirect(url_for("notifications"))


# ============================================================
# DASHBOARD
# ============================================================

@app.route("/dashboard")
@login_required
def dashboard():

    if current_user.role == "student":

        now = current_time()

        tests = Test.query.filter_by(
            course=current_user.course,
            year=current_user.year,
            section=current_user.section,
            published=True
        ).order_by(
            Test.created_at.desc()
        ).all()
        recent_published_tests = tests[:8]

        assignments = Assignment.query.options(
            joinedload(Assignment.creator)
        ).filter_by(
            course=current_user.course,
            year=current_user.year,
            section=current_user.section
        ).order_by(
            Assignment.created_at.desc()
        ).all()

        assignment_submissions = {
            submission.assignment_id: submission
            for submission in Submission.query.filter_by(
                student_id=current_user.id
            ).filter(
                Submission.assignment_id.in_(
                    [assignment.id for assignment in assignments]
                )
            ).all()
        } if assignments else {}
        grading_dates = get_submission_grading_dates(
            submission.id for submission in assignment_submissions.values()
        )

        test_attempts = {
            attempt.test_id: attempt
            for attempt in Attempt.query.filter_by(
                student_id=current_user.id
            ).filter(
                Attempt.test_id.in_([test.id for test in tests])
            ).all()
        } if tests else {}

        test_availability = {}
        test_can_take = {}

        for test in tests:
            if test.start_at and now < test.start_at:
                availability = "upcoming"
            elif test.end_at and now > test.end_at:
                availability = "ended"
            else:
                availability = "available"

            attempt = test_attempts.get(test.id)
            test_availability[test.id] = availability
            test_can_take[test.id] = (
                availability == "available"
                and can_access_test(test)
                and (not attempt or attempt.status != "submitted")
            )

        availability_order = {
            "upcoming": 0,
            "available": 1,
            "ended": 2
        }
        tests.sort(
            key=lambda test: availability_order[
                test_availability[test.id]
            ]
        )

        resources = Resource.query.options(
            joinedload(Resource.uploader)
        ).filter_by(
            course=current_user.course,
            year=current_user.year,
            section=current_user.section
        ).order_by(
            Resource.created_at.desc()
        ).limit(8).all()

        resource_count = Resource.query.filter_by(
            course=current_user.course,
            year=current_user.year,
            section=current_user.section
        ).count()

        announcements = announcement_visibility_query(
            Announcement.query,
            current_user
        ).order_by(
            Announcement.created_at.desc()
        ).limit(8).all()
        upcoming_events = upcoming_academic_events(current_user)

        released_results_query = Attempt.query.join(
            Test,
            Attempt.test_id == Test.id
        ).filter(
            Attempt.student_id == current_user.id,
            Attempt.status == "submitted",
            Test.release_results.is_(True),
            Test.course == current_user.course,
            Test.year == current_user.year,
            Test.section == current_user.section
        )
        released_result_count = released_results_query.count()
        recent_results = released_results_query.options(
            joinedload(Attempt.test)
        ).order_by(
            Attempt.submitted_at.desc()
        ).limit(8).all()

        upcoming_activities = []
        for test in tests:
            attempt = test_attempts.get(test.id)

            if test_availability[test.id] == "upcoming":
                upcoming_activities.append({
                    "kind": "Test",
                    "title": test.title,
                    "detail": test.subject,
                    "status": "Upcoming",
                    "when": (
                        f"Starts {test.start_at.strftime('%d %b %Y, %I:%M %p')}"
                        if test.start_at else "Scheduled soon"
                    ),
                    "sort_at": test.start_at,
                    "url": url_for("tests")
                })
            elif (
                test_availability[test.id] == "available"
                and attempt is None
            ):
                upcoming_activities.append({
                    "kind": "Test",
                    "title": test.title,
                    "detail": test.subject,
                    "status": "Available",
                    "when": (
                        f"Closes {test.end_at.strftime('%d %b %Y, %I:%M %p')}"
                        if test.end_at else "Available now"
                    ),
                    "sort_at": test.end_at or now,
                    "url": url_for("take_test", test_id=test.id)
                })

        for assignment in assignments:
            if assignment.id in assignment_submissions:
                continue

            deadline_passed = assignment.due_at and assignment.due_at < now
            upcoming_activities.append({
                "kind": "Assignment",
                "title": assignment.title,
                "detail": assignment.subject or "General",
                "status": "Deadline passed" if deadline_passed else "Submission pending",
                "when": (
                    f"Due {assignment.due_at.strftime('%d %b %Y, %I:%M %p')}"
                    if assignment.due_at else "No deadline"
                ),
                "sort_at": assignment.due_at,
                "url": url_for("assignments")
            })

        upcoming_activities.sort(
            key=lambda activity: (
                activity["status"] != "Deadline passed",
                activity["sort_at"] or datetime.max
            )
        )

        recent_academic_activity = []
        for test in recent_published_tests:
            recent_academic_activity.append({
                "kind": "Published test",
                "title": test.title,
                "detail": f"{test.subject} · {test.course} · {test.year} · {test.section}",
                "date_label": "Created",
                "occurred_at": test.created_at,
                "url": url_for("tests")
            })

        for assignment in assignments[:8]:
            recent_academic_activity.append({
                "kind": "New assignment",
                "title": assignment.title,
                "detail": f"{assignment.course} · {assignment.year} · {assignment.section}",
                "date_label": "Posted",
                "occurred_at": assignment.created_at,
                "url": url_for("assignments")
            })

        for resource in resources:
            recent_academic_activity.append({
                "kind": "Learning resource",
                "title": resource.title,
                "detail": (
                    f"{resource.category.title()} · "
                    f"{resource.subject or 'General'}"
                ),
                "date_label": "Uploaded",
                "occurred_at": resource.created_at,
                "url": url_for(
                    "download_upload",
                    filename=resource.filename
                )
            })

        for announcement in announcements:
            recent_academic_activity.append({
                "kind": "Announcement",
                "title": announcement.title,
                "detail": (
                    "Department-wide"
                    if announcement.course is None
                    else (
                        f"{announcement.course} · {announcement.year} · "
                        f"{announcement.section}"
                    )
                ),
                "date_label": "Posted",
                "occurred_at": announcement.created_at,
                "url": url_for("announcements")
            })

        for result in recent_results:
            recent_academic_activity.append({
                "kind": "Released result",
                "title": result.test.title,
                "detail": f"{result.score} / {result.max_score} marks",
                "date_label": "Submitted",
                "occurred_at": result.submitted_at,
                "url": url_for("result_detail", attempt_id=result.id)
            })

        recent_academic_activity.sort(
            key=lambda activity: activity["occurred_at"] or datetime.min,
            reverse=True
        )

        completed_assignments = sum(
            1 for assignment in assignments
            if assignment.id in assignment_submissions
        )

        return render_template(
            "student_dashboard.html",
            tests=tests,
            assignments=assignments,
            assignment_submissions=assignment_submissions,
            grading_dates=grading_dates,
            test_attempts=test_attempts,
            test_availability=test_availability,
            test_can_take=test_can_take,
            assigned_test_count=len(tests),
            available_test_count=sum(test_can_take.values()),
            completed_test_count=sum(
                1 for attempt in test_attempts.values()
                if attempt.status == "submitted"
            ),
            pending_assignment_count=len(assignments) - completed_assignments,
            completed_assignment_count=completed_assignments,
            resources=resources,
            resource_count=resource_count,
            upcoming_events=upcoming_events,
            released_result_count=released_result_count,
            announcements=announcements,
            recent_results=recent_results,
            upcoming_activities=upcoming_activities[:8],
            recent_academic_activity=recent_academic_activity[:8],
            dashboard_date=now.strftime("%A, %d %B %Y")
        )

    if current_user.role == "professor":

        now = current_time()
        class_assignments = ProfessorClass.query.filter_by(
            professor_id=current_user.id
        ).order_by(
            ProfessorClass.course,
            ProfessorClass.year,
            ProfessorClass.section
        ).all()

        student_count_rows = professor_class_query(
            db.session.query(
                User.course,
                User.year,
                User.section,
                db.func.count(User.id)
            ).filter(
                User.role == "student"
            ).group_by(
                User.course,
                User.year,
                User.section
            ),
            User
        ).all()
        student_counts = {
            (course, year, section): count
            for course, year, section, count in student_count_rows
        }
        assigned_classes = [
            {
                "course": assignment.course,
                "year": assignment.year,
                "section": assignment.section,
                "student_count": student_counts.get(
                    (assignment.course, assignment.year, assignment.section),
                    0
                )
            }
            for assignment in class_assignments
        ]

        tests_query = professor_class_query(
            Test.query.filter_by(created_by=current_user.id),
            Test
        )
        recent_tests = tests_query.order_by(
            Test.created_at.desc()
        ).limit(5).all()

        assignments_query = professor_class_query(
            Assignment.query.filter_by(created_by=current_user.id),
            Assignment
        )
        recent_assignments = assignments_query.order_by(
            Assignment.created_at.desc()
        ).limit(5).all()
        assignment_ids = [assignment.id for assignment in recent_assignments]

        submission_counts = {}
        pending_counts = {}
        if assignment_ids:
            submission_counts = dict(
                db.session.query(
                    Submission.assignment_id,
                    db.func.count(Submission.id)
                ).filter(
                    Submission.assignment_id.in_(assignment_ids)
                ).group_by(
                    Submission.assignment_id
                ).all()
            )
            pending_counts = dict(
                db.session.query(
                    Submission.assignment_id,
                    db.func.count(Submission.id)
                ).filter(
                    Submission.assignment_id.in_(assignment_ids),
                    Submission.marks.is_(None)
                ).group_by(
                    Submission.assignment_id
                ).all()
            )

        submission_query = professor_class_query(
            Submission.query.join(
                Assignment,
                Submission.assignment_id == Assignment.id
            ).filter(
                Assignment.created_by == current_user.id
            ),
            Assignment
        )
        pending_submission_query = submission_query.filter(
            Submission.marks.is_(None)
        )
        total_submission_count = submission_query.count()
        pending_grading_count = pending_submission_query.count()
        graded_submission_count = total_submission_count - pending_grading_count

        pending_submissions = pending_submission_query.order_by(
            Submission.submitted_at.desc()
        ).limit(8).all()

        resources_query = professor_class_query(
            Resource.query.filter_by(uploaded_by=current_user.id),
            Resource
        )
        recent_resources = resources_query.order_by(
            Resource.created_at.desc()
        ).limit(5).all()

        recent_announcements = announcement_visibility_query(
            Announcement.query,
            current_user
        ).order_by(
            Announcement.created_at.desc()
        ).limit(5).all()
        upcoming_events = upcoming_academic_events(current_user)

        recent_activity = []
        for test in recent_tests:
            recent_activity.append({
                "kind": "Test",
                "title": test.title,
                "detail": (
                    f"{test.subject} · {test.course} · "
                    f"{test.year} · {test.section}"
                ),
                "created_at": test.created_at,
                "url": url_for("tests")
            })

        for assignment in recent_assignments:
            recent_activity.append({
                "kind": "Assignment",
                "title": assignment.title,
                "detail": (
                    f"{assignment.course} · {assignment.year} · "
                    f"{assignment.section}"
                ),
                "created_at": assignment.created_at,
                "url": url_for(
                    "view_submissions",
                    assignment_id=assignment.id
                )
            })

        for resource in recent_resources:
            recent_activity.append({
                "kind": resource.category.title(),
                "title": resource.title,
                "detail": (
                    f"{resource.subject or 'General'} · "
                    f"{resource.course} · {resource.year} · {resource.section}"
                ),
                "created_at": resource.created_at,
                "url": url_for(
                    "resources",
                    category=resource.category
                )
            })

        recent_activity.sort(
            key=lambda activity: activity["created_at"] or datetime.min,
            reverse=True
        )

        stats = {
            "assigned_classes": len(assigned_classes),
            "students": sum(student_counts.values()),
            "tests": tests_query.count(),
            "assignments": assignments_query.count(),
            "resources": resources_query.count(),
            "pending_submissions": pending_grading_count,
            "total_submissions": total_submission_count,
            "graded_submissions": graded_submission_count
        }

        return render_template(
            "staff_dashboard.html",
            stats=stats,
            assigned_classes=assigned_classes,
            recent_tests=recent_tests,
            recent_assignments=recent_assignments,
            submission_counts=submission_counts,
            pending_counts=pending_counts,
            pending_submissions=pending_submissions,
            recent_activity=recent_activity[:8],
            recent_announcements=recent_announcements,
            upcoming_events=upcoming_events,
            dashboard_date=now.strftime("%A, %d %B %Y")
        )

    if current_user.role != "superadmin":
        abort(403)

    now = current_time()

    students_by_course = db.session.query(
        User.course,
        db.func.count(User.id)
    ).filter(
        User.role == "student"
    ).group_by(
        User.course
    ).order_by(
        User.course
    ).all()

    students_by_year_section = db.session.query(
        User.course,
        User.year,
        User.section,
        db.func.count(User.id)
    ).filter(
        User.role == "student"
    ).group_by(
        User.course,
        User.year,
        User.section
    ).order_by(
        User.course,
        User.year,
        User.section
    ).all()

    professors = User.query.filter_by(
        role="professor"
    ).order_by(
        User.name
    ).all()
    professor_class_counts = dict(
        db.session.query(
            ProfessorClass.professor_id,
            db.func.count(ProfessorClass.id)
        ).group_by(
            ProfessorClass.professor_id
        ).all()
    )

    stats = {
        "students": User.query.filter_by(role="student").count(),
        "professors": len(professors),
        "tests": Test.query.count(),
        "assignments": Assignment.query.count(),
        "resources": Resource.query.count(),
        "announcements": Announcement.query.count(),
        "submissions": Submission.query.count(),
        "completed_attempts": Attempt.query.filter_by(
            status="submitted"
        ).count()
    }

    recent_tests = Test.query.order_by(
        Test.created_at.desc()
    ).limit(5).all()
    recent_assignments = Assignment.query.order_by(
        Assignment.created_at.desc()
    ).limit(5).all()
    recent_resources = Resource.query.order_by(
        Resource.created_at.desc()
    ).limit(5).all()
    recent_announcements = Announcement.query.order_by(
        Announcement.created_at.desc()
    ).limit(5).all()
    recent_activity = ActivityLog.query.order_by(
        ActivityLog.created_at.desc()
    ).limit(10).all()

    return render_template(
        "staff_dashboard.html",
        stats=stats,
        students_by_course=students_by_course,
        students_by_year_section=students_by_year_section,
        professors=professors,
        professor_class_counts=professor_class_counts,
        recent_tests=recent_tests,
        recent_assignments=recent_assignments,
        recent_resources=recent_resources,
        recent_announcements=recent_announcements,
        recent_activity=recent_activity,
        dashboard_date=now.strftime("%A, %d %B %Y")
    )


# ============================================================
# PROFESSOR CLASS ASSIGNMENT MANAGEMENT
# SUPER ADMIN ONLY
# ============================================================

@app.route("/admin/professor-classes", methods=["GET", "POST"])
@roles_required("superadmin")
def manage_professor_classes():

    if request.method == "POST":

        action = request.form.get("action", "add")

        professor_id = request.form.get("professor_id", type=int)

        professor = db.session.get(User, professor_id)

        if not professor or professor.role != "professor":
            flash("Select a valid professor.", "danger")
            return redirect(url_for("manage_professor_classes"))

        if action == "remove":

            assignment_id = request.form.get(
                "assignment_id",
                type=int
            )

            assignment = db.session.get(
                ProfessorClass,
                assignment_id
            )

            if not assignment or assignment.professor_id != professor.id:
                abort(404)

            db.session.delete(assignment)

            log_activity(
                f"Removed class assignment for {professor.dno}"
            )

            db.session.commit()

            flash("Class assignment removed.", "success")

            return redirect(url_for("manage_professor_classes"))

        course = request.form.get("course")
        year = request.form.get("year")
        section = request.form.get("section")

        if not valid_class(course, year, section):

            flash("Select a valid class.", "danger")
            return redirect(url_for("manage_professor_classes"))

        existing = ProfessorClass.query.filter_by(
            professor_id=professor.id,
            course=course,
            year=year,
            section=section
        ).first()

        if existing:

            flash("This professor is already assigned to that class.", "warning")

        else:

            db.session.add(
                ProfessorClass(
                    professor_id=professor.id,
                    course=course,
                    year=year,
                    section=section
                )
            )

            log_activity(
                f"Assigned {professor.dno} to {course} {year} {section}"
            )

            db.session.commit()

            flash("Professor assigned to class successfully.", "success")

        return redirect(url_for("manage_professor_classes"))

    professors = User.query.filter_by(
        role="professor"
    ).order_by(
        User.name
    ).all()

    assignments = ProfessorClass.query.join(
        User,
        ProfessorClass.professor_id == User.id
    ).order_by(
        User.name,
        ProfessorClass.course,
        ProfessorClass.year,
        ProfessorClass.section
    ).all()

    # This page is intentionally self-contained so it does not
    # depend on a new HTML template being created.
    html = """
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Professor Class Assignments</title>
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css"
              rel="stylesheet">
    </head>
    <body class="bg-light">
    <div class="container py-4">
        <div class="d-flex justify-content-between align-items-center mb-4">
            <h2>Professor Class Assignments</h2>
            <a class="btn btn-outline-secondary" href="/dashboard">Dashboard</a>
        </div>

        <div class="card shadow-sm mb-4">
            <div class="card-body">
                <h5 class="mb-3">Assign a professor to a class</h5>
                <form method="POST">
                    <input type="hidden" name="csrf_token" value="__CSRF__">
                    <input type="hidden" name="action" value="add">

                    <div class="row g-3">
                        <div class="col-md-3">
                            <label class="form-label">Professor</label>
                            <select class="form-select" name="professor_id" required>
                                __PROFESSORS__
                            </select>
                        </div>

                        <div class="col-md-3">
                            <label class="form-label">Course</label>
                            <select class="form-select" name="course" required>
                                __COURSES__
                            </select>
                        </div>

                        <div class="col-md-3">
                            <label class="form-label">Year</label>
                            <select class="form-select" name="year" required>
                                __YEARS__
                            </select>
                        </div>

                        <div class="col-md-2">
                            <label class="form-label">Section</label>
                            <select class="form-select" name="section" required>
                                __SECTIONS__
                            </select>
                        </div>

                        <div class="col-md-1 d-flex align-items-end">
                            <button class="btn btn-primary w-100">Add</button>
                        </div>
                    </div>
                </form>
            </div>
        </div>

        <div class="card shadow-sm">
            <div class="card-body">
                <h5 class="mb-3">Current assignments</h5>
                <div class="table-responsive">
                    <table class="table table-striped align-middle">
                        <thead>
                            <tr>
                                <th>Professor</th>
                                <th>Username</th>
                                <th>Course</th>
                                <th>Year</th>
                                <th>Section</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody>
                            __ASSIGNMENTS__
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>
    </body>
    </html>
    """

    from flask_wtf.csrf import generate_csrf

    professor_options = "".join(
        f'<option value="{p.id}">{escape(p.name)} ({escape(p.dno)})</option>'
        for p in professors
    )

    course_options = "".join(
        f'<option value="{escape(c)}">{escape(c)}</option>'
        for c in COURSES
    )

    year_options = "".join(
        f'<option value="{escape(y)}">{escape(y)}</option>'
        for y in YEARS
    )

    section_options = "".join(
        f'<option value="{escape(s)}">{escape(s)}</option>'
        for s in SECTIONS
    )

    assignment_rows = []

    for item in assignments:

        assignment_rows.append(
            f"""
            <tr>
                <td>{escape(item.professor.name)}</td>
                <td>{escape(item.professor.dno)}</td>
                <td>{escape(item.course)}</td>
                <td>{escape(item.year)}</td>
                <td>{escape(item.section)}</td>
                <td>
                    <form method="POST">
                        <input type="hidden" name="csrf_token"
                               value="{escape(generate_csrf())}">
                        <input type="hidden" name="action" value="remove">
                        <input type="hidden" name="professor_id"
                               value="{item.professor_id}">
                        <input type="hidden" name="assignment_id"
                               value="{item.id}">
                        <button class="btn btn-sm btn-danger"
                                onclick="return confirm('Remove this assignment?')">
                            Remove
                        </button>
                    </form>
                </td>
            </tr>
            """
        )

    if not assignment_rows:
        assignment_rows.append(
            '<tr><td colspan="6" class="text-center">No assignments yet.</td></tr>'
        )

    html = (
        html.replace("__CSRF__", generate_csrf())
        .replace("__PROFESSORS__", professor_options)
        .replace("__COURSES__", course_options)
        .replace("__YEARS__", year_options)
        .replace("__SECTIONS__", section_options)
        .replace("__ASSIGNMENTS__", "".join(assignment_rows))
    )

    from flask import make_response

    return make_response(html)


# ============================================================
# ============================================================
# LOCAL NLP QUIZ GENERATOR (NO PAID API)
# ============================================================

@app.route("/tests/ai-generator", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def ai_quiz_generator():
    if request.method == "GET":
        return render_template("ai_quiz_upload.html")
    uploaded = request.files.get("document")
    if not uploaded or not uploaded.filename:
        flash("Choose a study document to analyse.", "warning")
        return redirect(url_for("ai_quiz_generator"))
    filename = secure_filename(uploaded.filename)
    try:
        raw = uploaded.read(app.config["MAX_CONTENT_LENGTH"] + 1)
        if len(raw) > app.config["MAX_CONTENT_LENGTH"]:
            raise ValueError("The document exceeds the upload size limit.")
        text_content = extract_document_text(filename, raw)
        if len(text_content.strip()) < 80:
            raise ValueError("Not enough selectable text was found. Scanned PDFs/images need OCR text or a text-based document.")
    except Exception as exc:
        flash(str(exc) if isinstance(exc, ValueError) else "Could not read this document. Try PDF, DOCX, PPTX, TXT, CSV or Excel.", "danger")
        return redirect(url_for("ai_quiz_generator"))
    token = uuid.uuid4().hex
    _write_stage(token, {"owner_id": current_user.id, "kind": "quiz", "filename": filename,
                         "text": text_content, "questions": [], "created_at": current_time().isoformat()})
    return redirect(url_for("ai_quiz_review", token=token))


@app.route("/tests/ai-generator/<token>", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def ai_quiz_review(token):
    stage = _read_stage(token)
    if stage.get("kind") != "quiz":
        abort(404)
    if request.method == "POST":
        action = request.form.get("action", "generate_more")
        if action in {"generate_more", "regenerate"}:
            try:
                count = int(request.form.get("question_count", "10"))
                if not 1 <= count <= 50:
                    raise ValueError
            except (TypeError, ValueError):
                flash("Choose between 1 and 50 questions per generation request.", "danger")
                return redirect(url_for("ai_quiz_review", token=token))
            existing_prompts = {q.get("prompt", "") for q in stage.get("questions", [])}
            previously_selected = request.form.getlist("selected_question")
            if request.form.get("selection_submitted") == "1":
                stage["selected_indices"] = [int(value) for value in previously_selected
                                              if value.isdigit() and int(value) < len(stage.get("questions", []))]
                stage["selection_saved"] = True
            new_questions = generate_mcqs(stage.get("text", ""), count, existing_prompts)
            if action == "regenerate":
                stage["questions"] = new_questions
                stage["selected_indices"] = list(range(len(new_questions)))
                stage["selection_saved"] = True
            else:
                had_questions = bool(stage.get("questions"))
                stage["questions"].extend(new_questions)
                if not had_questions and not stage.get("selection_saved"):
                    stage["selected_indices"] = list(range(len(stage["questions"])))
                    stage["selection_saved"] = True
            stage["last_requested"] = count
            _write_stage(token, stage)
            if len(new_questions) < count:
                flash(f"Generated {len(new_questions)} usable questions. The source may not contain enough distinct definition-style content for {count} questions; try another document or a smaller number.", "warning")
            else:
                flash(f"Generated {len(new_questions)} additional questions from your document.", "success")
            return redirect(url_for("ai_quiz_review", token=token))
        if action in {"create_selected", "publish_all"}:
            questions = stage.get("questions", [])
            selected = set(request.form.getlist("selected_question"))
            if action == "publish_all":
                selected = {str(i) for i in range(len(questions))}
            selected_questions = [q for i, q in enumerate(questions) if str(i) in selected]
            title = request.form.get("title", "").strip()
            subject = request.form.get("subject", "").strip()
            course, year, section = (request.form.get("course", "").strip(),
                                     request.form.get("year", "").strip(),
                                     request.form.get("section", "").strip())
            try:
                duration = int(request.form.get("duration", "20"))
            except ValueError:
                duration = 0
            if not selected_questions:
                flash("Select at least one generated question, or use Publish All Generated Questions.", "warning")
            elif not title or not subject or not valid_class(course, year, section) or not 1 <= duration <= 600:
                flash("Enter a test title, subject, valid class and duration (1–600 minutes).", "danger")
            else:
                require_class_access(course, year, section)
                test = Test(title=title[:180], subject=subject[:120], course=course, year=year,
                            section=section, duration_minutes=duration, published=bool(request.form.get("publish_test")),
                            release_results=False, created_by=current_user.id)
                db.session.add(test)
                db.session.flush()
                for item in selected_questions:
                    values = {key: item[key] for key in ("prompt", "option_a", "option_b", "option_c", "option_d", "correct", "marks")}
                    db.session.add(Question(test_id=test.id, **values))
                    test.total_marks += int(values["marks"])
                log_activity(f"Created test from local NLP document generator: {test.title}")
                if test.published:
                    notify_class_students(course, year, section, f"New test published: {test.title}",
                                          f"{subject} test is now available for your class.", url_for("tests"),
                                          f"test-published:{test.id}")
                db.session.commit()
                _delete_stage(token)
                flash(f"Test created with {len(selected_questions)} approved questions.", "success")
                return redirect(url_for("tests"))
    return render_template("ai_quiz_review.html", token=token, stage=stage,
                           class_options=get_professor_classes(current_user))


# ============================================================
# DOCUMENT-ASSISTED BULK STUDENT REGISTRATION
# ============================================================

@app.route("/admin/users/bulk", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def bulk_add_students():
    if request.method == "GET":
        token = request.args.get("token")
        stage = _read_stage(token) if token else None
        if stage and stage.get("kind") != "student_import":
            abort(404)
        return render_template("bulk_students.html", stage=stage, token=token,
                               class_options=get_professor_classes(current_user))

    action = request.form.get("action", "upload")
    if action == "confirm":
        token = request.form.get("token", "")
        stage = _read_stage(token)
        if stage.get("kind") != "student_import":
            abort(404)
        selected = set(request.form.getlist("selected_row"))
        from integrations import brevo_mailer
        if selected and not brevo_mailer.configured:
            flash("Configure Brevo before registering students by email. No accounts were created.", "danger")
            return redirect(url_for("bulk_add_students", token=token))

        inserted, skipped, sent, failed = 0, 0, 0, 0
        seen_dnos, seen_emails = set(), set()
        activation_emails = []
        for index, row in enumerate(stage.get("records", [])):
            if str(index) not in selected:
                continue
            dno = request.form.get(f"dno_{index}", str(row.get("dno", ""))).strip()
            name = request.form.get(f"name_{index}", str(row.get("name", ""))).strip()
            email = normalize_email_address(request.form.get(f"email_{index}", str(row.get("email", ""))))
            course = request.form.get(f"course_{index}", str(row.get("course", ""))).strip()
            year = request.form.get(f"year_{index}", str(row.get("year", ""))).strip()
            section = request.form.get(f"section_{index}", str(row.get("section", ""))).strip().upper()
            dno_key = dno.casefold()
            if (not dno or not name or not email or not valid_class(course, year, section)
                    or dno_key in seen_dnos or email in seen_emails
                    or User.query.filter(func.lower(User.dno) == dno.lower()).first()
                    or User.query.filter(func.lower(User.email) == email).first()
                    or not professor_has_class(current_user, course, year, section)):
                skipped += 1
                continue
            seen_dnos.add(dno_key)
            seen_emails.add(email)
            student = User(
                dno=dno, name=name[:120],
                password_hash=generate_password_hash(secrets.token_urlsafe(40)),
                role="student", email=email, email_verified=False,
                course=course, year=year, section=section
            )
            db.session.add(student)
            db.session.flush()
            activation_emails.append((student, issue_account_activation(student)))
            inserted += 1

        if inserted:
            try:
                log_activity(f"Bulk registered {inserted} student account(s) from reviewed document")
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                skipped += inserted
                inserted = 0
                activation_emails = []
                flash("A student number or email was registered by another user during this import. No records from this batch were saved; review the roster and retry.", "danger")
        else:
            db.session.rollback()

        for student, raw_token in activation_emails:
            try:
                send_account_activation(student, raw_token)
                sent += 1
            except Exception:
                app.logger.exception("Bulk student activation email failed.")
                failed += 1

        _delete_stage(token)
        if inserted or skipped:
            flash(f"Bulk registration: {inserted} added, {sent} activation emails sent, {failed} emails failed, {skipped} skipped. Use Resend activation for failed emails.",
                  "success" if inserted and not failed else "warning")
        return redirect(url_for("manage_users", role="student"))

    uploaded = request.files.get("document")
    if not uploaded or not uploaded.filename:
        flash("Choose a student list document.", "warning")
        return redirect(url_for("bulk_add_students"))
    filename = secure_filename(uploaded.filename)
    try:
        raw = uploaded.read(app.config["MAX_CONTENT_LENGTH"] + 1)
        if len(raw) > app.config["MAX_CONTENT_LENGTH"]:
            raise ValueError("The file exceeds the upload size limit.")
        extracted = extract_document_text(filename, raw)
        records, parse_errors = parse_student_roster(extracted)
        if len(records) > MAX_IMPORT_ROWS:
            raise ValueError(f"A maximum of {MAX_IMPORT_ROWS} student rows can be imported at once.")
    except Exception as exc:
        flash(str(exc) if isinstance(exc, ValueError) else "Could not read this roster. Use CSV, XLSX, PDF, DOCX, PPTX or TXT.", "danger")
        return redirect(url_for("bulk_add_students"))

    defaults = {"course": request.form.get("default_course", "").strip(),
                "year": request.form.get("default_year", "").strip(),
                "section": request.form.get("default_section", "").strip().upper()}
    duplicate_dnos, duplicate_emails = set(), set()
    for row in records:
        for field in ("course", "year", "section"):
            if not row.get(field):
                row[field] = defaults[field]
        row["course"] = normalize_course(row.get("course", ""))
        row["year"] = normalize_year(row.get("year", ""))
        row["section"] = re.sub(r"^section\\s*", "", str(row.get("section", "")), flags=re.I).upper()
        row["email"] = normalize_email_address(row.get("email", "")) or ""
        dno_key = str(row.get("dno", "")).strip().casefold()
        email_key = row["email"]
        row["valid"] = bool(
            row.get("dno") and row.get("name") and email_key
            and valid_class(row.get("course"), row.get("year"), row.get("section"))
            and dno_key not in duplicate_dnos and email_key not in duplicate_emails
            and not User.query.filter(func.lower(User.dno) == str(row.get("dno", "")).strip().lower()).first()
            and not User.query.filter(func.lower(User.email) == email_key).first()
            and professor_has_class(current_user, row.get("course"), row.get("year"), row.get("section"))
        )
        if dno_key:
            duplicate_dnos.add(dno_key)
        if email_key:
            duplicate_emails.add(email_key)

    token = uuid.uuid4().hex
    _write_stage(token, {"owner_id": current_user.id, "kind": "student_import", "filename": filename,
                         "records": records, "parse_errors": parse_errors})
    return redirect(url_for("bulk_add_students", token=token))


# USER MANAGEMENT
# PROFESSORS: ONLY STUDENTS IN ASSIGNED CLASSES
# SUPER ADMIN: ALL USERS
# ============================================================

@app.route("/admin/users")
@roles_required("superadmin", "professor")
def manage_users():

    role = request.args.get("role", "student")

    if role not in ("student", "professor"):
        role = "student"

    if current_user.role == "professor" and role != "student":
        abort(403)

    q = User.query.filter_by(role=role)
    class_values = (
        request.args.get("course"),
        request.args.get("year"),
        request.args.get("section")
    )
    selected_class = None

    if any(class_values):
        if role != "student" or not valid_class(*class_values):
            abort(404)

        course, year, section = class_values

        if (
            current_user.role == "professor"
            and not professor_has_class(
                current_user,
                course,
                year,
                section
            )
        ):
            abort(403)

        q = q.filter_by(
            course=course,
            year=year,
            section=section
        )
        selected_class = class_values

    if current_user.role == "professor":

        assignments = get_professor_classes(current_user)

        if assignments:

            conditions = [
                db.and_(
                    User.course == c,
                    User.year == y,
                    User.section == s
                )
                for c, y, s in assignments
            ]

            q = q.filter(db.or_(*conditions))

        else:
            q = q.filter(False)

    users = q.order_by(User.name).all()

    return render_template(
        "users.html",
        users=users,
        selected_role=role,
        selected_class=selected_class
    )


@app.route("/admin/users/add", methods=["GET", "POST"])
@roles_required("superadmin", "professor")
def add_user():

    role = request.args.get("role", "student")

    if role not in ("student", "professor"):
        role = "student"

    if current_user.role == "professor" and role != "student":
        abort(403)

    if request.method == "POST":

        dno = request.form.get("dno", "").strip()
        name = request.form.get("name", "").strip()
        password = request.form.get("password", "")
        email = normalize_email_address(request.form.get("email", "")) if role == "student" else None

        course = request.form.get("course")
        year = request.form.get("year")
        section = request.form.get("section")

        if not dno or not name or (role == "professor" and len(password) < 8):
            flash("DNo./username, name and a professor password of at least 8 characters are required.", "danger")
        elif role == "student" and not email:
            flash("Enter a valid student email address.", "danger")
        elif role == "student" and User.query.filter(func.lower(User.email) == email).first():
            flash("That email address is already registered.", "danger")
        elif User.query.filter_by(dno=dno).first():

            flash("That DNo./username already exists.", "danger")

        elif role == "student" and not valid_class(course, year, section):

            flash("Select a valid student class.", "danger")

        elif (
            current_user.role == "professor"
            and not professor_has_class(
                current_user,
                course,
                year,
                section
            )
        ):

            abort(403)

        else:

            user = User(
                dno=dno,
                name=name,
                password_hash=generate_password_hash(password if role == "professor" else secrets.token_urlsafe(40)),
                role=role,
                email=email,
                email_verified=(role != "student"),
                course=course if role == "student" else None,
                year=year if role == "student" else None,
                section=section if role == "student" else None,
                subject=(request.form.get("subject", "").strip() if role == "professor" else None)
            )
            db.session.add(user)
            db.session.flush()
            activation_token = issue_account_activation(user) if role == "student" else None
            log_activity(f"Created {role} account: {dno}")
            db.session.commit()

            if role == "student":
                try:
                    send_account_activation(user, activation_token)
                    flash("Student account created. An activation link has been sent to the student's email.", "success")
                except Exception:
                    app.logger.exception("Student activation email could not be sent.")
                    flash("Student account was created, but the activation email could not be sent. Configure Brevo and use Resend activation.", "warning")
            else:
                flash("Professor account created.", "success")
            return redirect(url_for("manage_users", role=role))

    return render_template(
        "user_form.html",
        role=role
    )


@app.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
@roles_required("superadmin", "professor")
def toggle_user(user_id):

    user = db.get_or_404(User, user_id)

    if user.role != "student" and current_user.role != "superadmin":
        abort(403)

    if user.role == "superadmin":
        abort(403)

    if current_user.role == "professor":

        require_class_access(
            user.course,
            user.year,
            user.section
        )

    user.is_active_account = not user.is_active_account

    log_activity(
        f"{'Unblocked' if user.is_active_account else 'Blocked'} account {user.dno}"
    )

    db.session.commit()

    flash("Account status updated.", "success")

    return redirect(url_for("manage_users", role=user.role))


@app.route("/admin/users/<int:user_id>/password", methods=["POST"])
@roles_required("superadmin", "professor")
def reset_user_password(user_id):

    user = db.get_or_404(User, user_id)

    if user.role != "student" and current_user.role != "superadmin":
        abort(403)

    if user.role == "superadmin":
        abort(403)

    if current_user.role == "professor":

        require_class_access(
            user.course,
            user.year,
            user.section
        )

    password = request.form.get("password", "")

    if len(password) < 8:

        flash(
            "Password must contain at least 8 characters.",
            "danger"
        )

    else:

        user.password_hash = generate_password_hash(password)

        log_activity(
            f"Reset password for {user.role} {user.dno}"
        )

        db.session.commit()

        flash(
            "Password updated. Share the new password securely.",
            "success"
        )

    return redirect(url_for("manage_users", role=user.role))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@roles_required("superadmin", "professor")
def delete_user(user_id):

    user = db.get_or_404(User, user_id)

    if user.role != "student" and current_user.role != "superadmin":
        abort(403)

    if user.role == "superadmin" or user.id == current_user.id:
        abort(403)

    if current_user.role == "professor":

        require_class_access(
            user.course,
            user.year,
            user.section
        )

    # Preserve academic history and audit attribution. Accounts with any
    # linked activity must be blocked/deactivated instead of hard-deleted.
    linked_records = (
        Attempt.query.filter_by(student_id=user.id).first(),
        Submission.query.filter_by(student_id=user.id).first(),
        Test.query.filter_by(created_by=user.id).first(),
        Assignment.query.filter_by(created_by=user.id).first(),
        Resource.query.filter_by(uploaded_by=user.id).first(),
        Announcement.query.filter_by(created_by=user.id).first(),
        AcademicEvent.query.filter_by(created_by=user.id).first(),
        ProfessorClass.query.filter_by(professor_id=user.id).first(),
        QuestionBankItem.query.filter_by(owner_id=user.id).first(),
        Notification.query.filter_by(recipient_id=user.id).first(),
        LoginEvent.query.filter_by(user_id=user.id).first(),
        ActivityLog.query.filter_by(user_id=user.id).first(),
    )
    if any(linked_records):
        flash("This account has linked academic or audit records. Block the account instead to preserve departmental history.", "warning")
        return redirect(url_for("manage_users", role=user.role))

    log_activity(
        f"Deleted unused {user.role} account {user.dno}"
    )

    db.session.delete(user)
    db.session.commit()

    flash("Account deleted.", "success")

    return redirect(url_for("manage_users", role=user.role))


# ============================================================
# HOD / SUPER ADMIN HANDOVER
# ============================================================

@app.route("/admin/hod-handover", methods=["GET", "POST"])
@roles_required("superadmin")
def hod_handover():
    current_admin = db.session.get(User, current_user.id)
    eligible = User.query.filter_by(role="professor", is_active_account=True).order_by(User.name).all()
    if request.method == "POST":
        incoming_id = request.form.get("incoming_admin_id", type=int)
        current_password = request.form.get("current_password", "")
        incoming = db.session.get(User, incoming_id) if incoming_id else None
        if not check_password_hash(current_admin.password_hash, current_password):
            flash("Your current password is incorrect. No changes were made.", "danger")
        elif not incoming or incoming.role != "professor" or not incoming.is_active_account:
            flash("Choose an active professor account for the incoming HOD.", "danger")
        else:
            old_dno, new_dno = current_admin.dno, incoming.dno
            current_admin.role = "professor"
            incoming.role = "superadmin"
            db.session.add(ActivityLog(user_id=current_admin.id, action=f"HOD handover: {old_dno} transferred Super Admin role to {new_dno}"))
            db.session.add(LoginEvent(user_id=incoming.id, login_name=incoming.dno, event="hod_handover", ip_address=request.remote_addr))
            db.session.commit()
            logout_user()
            flash(f"HOD role transferred to {incoming.name}. Sign in again using the incoming HOD account.", "success")
            return redirect(url_for("login"))
    return render_template("hod_handover.html", eligible_professors=eligible)


# ============================================================
# QUESTION BANK
# ============================================================

@app.route("/question-bank")
@roles_required("professor", "superadmin")
def question_bank():

    class_options = get_professor_classes(current_user)
    filters = {
        "q": request.args.get("q", "").strip(),
        "subject": request.args.get("subject", "").strip(),
        "topic": request.args.get("topic", "").strip(),
        "difficulty": request.args.get("difficulty", "").strip().lower(),
        "course": request.args.get("course", "").strip(),
        "year": request.args.get("year", "").strip(),
        "section": request.args.get("section", "").strip()
    }

    query = question_bank_query()
    if filters["q"]:
        search = f"%{filters['q']}%"
        query = query.filter(db.or_(
            QuestionBankItem.prompt.ilike(search),
            QuestionBankItem.subject.ilike(search),
            QuestionBankItem.topic.ilike(search)
        ))
    for field in ("subject", "topic"):
        if filters[field]:
            column = getattr(QuestionBankItem, field)
            query = query.filter(column.ilike(f"%{filters[field]}%"))
    if filters["difficulty"] in {"easy", "medium", "hard"}:
        query = query.filter_by(difficulty=filters["difficulty"])

    class_field_indexes = {"course": 0, "year": 1, "section": 2}
    for field, index in class_field_indexes.items():
        allowed_values = {assignment[index] for assignment in class_options}
        if filters[field] in allowed_values:
            query = query.filter(getattr(QuestionBankItem, field) == filters[field])
        else:
            filters[field] = ""

    items = query.options(
        joinedload(QuestionBankItem.owner)
    ).order_by(
        QuestionBankItem.subject,
        QuestionBankItem.topic,
        QuestionBankItem.id.desc()
    ).all()

    return render_template(
        "question_bank.html",
        items=items,
        class_options=class_options,
        filters=filters
    )


@app.route("/question-bank/create", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def create_question_bank_item():

    item = None
    if request.method == "POST":
        values, error = parse_question_bank_form()
        if error:
            flash(error, "danger")
        else:
            require_class_access(
                values["course"],
                values["year"],
                values["section"]
            )
            duplicate_query = QuestionBankItem.query.filter_by(
                owner_id=current_user.id,
                course=values["course"],
                year=values["year"],
                section=values["section"]
            ).filter(
                db.func.lower(db.func.trim(QuestionBankItem.subject))
                == values["subject"].lower(),
                db.func.lower(db.func.trim(QuestionBankItem.prompt))
                == values["prompt"].lower()
            )
            if duplicate_query.first():
                flash(
                    "You already have this question in the same subject and class.",
                    "warning"
                )
            else:
                item = QuestionBankItem(
                    owner_id=current_user.id,
                    **values
                )
                db.session.add(item)
                log_activity(f"Added question bank item: {item.subject} / {item.topic}")
                db.session.commit()
                flash("Question added to the bank.", "success")
                return redirect(url_for("question_bank"))

    return render_template(
        "question_bank_form.html",
        item=item,
        form_data=question_bank_form_data(item),
        class_options=get_professor_classes(current_user)
    )


@app.route("/question-bank/<int:item_id>/edit", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def edit_question_bank_item(item_id):

    item = db.get_or_404(QuestionBankItem, item_id)
    if not can_manage_question_bank_item(item):
        abort(403)

    if request.method == "POST":
        values, error = parse_question_bank_form()
        if error:
            flash(error, "danger")
        else:
            require_class_access(
                values["course"],
                values["year"],
                values["section"]
            )
            duplicate_query = QuestionBankItem.query.filter(
                QuestionBankItem.id != item.id,
                QuestionBankItem.owner_id == item.owner_id,
                QuestionBankItem.course == values["course"],
                QuestionBankItem.year == values["year"],
                QuestionBankItem.section == values["section"],
                db.func.lower(db.func.trim(QuestionBankItem.subject))
                == values["subject"].lower(),
                db.func.lower(db.func.trim(QuestionBankItem.prompt))
                == values["prompt"].lower()
            )
            if duplicate_query.first():
                flash(
                    "You already have this question in the same subject and class.",
                    "warning"
                )
            else:
                for field, value in values.items():
                    setattr(item, field, value)
                log_activity(f"Updated question bank item: {item.subject} / {item.topic}")
                db.session.commit()
                flash("Question bank item updated.", "success")
                return redirect(url_for("question_bank"))

    return render_template(
        "question_bank_form.html",
        item=item,
        form_data=question_bank_form_data(item),
        class_options=get_professor_classes(current_user)
    )


@app.route("/question-bank/<int:item_id>/delete", methods=["POST"])
@roles_required("professor", "superadmin")
def delete_question_bank_item(item_id):

    item = db.get_or_404(QuestionBankItem, item_id)
    if not can_manage_question_bank_item(item):
        abort(403)

    db.session.delete(item)
    log_activity(f"Deleted question bank item: {item.subject} / {item.topic}")
    db.session.commit()
    flash("Question removed from the bank.", "success")
    return redirect(url_for("question_bank"))


# ============================================================
# TEST DASHBOARD
# ============================================================

@app.route("/tests")
@login_required
def tests():

    q = Test.query.order_by(Test.created_at.desc())

    if current_user.role == "student":

        q = q.filter_by(
            course=current_user.course,
            year=current_user.year,
            section=current_user.section
        ).filter(
            db.or_(
                Test.published.is_(True),
                Test.attempts.any(
                    db.and_(
                        Attempt.student_id == current_user.id,
                        Attempt.status == "in_progress"
                    )
                )
            )
        )

    elif current_user.role == "professor":

        q = q.filter_by(created_by=current_user.id)

        q = professor_class_query(q, Test)

    elif current_user.role != "superadmin":

        abort(403)

    test_list = q.options(
        joinedload(Test.creator)
    ).all()
    test_ids = [test.id for test in test_list]
    question_counts = {test_id: 0 for test_id in test_ids}
    attempt_counts = {
        test_id: {"attempted": 0, "submitted": 0}
        for test_id in test_ids
    }

    if test_ids:
        for test_id, count in db.session.query(
            Question.test_id,
            db.func.count(Question.id)
        ).filter(
            Question.test_id.in_(test_ids)
        ).group_by(
            Question.test_id
        ).all():
            question_counts[test_id] = count

        for test_id, status, count in db.session.query(
            Attempt.test_id,
            Attempt.status,
            db.func.count(Attempt.id)
        ).filter(
            Attempt.test_id.in_(test_ids)
        ).group_by(
            Attempt.test_id,
            Attempt.status
        ).all():
            attempt_counts[test_id]["attempted"] += count
            if status == "submitted":
                attempt_counts[test_id]["submitted"] += count

    return render_template(
        "tests.html",
        tests=test_list,
        question_counts=question_counts,
        attempt_counts=attempt_counts
    )


# ============================================================
# CREATE TEST
# ============================================================

@app.route("/tests/create", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def create_test():

    def render_test_form():
        return render_template(
            "test_form.html",
            question_bank_items=question_bank_query().order_by(
                QuestionBankItem.subject,
                QuestionBankItem.topic,
                QuestionBankItem.id.desc()
            ).all(),
            class_options=get_professor_classes(current_user),
            form_data=request.form if request.method == "POST" else {}
        )

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        subject = request.form.get("subject", "").strip()

        course = request.form.get("course", "").strip()
        year = request.form.get("year", "").strip()
        section = request.form.get("section", "").strip()

        if not title or len(title) > 180 or not subject or len(subject) > 120:
            flash("Enter the test title and subject.", "danger")
            return render_test_form()

        if not valid_class(course, year, section):
            flash("Select a valid class.", "danger")
            return render_test_form()

        require_class_access(course, year, section)

        try:
            duration = int(request.form.get("duration", 20))

            if duration < 1 or duration > 600:
                raise ValueError

        except (ValueError, TypeError):
            flash("Test duration must be between 1 and 600 minutes.", "danger")
            return render_test_form()

        selected_ids = request.form.getlist("bank_question_ids")
        try:
            selected_ids = [int(value) for value in selected_ids]
        except (ValueError, TypeError):
            flash("Invalid question bank selection.", "danger")
            return render_test_form()

        if len(set(selected_ids)) != len(selected_ids):
            flash("A question can only be selected once.", "danger")
            return render_test_form()

        bank_items = []
        if selected_ids:
            bank_items = question_bank_query().filter(
                QuestionBankItem.id.in_(selected_ids)
            ).all()
            if len(bank_items) != len(selected_ids):
                abort(403)
            if any(
                item.course != course
                or item.year != year
                or item.section != section
                or item.subject.casefold() != subject.casefold()
                for item in bank_items
            ):
                flash(
                    "Selected bank questions must match the test subject and assigned class.",
                    "danger"
                )
                return render_test_form()

        fields = {
            "prompt": request.form.getlist("prompt[]"),
            "option_a": request.form.getlist("option_a[]"),
            "option_b": request.form.getlist("option_b[]"),
            "option_c": request.form.getlist("option_c[]"),
            "option_d": request.form.getlist("option_d[]"),
            "correct": request.form.getlist("correct[]"),
            "marks": request.form.getlist("marks[]")
        }
        manual_questions = []
        field_count = max((len(values) for values in fields.values()), default=0)

        for index in range(field_count):
            values = {
                field: entries[index].strip() if index < len(entries) else ""
                for field, entries in fields.items()
            }
            if not any(values.values()):
                continue
            try:
                marks = int(values["marks"] or "1")
            except (ValueError, TypeError):
                marks = 0
            values["correct"] = values["correct"].upper()
            if (
                not values["prompt"]
                or len(values["prompt"]) > 5000
                or any(
                    not values[field] or len(values[field]) > 500
                    for field in ("option_a", "option_b", "option_c", "option_d")
                )
                or values["correct"] not in {"A", "B", "C", "D"}
                or not 1 <= marks <= 1000
            ):
                flash(
                    "Each manual question needs a prompt, four options, a correct answer and marks from 1 to 1000.",
                    "danger"
                )
                return render_test_form()
            values["marks"] = marks
            manual_questions.append(values)

        if not bank_items and not manual_questions:
            flash("Select or add at least one question.", "danger")
            return render_test_form()

        test = Test(
            title=title,
            subject=subject,
            course=course,
            year=year,
            section=section,
            duration_minutes=duration,
            published=bool(request.form.get("published")),
            release_results=False,
            created_by=current_user.id
        )

        db.session.add(test)
        db.session.flush()

        for item in bank_items:
            db.session.add(
                Question(
                    test_id=test.id,
                    prompt=item.prompt,
                    option_a=item.option_a,
                    option_b=item.option_b,
                    option_c=item.option_c,
                    option_d=item.option_d,
                    correct=item.correct,
                    marks=item.marks
                )
            )
            test.total_marks += item.marks

        for question_values in manual_questions:
            db.session.add(Question(test_id=test.id, **question_values))
            test.total_marks += question_values["marks"]

        log_activity(f"Created test: {test.title}")

        if test.published:
            notify_class_students(
                test.course,
                test.year,
                test.section,
                f"New test published: {test.title}",
                f"{test.subject} test is now available for your class.",
                url_for("tests"),
                f"test-published:{test.id}"
            )

        db.session.commit()

        flash("Test created successfully.", "success")

        return redirect(url_for("tests"))

    return render_test_form()


# ============================================================
# MANAGE TEST PUBLICATION AND RESULTS
# ============================================================

@app.route("/tests/<int:test_id>/manage", methods=["POST"])
@roles_required("professor", "superadmin")
def manage_test(test_id):

    test = db.get_or_404(Test, test_id)

    if not can_access_test(test):
        abort(403)

    action = request.form.get("action")

    if action == "publish":
        was_published = test.published
        test.published = True
        message = "Test published."
        if not was_published:
            notify_class_students(
                test.course,
                test.year,
                test.section,
                f"New test published: {test.title}",
                f"{test.subject} test is now available for your class.",
                url_for("tests"),
                f"test-published:{test.id}"
            )

    elif action == "unpublish":
        test.published = False
        message = "Test unpublished. Existing in-progress attempts can still be completed."

    elif action == "release_results":
        has_submissions = Attempt.query.filter_by(
            test_id=test.id,
            status="submitted"
        ).first() is not None

        if not has_submissions:
            flash(
                "At least one student must submit the test before results can be released.",
                "warning"
            )
            return redirect(url_for("tests"))

        was_released = test.release_results
        test.release_results = True
        message = "Test results released to students."
        if not was_released:
            submitted_attempts = Attempt.query.options(
                joinedload(Attempt.student)
            ).join(
                User,
                Attempt.student_id == User.id
            ).filter(
                Attempt.test_id == test.id,
                Attempt.status == "submitted",
                User.role == "student",
                User.is_active_account.is_(True)
            ).filter(
                User.course == test.course,
                User.year == test.year,
                User.section == test.section
            ).all()
            links_by_student = {
                attempt.student_id: url_for(
                    "result_detail",
                    attempt_id=attempt.id
                )
                for attempt in submitted_attempts
            }
            create_notifications(
                links_by_student.keys(),
                f"Test results released: {test.title}",
                f"Your {test.subject} test result is now available.",
                url_for("results"),
                f"test-results-released:{test.id}",
                link_by_recipient=links_by_student
            )
            if current_user.role == "professor":
                notify_superadmins(
                    f"Test results released: {test.title}",
                    (
                        f"{current_user.name} released results for "
                        f"{test.course} · {test.year} · {test.section}."
                    ),
                    url_for("results"),
                    f"system-results-released:{test.id}"
                )

    elif action == "hide_results":
        test.release_results = False
        message = "Test results hidden from students."

    else:
        abort(400)

    db.session.commit()
    flash(message, "success")

    return redirect(url_for("tests"))


# ============================================================
# ATTEND TEST
# ============================================================

@app.route("/tests/<int:test_id>/take", methods=["GET", "POST"])
@roles_required("student")
def take_test(test_id):

    test = db.get_or_404(Test, test_id)

    if not same_class(
        current_user,
        test.course,
        test.year,
        test.section
    ):
        abort(403)

    attempt = Attempt.query.filter_by(
        test_id=test.id,
        student_id=current_user.id
    ).first()

    if not test.published and not (
        attempt and attempt.status == "in_progress"
    ):
        abort(403)

    if test.start_at and current_time() < test.start_at:
        flash("This test has not started yet.", "warning")
        return redirect(url_for("tests"))

    if test.end_at and current_time() > test.end_at:
        flash("The test has ended.", "warning")
        return redirect(url_for("tests"))

    if attempt and attempt.status == "submitted":

        flash("You have already submitted this test.", "warning")
        return redirect(url_for("tests"))

    if not attempt:

        attempt = Attempt(
            test_id=test.id,
            student_id=current_user.id,
            max_score=test.total_marks
        )

        db.session.add(attempt)
        db.session.commit()

    deadline = attempt.started_at + timedelta(
        minutes=test.duration_minutes
    )

    deadline_reached = current_time() >= deadline

    if request.method == "POST" or deadline_reached:

        if attempt.status == "submitted":
            return redirect(url_for("tests"))

        score = 0

        # Avoid creating duplicate answer rows if a submission
        # is retried after an interrupted request.
        StudentAnswer.query.filter_by(
            attempt_id=attempt.id
        ).delete()

        for question in test.questions:

            # Answers received after the server-side deadline are ignored.
            selected = (
                request.form.get(str(question.id), "").upper()
                if request.method == "POST" and not deadline_reached
                else ""
            )

            if selected not in ("A", "B", "C", "D"):
                selected = ""

            correct = selected == question.correct

            if correct:
                score += question.marks

            db.session.add(
                StudentAnswer(
                    attempt_id=attempt.id,
                    question_id=question.id,
                    answer=selected,
                    is_correct=correct
                )
            )

        attempt.score = score
        attempt.submitted_at = current_time()
        attempt.status = "submitted"

        log_activity(f"Submitted test {test.title}")

        if test.release_results:
            create_notifications(
                [current_user.id],
                f"Test results released: {test.title}",
                f"Your {test.subject} test result is now available.",
                url_for("result_detail", attempt_id=attempt.id),
                f"test-results-released:{test.id}",
                link_by_recipient={
                    current_user.id: url_for(
                        "result_detail",
                        attempt_id=attempt.id
                    )
                }
            )

        db.session.commit()

        flash("Test submitted successfully.", "success")

        return redirect(url_for("tests"))

    return render_template(
        "take_test.html",
        test=test,
        attempt=attempt,
        deadline=deadline,
        deadline_ms=datetime_to_epoch_ms(deadline)
    )


# ============================================================
# RESULTS DASHBOARD
# ============================================================

@app.route("/results")
@roles_required("professor", "superadmin", "student")
def results():

    if current_user.role == "student":

        hidden_result_count = Attempt.query.join(
            Test,
            Attempt.test_id == Test.id
        ).filter(
            Attempt.student_id == current_user.id,
            Attempt.status == "submitted",
            db.or_(
                Test.release_results.is_(False),
                Test.release_results.is_(None)
            )
        ).count()

        query = Attempt.query.join(
            Test,
            Attempt.test_id == Test.id
        ).join(
            User,
            Attempt.student_id == User.id
        ).filter(
            Attempt.student_id == current_user.id,
            Attempt.status == "submitted",
            Test.release_results.is_(True)
        )
        test_options = []

    elif current_user.role == "professor":

        hidden_result_count = 0
        test_query = professor_class_query(
            Test.query.filter_by(created_by=current_user.id),
            Test
        )
        test_options = test_query.order_by(Test.title).all()
        test_ids = [test.id for test in test_options]
        query = Attempt.query.join(
            Test,
            Attempt.test_id == Test.id
        ).join(
            User,
            Attempt.student_id == User.id
        ).filter(
            Attempt.status == "submitted",
            Test.id.in_(test_ids)
        )

    else:

        hidden_result_count = 0
        test_options = Test.query.order_by(Test.title).all()
        query = Attempt.query.join(
            Test,
            Attempt.test_id == Test.id
        ).join(
            User,
            Attempt.student_id == User.id
        ).filter(
            Attempt.status == "submitted"
        )

    filters = {
        "search": request.args.get("q", "").strip(),
        "course": request.args.get("course", "").strip(),
        "year": request.args.get("year", "").strip(),
        "section": request.args.get("section", "").strip(),
        "test_id": request.args.get("test_id", "").strip(),
        "sort": request.args.get("sort", "submitted_desc").strip()
    }

    if current_user.role != "student":
        if filters["search"]:
            search_term = f"%{filters['search']}%"
            query = query.filter(
                db.or_(
                    User.name.ilike(search_term),
                    User.dno.ilike(search_term)
                )
            )
        if filters["course"]:
            query = query.filter(Test.course == filters["course"])
        if filters["year"]:
            query = query.filter(Test.year == filters["year"])
        if filters["section"]:
            query = query.filter(Test.section == filters["section"])
        if filters["test_id"]:
            if filters["test_id"].isdecimal():
                query = query.filter(Test.id == int(filters["test_id"]))
            else:
                query = query.filter(db.false())

    sort_options = {
        "score_desc": Attempt.score.desc(),
        "score_asc": Attempt.score.asc(),
        "student_asc": db.func.lower(User.name).asc(),
        "student_desc": db.func.lower(User.name).desc(),
        "submitted_asc": Attempt.submitted_at.asc(),
        "submitted_desc": Attempt.submitted_at.desc()
    }
    if filters["sort"] not in sort_options:
        filters["sort"] = "submitted_desc"

    attempts = query.options(
        joinedload(Attempt.test),
        joinedload(Attempt.student)
    ).order_by(
        sort_options[filters["sort"]],
        Attempt.id.desc()
    ).all()

    percentages = {}
    scored_attempts = []
    for attempt in attempts:
        if attempt.max_score is not None and attempt.max_score > 0:
            percentage = (attempt.score or 0) * 100 / attempt.max_score
            percentages[attempt.id] = percentage
            scored_attempts.append(attempt)

    average_percentage = (
        sum(percentages.values()) / len(percentages)
        if percentages else None
    )
    highest_attempt = (
        max(scored_attempts, key=lambda attempt: attempt.score or 0)
        if scored_attempts else None
    )
    lowest_attempt = (
        min(scored_attempts, key=lambda attempt: attempt.score or 0)
        if scored_attempts else None
    )

    analytics = {
        "total_attempts": len(attempts),
        "average_percentage": average_percentage,
        "highest_attempt": highest_attempt,
        "lowest_attempt": lowest_attempt,
        "pass_fail_configured": False
    }

    performance_chart = []
    if current_user.role == "student":
        for attempt in attempts:
            percentage = percentages.get(attempt.id)
            if percentage is not None:
                performance_chart.append({
                    "title": attempt.test.title,
                    "detail": f"{attempt.score or 0} / {attempt.max_score}",
                    "percentage": percentage,
                    "bar_width": max(0, min(percentage, 100))
                })
    else:
        test_performance = {}
        for attempt in attempts:
            percentage = percentages.get(attempt.id)
            if percentage is None:
                continue
            performance = test_performance.setdefault(
                attempt.test_id,
                {
                    "title": attempt.test.title,
                    "total": 0,
                    "count": 0
                }
            )
            performance["total"] += percentage
            performance["count"] += 1

        performance_chart = [
            {
                "title": performance["title"],
                "detail": f'{performance["count"]} submitted attempt(s)',
                "percentage": performance["total"] / performance["count"],
                "bar_width": max(
                    0,
                    min(performance["total"] / performance["count"], 100)
                )
            }
            for performance in test_performance.values()
        ]
        performance_chart.sort(
            key=lambda item: item["title"].lower()
        )

    return render_template(
        "results.html",
        attempts=attempts,
        analytics=analytics,
        percentages=percentages,
        performance_chart=performance_chart,
        hidden_result_count=hidden_result_count,
        filters=filters,
        test_options=test_options,
        course_options=sorted({test.course for test in test_options}),
        year_options=sorted({test.year for test in test_options}),
        section_options=sorted({test.section for test in test_options})
    )


@app.route("/results/<int:attempt_id>")
@login_required
def result_detail(attempt_id):

    attempt = db.get_or_404(Attempt, attempt_id)

    if attempt.status != "submitted":
        abort(403)

    if current_user.role == "student":

        if (
            attempt.student_id != current_user.id
            or not attempt.test
            or not attempt.test.release_results
        ):
            abort(403)

    elif current_user.role == "professor":

        if (
            not attempt.test
            or attempt.test.created_by != current_user.id
            or not professor_has_class(
                current_user,
                attempt.test.course,
                attempt.test.year,
                attempt.test.section
            )
        ):
            abort(403)

    elif current_user.role != "superadmin":

        abort(403)

    return render_template(
        "result_detail.html",
        attempt=attempt
    )


@app.route("/analytics")
@roles_required("professor", "superadmin", "student")
def examination_analytics():

    filters = {
        "course": request.args.get("course", "").strip(),
        "year": request.args.get("year", "").strip(),
        "section": request.args.get("section", "").strip(),
        "subject": request.args.get("subject", "").strip(),
        "test_id": request.args.get("test_id", "").strip(),
        "date_from": request.args.get("date_from", "").strip(),
        "date_to": request.args.get("date_to", "").strip()
    }

    start_datetime = None
    end_datetime = None
    try:
        if filters["date_from"]:
            start_date = datetime.strptime(
                filters["date_from"],
                "%Y-%m-%d"
            ).date()
            start_datetime = datetime.combine(
                start_date,
                datetime.min.time()
            )
        if filters["date_to"]:
            end_date = datetime.strptime(
                filters["date_to"],
                "%Y-%m-%d"
            ).date()
            end_datetime = datetime.combine(
                end_date + timedelta(days=1),
                datetime.min.time()
            )
        if start_datetime and end_datetime and start_datetime >= end_datetime:
            raise ValueError("The start date must not be after the end date.")
    except ValueError:
        flash("Enter a valid date range.", "warning")
        filters["date_from"] = ""
        filters["date_to"] = ""
        start_datetime = None
        end_datetime = None

    if current_user.role == "professor":
        authorized_test_query = professor_class_query(
            Test.query.filter_by(created_by=current_user.id),
            Test
        )
        test_options = authorized_test_query.order_by(
            Test.course,
            Test.year,
            Test.section,
            Test.title
        ).all()
    elif current_user.role == "student":
        test_options = Test.query.join(
            Attempt,
            Attempt.test_id == Test.id
        ).filter(
            Attempt.student_id == current_user.id,
            Attempt.status == "submitted",
            Test.release_results.is_(True)
        ).distinct().order_by(
            Test.title
        ).all()
    else:
        test_options = Test.query.order_by(
            Test.course,
            Test.year,
            Test.section,
            Test.title
        ).all()

    allowed_test_ids = {test.id for test in test_options}
    if filters["test_id"]:
        if not filters["test_id"].isdecimal() or int(filters["test_id"]) not in allowed_test_ids:
            filters["test_id"] = ""
            flash("The selected test is not available in your analytics scope.", "warning")

    def apply_analytics_filters(query):
        if filters["test_id"]:
            query = query.filter(Test.id == int(filters["test_id"]))
        if current_user.role != "student":
            if filters["course"]:
                query = query.filter(Test.course == filters["course"])
            if filters["year"]:
                query = query.filter(Test.year == filters["year"])
            if filters["section"]:
                query = query.filter(Test.section == filters["section"])
        if filters["subject"]:
            query = query.filter(Test.subject == filters["subject"])
        if start_datetime:
            query = query.filter(
                Attempt.submitted_at >= start_datetime
            )
        if end_datetime:
            query = query.filter(
                Attempt.submitted_at < end_datetime
            )
        return query

    authorized_test_ids = [test.id for test in test_options]
    attempt_query = Attempt.query.join(
        Test,
        Attempt.test_id == Test.id
    ).filter(
        Attempt.status == "submitted"
    )

    if current_user.role == "student":
        attempt_query = attempt_query.filter(
            Attempt.student_id == current_user.id,
            Test.release_results.is_(True)
        )
    elif current_user.role == "professor":
        attempt_query = attempt_query.filter(
            Test.id.in_(authorized_test_ids)
        )

    attempts = apply_analytics_filters(
        attempt_query.options(
            joinedload(Attempt.test),
            joinedload(Attempt.student)
        )
    ).order_by(
        Attempt.submitted_at.asc(),
        Attempt.id.asc()
    ).all()

    attempted_student_query = Attempt.query.join(
        Test,
        Attempt.test_id == Test.id
    )
    if current_user.role == "student":
        attempted_student_query = attempted_student_query.filter(
            Attempt.student_id == current_user.id,
            Attempt.status == "submitted",
            Test.release_results.is_(True)
        )
    elif current_user.role == "professor":
        attempted_student_query = attempted_student_query.filter(
            Test.id.in_(authorized_test_ids)
        )
    students_attempted = apply_analytics_filters(
        attempted_student_query
    ).with_entities(
        db.func.count(db.distinct(Attempt.student_id))
    ).scalar() or 0

    percentages = {}
    valid_score_attempts = []
    for attempt in attempts:
        if (
            attempt.score is not None
            and attempt.max_score is not None
            and attempt.max_score > 0
        ):
            percentages[attempt.id] = (
                attempt.score * 100 / attempt.max_score
            )
            valid_score_attempts.append(attempt)

    scored_attempts = [
        attempt for attempt in attempts
        if attempt.score is not None
    ]
    average_marks = (
        sum(attempt.score for attempt in scored_attempts) / len(scored_attempts)
        if scored_attempts else None
    )
    average_percentage = (
        sum(percentages.values()) / len(percentages)
        if percentages else None
    )
    highest_attempt = (
        max(valid_score_attempts, key=lambda attempt: attempt.score or 0)
        if valid_score_attempts else None
    )
    lowest_attempt = (
        min(valid_score_attempts, key=lambda attempt: attempt.score or 0)
        if valid_score_attempts else None
    )
    matching_tests = [
        test for test in test_options
        if (
            (not filters["course"] or test.course == filters["course"])
            and (not filters["year"] or test.year == filters["year"])
            and (not filters["section"] or test.section == filters["section"])
            and (not filters["subject"] or test.subject == filters["subject"])
            and (not filters["test_id"] or str(test.id) == filters["test_id"])
        )
    ]

    def grouped_performance(key_function, label_function):
        groups = {}
        for attempt in attempts:
            percentage = percentages.get(attempt.id)
            if percentage is None:
                continue
            key = key_function(attempt)
            group = groups.setdefault(
                key,
                {
                    "label": label_function(attempt),
                    "total_percentage": 0,
                    "attempt_count": 0,
                    "student_ids": set()
                }
            )
            group["total_percentage"] += percentage
            group["attempt_count"] += 1
            group["student_ids"].add(attempt.student_id)

        return sorted(
            [
                {
                    "label": group["label"],
                    "average_percentage": (
                        group["total_percentage"] / group["attempt_count"]
                    ),
                    "attempt_count": group["attempt_count"],
                    "student_count": len(group["student_ids"])
                }
                for group in groups.values()
            ],
            key=lambda item: item["label"].lower()
        )

    subject_performance = []
    class_performance = []
    course_performance = []
    year_performance = []
    unattempted_students = []
    chart_data = {
        "student_subject": {"labels": [], "values": []},
        "student_improvement": {"labels": [], "values": []},
        "professor_class": {"labels": [], "values": []},
        "professor_subject": {"labels": [], "values": []},
        "professor_class_trend": {"labels": [], "datasets": []},
        "professor_class_distribution": {"labels": [], "values": []},
        "professor_score_distribution": {"labels": [], "values": []},
        "admin_course": {"labels": [], "values": []},
        "admin_year": {"labels": [], "values": []},
        "admin_class": {"labels": [], "values": []},
        "admin_class_distribution": {"labels": [], "values": []},
        "admin_subject": {"labels": [], "values": []},
        "admin_trend": {"labels": [], "values": []},
        "admin_score_distribution": {"labels": [], "values": []}
    }

    def score_distribution(source_attempts):
        bands = [
            ("0–39%", 0, 40),
            ("40–59%", 40, 60),
            ("60–79%", 60, 80),
            ("80–100%", 80, 101)
        ]
        counts = [0, 0, 0, 0]
        for item in source_attempts:
            value = percentages.get(item.id)
            if value is None:
                continue
            for index, (_, lower, upper) in enumerate(bands):
                if lower <= value < upper:
                    counts[index] += 1
                    break
        return {"labels": [item[0] for item in bands], "values": counts}

    def monthly_trend(source_attempts):
        buckets = {}
        for item in source_attempts:
            value = percentages.get(item.id)
            submitted = item.submitted_at
            if value is None or submitted is None:
                continue
            key = submitted.strftime("%Y-%m")
            entry = buckets.setdefault(key, {"total": 0.0, "count": 0})
            entry["total"] += value
            entry["count"] += 1
        keys = sorted(buckets)
        return {
            "labels": [datetime.strptime(key, "%Y-%m").strftime("%b %Y") for key in keys],
            "values": [round(buckets[key]["total"] / buckets[key]["count"], 1) for key in keys]
        }

    def monthly_class_trend(source_attempts):
        buckets = {}
        for item in source_attempts:
            value = percentages.get(item.id)
            submitted = item.submitted_at
            if value is None or submitted is None:
                continue
            class_key = (
                item.test.course or "Unassigned",
                item.test.year or "Unassigned",
                item.test.section or "—"
            )
            month_key = submitted.strftime("%Y-%m")
            entry = buckets.setdefault(class_key, {})
            month = entry.setdefault(month_key, {"total": 0.0, "count": 0})
            month["total"] += value
            month["count"] += 1
        months = sorted({month for values in buckets.values() for month in values})
        labels = [datetime.strptime(month, "%Y-%m").strftime("%b %Y") for month in months]
        datasets = []
        for class_key, values in sorted(buckets.items()):
            datasets.append({
                "label": f"{class_key[0]} · {class_key[1]} · Section {class_key[2]}",
                "values": [
                    round(values[month]["total"] / values[month]["count"], 1)
                    if month in values else None
                    for month in months
                ]
            })
        return {"labels": labels, "datasets": datasets}

    if current_user.role == "student":
        subject_performance = grouped_performance(
            lambda attempt: attempt.test.subject or "General",
            lambda attempt: attempt.test.subject or "General"
        )
        chart_data["student_subject"] = {
            "labels": [item["label"] for item in subject_performance],
            "values": [
                round(item["average_percentage"], 1)
                for item in subject_performance
            ]
        }
        chart_data["student_improvement"] = {
            "labels": [
                (
                    f"{attempt.test.title} · "
                    f"{attempt.submitted_at.strftime('%d %b %Y')}"
                    if attempt.submitted_at else attempt.test.title
                )
                for attempt in attempts
                if attempt.id in percentages
            ],
            "values": [
                round(percentages[attempt.id], 1)
                for attempt in attempts
                if attempt.id in percentages
            ]
        }

    elif current_user.role == "professor":
        class_performance = grouped_performance(
            lambda attempt: (
                attempt.test.course,
                attempt.test.year,
                attempt.test.section
            ),
            lambda attempt: (
                f"{attempt.test.course} · {attempt.test.year} · "
                f"Section {attempt.test.section}"
            )
        )
        chart_data["professor_class"] = {
            "labels": [item["label"] for item in class_performance],
            "values": [round(item["average_percentage"], 1) for item in class_performance]
        }
        subject_performance = grouped_performance(
            lambda attempt: attempt.test.subject or "General",
            lambda attempt: attempt.test.subject or "General"
        )
        chart_data["professor_subject"] = {
            "labels": [item["label"] for item in subject_performance],
            "values": [round(item["average_percentage"], 1) for item in subject_performance]
        }
        chart_data["professor_class_trend"] = monthly_class_trend(attempts)
        chart_data["professor_class_distribution"] = {
            "labels": [item["label"] for item in class_performance],
            "values": [round(item["average_percentage"], 1) for item in class_performance]
        }
        chart_data["professor_score_distribution"] = score_distribution(attempts)

        published_tests = [
            test for test in matching_tests if test.published
        ]
        if published_tests:
            published_test_ids = [test.id for test in published_tests]
            has_attempt = db.session.query(Attempt.id).filter(
                Attempt.test_id == Test.id,
                Attempt.student_id == User.id
            ).exists()
            unattempted_students = db.session.query(
                Test.title,
                Test.subject,
                Test.course,
                Test.year,
                Test.section,
                User.name,
                User.dno
            ).join(
                User,
                db.and_(
                    User.role == "student",
                    User.course == Test.course,
                    User.year == Test.year,
                    User.section == Test.section
                )
            ).filter(
                Test.id.in_(published_test_ids),
                ~has_attempt
            ).order_by(
                Test.title,
                User.name
            ).all()

    else:
        course_performance = grouped_performance(
            lambda attempt: attempt.test.course or "Unassigned",
            lambda attempt: attempt.test.course or "Unassigned"
        )
        year_performance = grouped_performance(
            lambda attempt: attempt.test.year or "Unassigned",
            lambda attempt: attempt.test.year or "Unassigned"
        )
        chart_data["admin_course"] = {
            "labels": [item["label"] for item in course_performance],
            "values": [
                round(item["average_percentage"], 1)
                for item in course_performance
            ]
        }
        chart_data["admin_year"] = {
            "labels": [item["label"] for item in year_performance],
            "values": [round(item["average_percentage"], 1) for item in year_performance]
        }
        class_performance = grouped_performance(
            lambda attempt: (attempt.test.course or "Unassigned", attempt.test.year or "Unassigned", attempt.test.section or "—"),
            lambda attempt: f"{attempt.test.course or 'Unassigned'} · {attempt.test.year or 'Unassigned'} · Section {attempt.test.section or '—'}"
        )
        subject_performance = grouped_performance(
            lambda attempt: attempt.test.subject or "General",
            lambda attempt: attempt.test.subject or "General"
        )
        chart_data["admin_class"] = {
            "labels": [item["label"] for item in class_performance],
            "values": [round(item["average_percentage"], 1) for item in class_performance]
        }
        chart_data["admin_class_distribution"] = {
            "labels": [item["label"] for item in class_performance],
            "values": [round(item["average_percentage"], 1) for item in class_performance]
        }
        chart_data["admin_subject"] = {
            "labels": [item["label"] for item in subject_performance],
            "values": [round(item["average_percentage"], 1) for item in subject_performance]
        }
        chart_data["admin_trend"] = monthly_trend(attempts)
        chart_data["admin_score_distribution"] = score_distribution(attempts)

    analytics = {
        "tests_in_scope": len(matching_tests),
        "tests_conducted": len({attempt.test_id for attempt in attempts}),
        "students_attempted": students_attempted,
        "total_attempts": len(attempts),
        "average_marks": average_marks,
        "average_percentage": average_percentage,
        "highest_attempt": highest_attempt,
        "lowest_attempt": lowest_attempt,
        "subject_count": len(subject_performance),
        "pass_fail_configured": False
    }

    return render_template(
        "examination_analytics.html",
        analytics=analytics,
        attempts=attempts,
        percentages=percentages,
        subject_performance=subject_performance,
        class_performance=class_performance,
        course_performance=course_performance,
        year_performance=year_performance,
        unattempted_students=unattempted_students,
        chart_data=chart_data,
        filters=filters,
        test_options=test_options,
        course_options=sorted({test.course for test in test_options}),
        year_options=sorted({test.year for test in test_options}),
        section_options=sorted({test.section for test in test_options}),
        subject_options=sorted({
            test.subject for test in test_options if test.subject
        })
    )


# ============================================================
# NOTES / STUDY MATERIALS / SYLLABUS
# ============================================================

@app.route("/resources")
@login_required
def resources():

    category = request.args.get("category", "note").strip()

    if category not in ("all", "note", "material", "syllabus"):
        category = "note"

    q = Resource.query

    if category != "all":
        q = q.filter_by(category=category)

    search = request.args.get("q", "").strip()[:100]
    if search:
        search_pattern = f"%{search}%"
        q = q.filter(
            db.or_(
                Resource.title.ilike(search_pattern),
                Resource.subject.ilike(search_pattern)
            )
        )

    if current_user.role == "student":

        q = q.filter_by(
            course=current_user.course,
            year=current_user.year,
            section=current_user.section
        )

    elif current_user.role == "professor":

        q = professor_class_query(q, Resource)

    elif current_user.role != "superadmin":

        abort(403)

    class_options = (
        get_professor_classes(current_user)
        if current_user.role in ("professor", "superadmin")
        else []
    )
    course_options = [
        course for course in COURSES
        if any(item[0] == course for item in class_options)
    ]
    year_options = [
        year for year in YEARS
        if any(item[1] == year for item in class_options)
    ]
    section_options = [
        section for section in SECTIONS
        if any(item[2] == section for item in class_options)
    ]
    if current_user.role in ("professor", "superadmin"):
        course_filter = request.args.get("course", "").strip()
        year_filter = request.args.get("year", "").strip()
        section_filter = request.args.get("section", "").strip()
    else:
        course_filter = ""
        year_filter = ""
        section_filter = ""

    if current_user.role in ("professor", "superadmin"):
        if course_filter not in course_options:
            course_filter = ""
        if year_filter not in year_options:
            year_filter = ""
        if section_filter not in section_options:
            section_filter = ""

        if course_filter:
            q = q.filter_by(course=course_filter)
        if year_filter:
            q = q.filter_by(year=year_filter)
        if section_filter:
            q = q.filter_by(section=section_filter)

    return render_template(
        "resources.html",
        resources=q.options(
            joinedload(Resource.uploader)
        ).order_by(
            Resource.created_at.desc()
        ).all(),
        category=category,
        search=search,
        course_filter=course_filter,
        year_filter=year_filter,
        section_filter=section_filter,
        course_options=course_options,
        year_options=year_options,
        section_options=section_options
    )


@app.route("/resources/upload", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def upload_resource():

    category = request.args.get("category", "note")
    if category not in ("note", "material", "syllabus"):
        category = "note"

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        category = request.form.get("category", "note")
        subject = request.form.get("subject", "").strip()
        description = request.form.get("description", "").strip()

        course = request.form.get("course")
        year = request.form.get("year")
        section = request.form.get("section")

        if not title:
            flash("Enter a resource title.", "danger")
            return render_template(
                "resource_form.html",
                category=category
            )

        if category not in ("note", "material", "syllabus"):
            flash("Invalid resource category.", "danger")
            return render_template(
                "resource_form.html",
                category="note"
            )

        if not valid_class(course, year, section):
            flash("Select a valid class.", "danger")
            return render_template(
                "resource_form.html",
                category=category
            )

        require_class_access(course, year, section)

        uploaded_file = request.files.get("file")

        try:
            stored = save_upload(uploaded_file)

        except ValueError as e:
            flash(str(e), "danger")
            return render_template(
                "resource_form.html",
                category=category
            )

        if not stored:
            flash("Choose a file to upload.", "danger")
            return render_template(
                "resource_form.html",
                category=category
            )

        resource = Resource(
            title=title,
            category=category,
            subject=subject,
            course=course,
            year=year,
            section=section,
            description=description or None,
            filename=stored,
            original_name=uploaded_file.filename,
            uploaded_by=current_user.id
        )

        db.session.add(resource)
        db.session.flush()

        log_activity(
            f"Uploaded {resource.category}: {resource.title}"
        )

        category_label = {
            "note": "notes",
            "material": "study materials",
            "syllabus": "syllabus"
        }[resource.category]
        notify_class_students(
            resource.course,
            resource.year,
            resource.section,
            f"New {category_label} uploaded: {resource.title}",
            f"New {category_label} are available for your class.",
            url_for("resources", category=resource.category),
            f"resource-uploaded:{resource.id}"
        )

        db.session.commit()

        flash("Resource uploaded.", "success")

        return redirect(
            url_for("resources", category=resource.category)
        )

    return render_template(
        "resource_form.html",
        category=category
    )


@app.route("/resources/<int:resource_id>/edit", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def edit_resource(resource_id):

    resource = db.get_or_404(Resource, resource_id)

    if not can_manage_resource(resource):
        abort(403)

    if request.method == "POST":
        title = request.form.get("title", "").strip()

        if not title:
            flash("Enter a resource title.", "danger")
            return render_template(
                "resource_form.html",
                category=resource.category,
                resource=resource
            )

        resource.title = title
        resource.subject = request.form.get("subject", "").strip() or None
        resource.description = (
            request.form.get("description", "").strip() or None
        )

        log_activity(f"Updated resource: {resource.title}")
        db.session.commit()

        flash("Resource updated successfully.", "success")
        return redirect(
            url_for("resources", category=resource.category)
        )

    return render_template(
        "resource_form.html",
        category=resource.category,
        resource=resource
    )


@app.route("/resources/<int:resource_id>/delete", methods=["POST"])
@roles_required("professor", "superadmin")
def delete_resource(resource_id):

    resource = db.get_or_404(Resource, resource_id)

    if not can_manage_resource(resource):
        abort(403)

    file_is_referenced_elsewhere = (
        Resource.query.filter(
            Resource.filename == resource.filename,
            Resource.id != resource.id
        ).first()
        or Submission.query.filter_by(
            filename=resource.filename
        ).first()
        or Assignment.query.filter_by(
            attachment=resource.filename
        ).first()
    )

    if (
        not file_is_referenced_elsewhere
        and not delete_upload(resource.filename)
    ):
        flash(
            "The resource file could not be deleted; the resource was not removed.",
            "danger"
        )
        return redirect(
            url_for("resources", category=resource.category)
        )

    title = resource.title
    category = resource.category
    db.session.delete(resource)
    log_activity(f"Deleted resource: {title}")
    db.session.commit()

    if file_is_referenced_elsewhere:
        flash(
            "Resource deleted. Its file was retained because another record references it.",
            "success"
        )
    else:
        flash("Resource and its uploaded file were deleted.", "success")
    return redirect(url_for("resources", category=category))


# ============================================================
# FILE DOWNLOADS
# ============================================================

@app.route("/uploads/<path:filename>")
@login_required
def download_upload(filename):

    # Only allow a stored filename, not arbitrary directory paths.
    if os.path.basename(filename) != filename:
        abort(404)

    resource = Resource.query.filter_by(
        filename=filename
    ).first()

    submission = Submission.query.filter_by(
        filename=filename
    ).first()

    assignment = Assignment.query.filter_by(
        attachment=filename
    ).first()

    if resource:

        require_class_access(
            resource.course,
            resource.year,
            resource.section
        )

    elif submission:

        if current_user.role == "student":

            if submission.student_id != current_user.id:
                abort(403)

        elif current_user.role == "professor":

            if not submission.assignment:
                abort(404)

            if not can_access_assignment(submission.assignment):
                abort(403)

        elif current_user.role != "superadmin":

            abort(403)

    elif assignment:

        require_class_access(
            assignment.course,
            assignment.year,
            assignment.section
        )

    else:

        abort(404)

    if app.config.get("UPLOAD_STORAGE_BACKEND") == "supabase":
        from integrations import supabase_storage
        try:
            signed_url = supabase_storage.create_signed_url(filename)
            return redirect(signed_url)
        except Exception:
            # Preserve access to files uploaded before Supabase Storage was enabled.
            legacy_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
            if os.path.isfile(legacy_path):
                app.logger.warning("Serving a legacy local upload while remote storage is unavailable.")
                return send_from_directory(app.config["UPLOAD_FOLDER"], filename, as_attachment=True)
            app.logger.exception("Could not create Supabase Storage download URL.")
            abort(503)

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        filename,
        as_attachment=True
    )


# ============================================================
# HOMEWORK DASHBOARD
# ============================================================

@app.route("/assignments")
@login_required
def assignments():

    q = Assignment.query.order_by(
        Assignment.created_at.desc()
    )

    if current_user.role == "student":

        q = q.filter_by(
            course=current_user.course,
            year=current_user.year,
            section=current_user.section
        )

    elif current_user.role == "professor":

        q = q.filter_by(created_by=current_user.id)

        q = professor_class_query(q, Assignment)

    elif current_user.role != "superadmin":

        abort(403)

    assignment_list = q.options(
        joinedload(Assignment.creator)
    ).all()

    # Build assignment workflow counts without changing the existing schema.
    # Counts are scoped to every enrolled student in each assignment's class.
    assignment_stats = {}
    if current_user.role in ("professor", "superadmin"):
        for assignment in assignment_list:
            total_students = User.query.filter_by(
                role="student",
                course=assignment.course,
                year=assignment.year,
                section=assignment.section,
            ).count()
            submission_query = Submission.query.filter_by(
                assignment_id=assignment.id
            )
            submitted_count = submission_query.count()
            graded_count = submission_query.filter(
                Submission.marks.isnot(None)
            ).count()
            assignment_stats[assignment.id] = {
                "total": total_students,
                "submitted": submitted_count,
                "graded": graded_count,
                "awaiting_grading": submitted_count - graded_count,
                "not_submitted": max(total_students - submitted_count, 0)
            }

    submissions_by_assignment = {}
    grading_dates = {}

    if current_user.role == "student" and assignment_list:
        student_submissions = Submission.query.filter_by(
            student_id=current_user.id
        ).filter(
            Submission.assignment_id.in_(
                [assignment.id for assignment in assignment_list]
            )
        ).all()
        submissions_by_assignment = {
            submission.assignment_id: submission
            for submission in student_submissions
        }
        grading_dates = get_submission_grading_dates(
            submission.id for submission in student_submissions
        )

    return render_template(
        "assignments.html",
        assignments=assignment_list,
        submissions_by_assignment=submissions_by_assignment,
        grading_dates=grading_dates,
        assignment_stats=assignment_stats
    )


# ============================================================
# CREATE HOMEWORK
# ============================================================

@app.route("/assignments/create", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def create_assignment():

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        description = request.form.get("description", "")
        subject = request.form.get("subject", "").strip()

        course = request.form.get("course")
        year = request.form.get("year")
        section = request.form.get("section")

        if not title:
            flash("Enter an assignment title.", "danger")
            return render_template("assignment_form.html")

        if not valid_class(course, year, section):
            flash("Select a valid class.", "danger")
            return render_template("assignment_form.html")

        require_class_access(course, year, section)

        due = request.form.get("due_at") or None

        try:
            due_at = datetime.fromisoformat(due) if due else None

        except ValueError:
            flash("Invalid deadline.", "danger")
            return render_template("assignment_form.html")

        uploaded_file = request.files.get("file")

        try:
            attachment = save_upload(uploaded_file)

        except ValueError as e:
            flash(str(e), "danger")
            return render_template("assignment_form.html")

        assignment = Assignment(
            title=title,
            description=description,
            subject=subject,
            course=course,
            year=year,
            section=section,
            due_at=due_at,
            attachment=attachment,
            created_by=current_user.id
        )

        db.session.add(assignment)
        db.session.flush()

        log_activity(f"Created assignment: {assignment.title}")

        notify_class_students(
            assignment.course,
            assignment.year,
            assignment.section,
            f"New assignment: {assignment.title}",
            f"A new {assignment.subject or 'coursework'} assignment is available.",
            url_for("assignments"),
            f"assignment-published:{assignment.id}"
        )

        db.session.commit()

        flash("Assignment published.", "success")

        return redirect(url_for("assignments"))

    return render_template("assignment_form.html")


# ============================================================
# STUDENT SUBMISSION
# ============================================================

@app.route("/assignments/<int:assignment_id>/submit", methods=["POST"])
@roles_required("student")
def submit_assignment(assignment_id):

    assignment = db.get_or_404(
        Assignment,
        assignment_id
    )

    if not can_access_assignment(assignment):
        abort(403)

    if assignment.due_at and current_time() > assignment.due_at:

        flash("The submission deadline has passed.", "danger")
        return redirect(url_for("assignments"))

    uploaded_file = request.files.get("file")

    try:
        stored = save_upload(uploaded_file)

    except ValueError as e:
        flash(str(e), "danger")
        return redirect(url_for("assignments"))

    if not stored:
        flash("Choose a file to submit.", "danger")
        return redirect(url_for("assignments"))

    submission = Submission.query.filter_by(
        assignment_id=assignment.id,
        student_id=current_user.id
    ).first()

    if submission:

        old_filename = submission.filename

        submission.filename = stored
        submission.original_name = uploaded_file.filename
        submission.submitted_at = current_time()
        submission.marks = None
        submission.feedback = None

        log_activity(
            f"Resubmitted assignment {assignment.title}"
        )

        notify_assignment_submission(assignment, submission)
        db.session.commit()

        delete_upload(old_filename)

    else:

        submission = Submission(
            assignment_id=assignment.id,
            student_id=current_user.id,
            filename=stored,
            original_name=uploaded_file.filename
        )

        db.session.add(submission)
        db.session.flush()

        log_activity(
            f"Submitted assignment {assignment.title}"
        )

        notify_assignment_submission(assignment, submission)
        db.session.commit()

    flash("Assignment submitted successfully.", "success")

    return redirect(url_for("assignments"))


# ============================================================
# VIEW STUDENT SUBMISSIONS
# ============================================================

@app.route("/assignments/<int:assignment_id>/submissions")
@roles_required("professor", "superadmin")
def view_submissions(assignment_id):

    assignment = db.get_or_404(
        Assignment,
        assignment_id
    )

    if not can_access_assignment(assignment):
        abort(403)

    submissions = Submission.query.options(
        joinedload(Submission.student)
    ).filter_by(
        assignment_id=assignment.id
    ).order_by(
        Submission.submitted_at.desc()
    ).all()
    grading_dates = get_submission_grading_dates(
        submission.id for submission in submissions
    )

    # Include students who have not submitted so staff can track the whole class.
    class_students = User.query.filter_by(
        role="student",
        course=assignment.course,
        year=assignment.year,
        section=assignment.section,
    ).order_by(User.name.asc()).all()
    submitted_student_ids = {submission.student_id for submission in submissions}
    pending_students = [
        student for student in class_students
        if student.id not in submitted_student_ids
    ]
    graded_count = sum(1 for submission in submissions if submission.marks is not None)

    return render_template(
        "submissions.html",
        assignment=assignment,
        submissions=submissions,
        grading_dates=grading_dates,
        total_students=len(class_students),
        submitted_count=len(submissions),
        graded_count=graded_count,
        awaiting_grading_count=len(submissions) - graded_count,
        pending_students=pending_students
    )


# ============================================================
# GRADE HOMEWORK
# ============================================================

@app.route("/submissions/<int:submission_id>/grade", methods=["POST"])
@roles_required("professor", "superadmin")
def grade_submission(submission_id):

    submission = db.get_or_404(
        Submission,
        submission_id
    )

    if not submission.assignment:
        abort(404)

    if not can_access_assignment(submission.assignment):
        abort(403)

    marks_value = request.form.get("marks", "").strip()

    try:
        if not marks_value:
            raise ValueError

        marks = float(marks_value)

    except (ValueError, TypeError):

        flash("Enter valid marks.", "danger")

        return redirect(
            url_for(
                "view_submissions",
                assignment_id=submission.assignment_id
            )
        )

    if not math.isfinite(marks) or marks < 0:

        flash("Marks must be a finite, non-negative number.", "danger")

        return redirect(
            url_for(
                "view_submissions",
                assignment_id=submission.assignment_id
            )
        )

    feedback = request.form.get(
        "feedback",
        ""
    ).strip()
    grade_changed = (
        submission.marks != marks
        or (submission.feedback or "") != feedback
    )
    submission.marks = marks
    submission.feedback = feedback

    log_activity(
        f"Graded submission {submission.id}"
    )

    if (
        grade_changed
        and submission.student
        and submission.student.is_active_account
        and same_class(
            submission.student,
            submission.assignment.course,
            submission.assignment.year,
            submission.assignment.section
        )
    ):
        create_notifications(
            [submission.student_id],
            f"Assignment graded: {submission.assignment.title}",
            "Your marks or feedback are available. Open assignments to review them.",
            url_for("assignments"),
            (
                f"assignment-graded:{submission.id}:"
                f"{current_time().isoformat(timespec='microseconds')}"
            )
        )

    db.session.commit()

    flash("Submission graded.", "success")

    return redirect(
        url_for(
            "view_submissions",
            assignment_id=submission.assignment_id
        )
    )


# ============================================================
# ANNOUNCEMENTS
# ============================================================

def parse_announcement_audience(form):

    if "audience" not in form:
        return (
            True,
            (
                form.get("course") or None,
                form.get("year") or None,
                form.get("section") or None
            )
        )

    audience = form.get("audience", "")
    if audience == "department":
        return True, (None, None, None)

    class_parts = audience.split("|")
    if len(class_parts) != 3 or not all(class_parts):
        return False, None

    return True, tuple(class_parts)


@app.route("/announcements")
@login_required
def announcements():

    q = announcement_visibility_query(
        Announcement.query,
        current_user
    ).order_by(
        Announcement.created_at.desc()
    )

    return render_template(
        "announcements.html",
        announcements=q.all()
    )


@app.route("/announcements/create", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def create_announcement():

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        body = request.form.get("body", "").strip()
        valid_audience, audience = parse_announcement_audience(request.form)

        if not title or not body or not valid_audience:

            flash(
                "Enter the announcement title, message and a valid target audience.",
                "danger"
            )
            return render_template(
                "announcement_form.html",
                class_options=get_professor_classes(current_user),
                form_values=request.form
            )

        course, year, section = audience

        # Department-wide announcements are reserved for Super Admin.
        if course is None:

            if current_user.role != "superadmin":
                abort(403)

            year = None
            section = None

        else:

            if not valid_class(course, year, section):
                flash("Select a valid class.", "danger")
                return render_template(
                    "announcement_form.html",
                    class_options=get_professor_classes(current_user),
                    form_values=request.form
                )

            require_class_access(course, year, section)

        announcement = Announcement(
            title=title,
            body=body,
            course=course,
            year=year,
            section=section,
            created_by=current_user.id
        )

        db.session.add(announcement)
        db.session.flush()

        log_activity(
            f"Published announcement: {announcement.title}"
        )

        announcement_title = f"New announcement: {announcement.title}"
        announcement_message = announcement.body[:300]
        if announcement.course is None:
            notify_department_students(
                announcement_title,
                announcement_message,
                url_for("announcements"),
                f"announcement-published:{announcement.id}"
            )
        else:
            notify_class_students(
                announcement.course,
                announcement.year,
                announcement.section,
                announcement_title,
                announcement_message,
                url_for("announcements"),
                f"announcement-published:{announcement.id}"
            )

        db.session.commit()

        flash("Announcement published.", "success")

        return redirect(url_for("announcements"))

    return render_template(
        "announcement_form.html",
        class_options=get_professor_classes(current_user)
    )


@app.route("/announcements/<int:announcement_id>/edit", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def edit_announcement(announcement_id):

    announcement = db.get_or_404(Announcement, announcement_id)
    if not can_manage_announcement(announcement):
        abort(403)

    class_options = get_professor_classes(current_user)

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        body = request.form.get("body", "").strip()
        valid_audience, audience = parse_announcement_audience(request.form)

        if not title or not body or not valid_audience:
            flash(
                "Enter the announcement title, message and a valid target audience.",
                "danger"
            )
            return render_template(
                "announcement_form.html",
                announcement=announcement,
                class_options=class_options,
                form_values=request.form
            )

        course, year, section = audience
        if course is None:
            if current_user.role != "superadmin":
                abort(403)
            year = None
            section = None
        else:
            if not valid_class(course, year, section):
                flash("Select a valid class.", "danger")
                return render_template(
                    "announcement_form.html",
                    announcement=announcement,
                    class_options=class_options,
                    form_values=request.form
                )
            require_class_access(course, year, section)

        announcement.title = title
        announcement.body = body
        announcement.course = course
        announcement.year = year
        announcement.section = section

        log_activity(f"Updated announcement: {announcement.title}")
        db.session.commit()
        flash("Announcement updated.", "success")
        return redirect(url_for("announcements"))

    return render_template(
        "announcement_form.html",
        announcement=announcement,
        class_options=class_options
    )


@app.route("/announcements/<int:announcement_id>/delete", methods=["POST"])
@roles_required("professor", "superadmin")
def delete_announcement(announcement_id):

    announcement = db.get_or_404(Announcement, announcement_id)
    if not can_manage_announcement(announcement):
        abort(403)

    title = announcement.title
    db.session.delete(announcement)
    log_activity(f"Deleted announcement: {title}")
    db.session.commit()
    flash("Announcement deleted.", "success")
    return redirect(url_for("announcements"))


# ============================================================
# ACADEMIC CALENDAR
# ============================================================

def parse_academic_event_form(form):

    title = form.get("title", "").strip()
    description = form.get("description", "").strip()
    category = form.get("category", "")
    date_value = form.get("event_date", "").strip()
    start_value = form.get("start_time", "").strip()
    end_value = form.get("end_time", "").strip()
    valid_audience, audience = parse_announcement_audience(form)

    if not title or len(title) > 180:
        return None, "Enter an event title of up to 180 characters."

    if category not in ACADEMIC_EVENT_CATEGORIES:
        return None, "Select a valid event category."

    try:
        event_date = date_type.fromisoformat(date_value)
    except ValueError:
        return None, "Enter a valid event date."

    if bool(start_value) != bool(end_value):
        return None, "Provide both start and end times, or leave both blank for an all-day event."

    try:
        start_time = time_type.fromisoformat(start_value) if start_value else None
        end_time = time_type.fromisoformat(end_value) if end_value else None
    except ValueError:
        return None, "Enter valid event times."

    if (
        (start_time and start_time.tzinfo is not None)
        or (end_time and end_time.tzinfo is not None)
    ):
        return None, "Event times must use the portal's IST timezone."

    if start_time and end_time <= start_time:
        return None, "The end time must be later than the start time."

    if not valid_audience:
        return None, "Select a valid target audience."

    course, year, section = audience
    if course is None:
        year = None
        section = None
    elif not valid_class(course, year, section):
        return None, "Select a valid class."

    return {
        "title": title,
        "description": description,
        "category": category,
        "event_date": event_date,
        "start_time": start_time,
        "end_time": end_time,
        "course": course,
        "year": year,
        "section": section
    }, None


@app.route("/calendar")
@login_required
def academic_calendar():

    today = current_time().date()
    view = request.args.get("view", "month").lower()
    if view not in {"month", "week", "upcoming"}:
        abort(400)

    query = academic_event_visibility_query(
        AcademicEvent.query,
        current_user
    )
    calendar_weeks = []
    events = []
    previous_url = None
    next_url = None
    month_value = today.month
    year_value = today.year
    month_label = ""
    week_label = ""
    start_date = today
    end_date = today

    if view == "upcoming":
        events = upcoming_academic_events(current_user, limit=100)
    else:
        if view == "week":
            week_value = request.args.get("week", today.isoformat())
            try:
                selected_date = date_type.fromisoformat(week_value)
            except ValueError:
                abort(400)
            start_date = selected_date - timedelta(
                days=selected_date.weekday()
            )
            end_date = start_date + timedelta(days=6)
            week_label = (
                f"{start_date.strftime('%d %b %Y')} – "
                f"{end_date.strftime('%d %b %Y')}"
            )
            previous_url = url_for(
                "academic_calendar",
                view="week",
                week=(start_date - timedelta(days=7)).isoformat()
            )
            next_url = url_for(
                "academic_calendar",
                view="week",
                week=(start_date + timedelta(days=7)).isoformat()
            )
            calendar_weeks = [[
                {
                    "date": start_date + timedelta(days=offset),
                    "in_month": True,
                    "events": []
                }
                for offset in range(7)
            ]]
            month_value = start_date.month
            year_value = start_date.year
        else:
            try:
                year_value = int(request.args.get("year", today.year))
                month_value = int(request.args.get("month", today.month))
            except (TypeError, ValueError):
                abort(400)
            if not 1900 <= year_value <= 2100 or not 1 <= month_value <= 12:
                abort(400)

            first_day = date_type(year_value, month_value, 1)
            month_label = first_day.strftime("%B %Y")
            month_calendar = calendar_module.Calendar(
                firstweekday=calendar_module.MONDAY
            ).monthdatescalendar(year_value, month_value)
            calendar_weeks = [[
                {
                    "date": day,
                    "in_month": day.month == month_value,
                    "events": []
                }
                for day in week
            ] for week in month_calendar]
            start_date = calendar_weeks[0][0]["date"]
            end_date = calendar_weeks[-1][-1]["date"]

            previous_year = year_value - (month_value == 1)
            previous_month = 12 if month_value == 1 else month_value - 1
            next_year = year_value + (month_value == 12)
            next_month = 1 if month_value == 12 else month_value + 1
            previous_url = url_for(
                "academic_calendar",
                view="month",
                year=previous_year,
                month=previous_month
            )
            next_url = url_for(
                "academic_calendar",
                view="month",
                year=next_year,
                month=next_month
            )

        events = query.filter(
            AcademicEvent.event_date >= start_date,
            AcademicEvent.event_date <= end_date
        ).order_by(
            AcademicEvent.event_date,
            AcademicEvent.start_time,
            AcademicEvent.id
        ).all()
        events_by_date = {}
        for event in events:
            events_by_date.setdefault(event.event_date, []).append(event)
        for week in calendar_weeks:
            for day in week:
                day["events"] = events_by_date.get(day["date"], [])

    month_url_date = (
        start_date if view == "week" else date_type(year_value, month_value, 1)
    )
    week_url_date = (
        start_date if view == "week" else date_type(year_value, month_value, 1)
    )

    return render_template(
        "academic_calendar.html",
        view=view,
        today=today,
        events=events,
        calendar_weeks=calendar_weeks,
        weekday_names=list(calendar_module.day_name),
        month_label=month_label,
        week_label=week_label,
        month_value=month_value,
        year_value=year_value,
        previous_url=previous_url,
        next_url=next_url,
        month_url=url_for(
            "academic_calendar",
            view="month",
            year=month_url_date.year,
            month=month_url_date.month
        ),
        week_url=url_for(
            "academic_calendar",
            view="week",
            week=week_url_date.isoformat()
        ),
        upcoming_url=url_for("academic_calendar", view="upcoming"),
        category_labels=ACADEMIC_EVENT_CATEGORIES,
        category_colors=ACADEMIC_EVENT_CATEGORY_COLORS,
        can_create_event=current_user.role in {"professor", "superadmin"}
    )


@app.route("/calendar/events/create", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def create_academic_event():

    class_options = get_professor_classes(current_user)

    if request.method == "POST":
        values, error = parse_academic_event_form(request.form)
        if error:
            flash(error, "danger")
            return render_template(
                "academic_event_form.html",
                class_options=class_options,
                form_values=request.form,
                category_labels=ACADEMIC_EVENT_CATEGORIES
            )

        if values["course"] is None:
            if current_user.role != "superadmin":
                abort(403)
        else:
            require_class_access(
                values["course"],
                values["year"],
                values["section"]
            )

        event = AcademicEvent(
            **values,
            created_by=current_user.id
        )
        db.session.add(event)
        db.session.flush()
        log_activity(f"Created academic event: {event.title}")
        db.session.commit()
        flash("Academic event created.", "success")
        return redirect(url_for("academic_event_detail", event_id=event.id))

    initial_date = request.args.get("date", "").strip()
    try:
        if initial_date:
            initial_date = date_type.fromisoformat(initial_date).isoformat()
    except ValueError:
        initial_date = ""

    return render_template(
        "academic_event_form.html",
        class_options=class_options,
        category_labels=ACADEMIC_EVENT_CATEGORIES,
        form_values={"event_date": initial_date} if initial_date else {}
    )


@app.route("/calendar/events/<int:event_id>")
@login_required
def academic_event_detail(event_id):

    event = academic_event_visibility_query(
        AcademicEvent.query,
        current_user
    ).filter(
        AcademicEvent.id == event_id
    ).first_or_404()

    return render_template(
        "academic_event_detail.html",
        event=event,
        category_label=ACADEMIC_EVENT_CATEGORIES.get(
            event.category,
            "Academic Event"
        ),
        category_colors=ACADEMIC_EVENT_CATEGORY_COLORS,
        can_manage=can_manage_academic_event(event)
    )


@app.route("/calendar/events/<int:event_id>/edit", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def edit_academic_event(event_id):

    event = db.get_or_404(AcademicEvent, event_id)
    if not can_manage_academic_event(event):
        abort(403)

    class_options = get_professor_classes(current_user)
    if request.method == "POST":
        values, error = parse_academic_event_form(request.form)
        if error:
            flash(error, "danger")
            return render_template(
                "academic_event_form.html",
                event=event,
                class_options=class_options,
                form_values=request.form,
                category_labels=ACADEMIC_EVENT_CATEGORIES
            )

        if values["course"] is None:
            if current_user.role != "superadmin":
                abort(403)
        else:
            require_class_access(
                values["course"],
                values["year"],
                values["section"]
            )

        for field, value in values.items():
            setattr(event, field, value)
        log_activity(f"Updated academic event: {event.title}")
        db.session.commit()
        flash("Academic event updated.", "success")
        return redirect(
            url_for("academic_event_detail", event_id=event.id)
        )

    return render_template(
        "academic_event_form.html",
        event=event,
        class_options=class_options,
        category_labels=ACADEMIC_EVENT_CATEGORIES
    )


@app.route("/calendar/events/<int:event_id>/delete", methods=["POST"])
@roles_required("professor", "superadmin")
def delete_academic_event(event_id):

    event = db.get_or_404(AcademicEvent, event_id)
    if not can_manage_academic_event(event):
        abort(403)

    title = event.title
    db.session.delete(event)
    log_activity(f"Deleted academic event: {title}")
    db.session.commit()
    flash("Academic event deleted.", "success")
    return redirect(url_for("academic_calendar"))


# ============================================================
# SUPER ADMIN ACTIVITY LOGS
# ============================================================

@app.route("/admin/logs")
@roles_required("superadmin")
def logs():

    login_events = LoginEvent.query.order_by(
        LoginEvent.created_at.desc()
    ).limit(250).all()

    activity = ActivityLog.query.order_by(
        ActivityLog.created_at.desc()
    ).limit(250).all()

    return render_template(
        "logs.html",
        login_events=login_events,
        activity=activity
    )


# ============================================================
# CHANGE OWN PASSWORD
# STUDENTS MUST CONTACT THEIR PROFESSOR
# ============================================================

@app.route("/profile/password", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def change_password():

    if request.method == "POST":

        old = request.form.get("old_password", "")
        new = request.form.get("new_password", "")

        if not check_password_hash(
            current_user.password_hash,
            old
        ):

            flash("Current password is incorrect.", "danger")

        elif len(new) < 8:

            flash(
                "New password must be at least 8 characters.",
                "danger"
            )

        else:

            current_user.password_hash = generate_password_hash(new)

            log_activity("Changed own password")

            db.session.commit()

            flash("Password changed successfully.", "success")

            return redirect(url_for("dashboard"))

    return render_template("change_password.html")


# ============================================================
# PROFESSOR SECURITY QUESTION SETUP
# ============================================================

@app.route("/professor/recovery", methods=["GET", "POST"])
@roles_required("professor", "superadmin")
def set_recovery():

    if request.method == "POST":

        question = request.form.get(
            "question",
            ""
        ).strip()

        answer = request.form.get(
            "answer",
            ""
        ).strip().lower()

        if not question or len(answer) < 2:

            flash(
                "Enter a recovery question and answer.",
                "danger"
            )

        else:

            current_user.recovery_question = question

            current_user.recovery_answer_hash = generate_password_hash(
                answer
            )

            db.session.commit()

            flash(
                "Recovery question saved.",
                "success"
            )

            return redirect(url_for("dashboard"))

    return render_template("recovery_setup.html")


# ============================================================
# PROFESSOR FORGOT PASSWORD
# ============================================================

@app.route("/forgot-professor-password", methods=["GET", "POST"])
def forgot_professor_password():

    if request.method == "POST":

        dno = request.form.get(
            "dno",
            ""
        ).strip()

        user = User.query.filter(
            User.dno == dno,
            User.role.in_(("professor", "superadmin"))
        ).first()

        if (
            not user
            or not user.recovery_question
            or not user.recovery_answer_hash
        ):

            flash(
                "Account not found or recovery is not configured. Contact the Super Administrator.",
                "danger"
            )

            return render_template("forgot_professor.html")

        answer = request.form.get(
            "answer",
            ""
        ).strip().lower()

        if check_password_hash(
            user.recovery_answer_hash,
            answer
        ):

            new_password = request.form.get(
                "new_password",
                ""
            )

            if len(new_password) < 8:

                flash(
                    "Password must be at least 8 characters.",
                    "danger"
                )

            else:

                user.password_hash = generate_password_hash(
                    new_password
                )

                db.session.add(
                    ActivityLog(
                        user_id=user.id,
                        action="Recovered professor password using security question"
                    )
                )

                db.session.add(
                    LoginEvent(
                        user_id=user.id,
                        login_name=user.dno,
                        event="password_recovery",
                        ip_address=request.remote_addr
                    )
                )

                db.session.commit()

                flash(
                    "Password reset. You can now log in.",
                    "success"
                )

                return redirect(url_for("login"))

        else:

            flash(
                "Recovery answer did not match.",
                "danger"
            )

    return render_template("forgot_professor.html")


# ============================================================
# ERROR HANDLERS
# ============================================================

@app.errorhandler(403)
def forbidden(_):

    return render_template(
        "error.html",
        code=403,
        message="You do not have permission to access this page."
    ), 403


@app.errorhandler(404)
def not_found(_):

    return render_template(
        "error.html",
        code=404,
        message="The requested page was not found."
    ), 404


@app.errorhandler(413)
def too_large(_):

    flash(
        "Upload is too large. Maximum file size is 16 MB.",
        "danger"
    )

    return redirect(
        request.referrer or url_for("dashboard")
    )


# ============================================================
# DATABASE INITIALIZATION
# ============================================================

def ensure_resource_description_column():

    resource_columns = {
        column["name"]
        for column in inspect(db.engine).get_columns("resource")
    }

    if "description" in resource_columns:
        return

    with db.engine.begin() as connection:
        connection.exec_driver_sql(
            "ALTER TABLE resource ADD COLUMN description TEXT"
        )


def ensure_user_email_columns():
    """Add email fields to existing databases without changing existing accounts."""
    columns = {column["name"] for column in inspect(db.engine).get_columns("user")}
    with db.engine.begin() as connection:
        if "email" not in columns:
            connection.exec_driver_sql('ALTER TABLE "user" ADD COLUMN email VARCHAR(254)')
        if "email_verified" not in columns:
            connection.exec_driver_sql(
                'ALTER TABLE "user" ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT FALSE'
            )
        connection.exec_driver_sql(
            'CREATE UNIQUE INDEX IF NOT EXISTS uq_user_email ON "user" (email)'
        )


@app.route("/initial-admin-setup", methods=["GET", "POST"])
def initial_admin_setup():
    """One-time, secret-key-protected first Super Administrator setup."""
    if User.query.filter_by(role="superadmin").first():
        abort(404)

    if request.method == "POST":
        supplied_token = request.form.get("setup_token", "")
        if not hmac.compare_digest(supplied_token, app.config["SECRET_KEY"]):
            abort(403)

        dno = request.form.get("dno", "").strip()
        name = request.form.get("name", "").strip()
        password = request.form.get("password", "")
        confirmation = request.form.get("confirmation", "")

        if not dno or not name:
            return render_template_string(SETUP_ADMIN_HTML, error="Enter the DNo. and full name."), 400
        if len(password) < 12:
            return render_template_string(SETUP_ADMIN_HTML, error="Password must be at least 12 characters."), 400
        if password != confirmation:
            return render_template_string(SETUP_ADMIN_HTML, error="The passwords do not match."), 400
        if User.query.filter_by(dno=dno).first():
            return render_template_string(SETUP_ADMIN_HTML, error="That DNo. is already in use."), 400

        try:
            # Serialize first-admin creation requests on PostgreSQL.
            if db.engine.dialect.name == "postgresql":
                db.session.execute(text("SELECT pg_advisory_xact_lock(8675309)"))
            if User.query.filter_by(role="superadmin").first():
                db.session.rollback()
                abort(404)
            if User.query.filter_by(dno=dno).first():
                db.session.rollback()
                return render_template_string(SETUP_ADMIN_HTML, error="That DNo. is already in use."), 400

            admin = User(
                dno=dno,
                name=name,
                password_hash=generate_password_hash(password),
                role="superadmin"
            )
            db.session.add(admin)
            db.session.commit()
        except Exception:
            db.session.rollback()
            app.logger.exception("Initial Super Administrator setup failed.")
            return render_template_string(SETUP_ADMIN_HTML, error="Setup failed. Please try again or contact the application administrator."), 500

        return render_template_string(SETUP_ADMIN_SUCCESS_HTML, dno=dno)

    return render_template_string(SETUP_ADMIN_HTML, error=None)


SETUP_ADMIN_HTML = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Initial Super Administrator Setup</title>
<style>
body{font-family:Arial,sans-serif;background:#f3f5f9;margin:0;min-height:100vh;display:grid;place-items:center;color:#172033}
main{background:white;width:min(92%,440px);padding:30px;border-radius:14px;box-shadow:0 8px 30px #17203318}
h1{font-size:23px;margin:0 0 8px}p{color:#647084;line-height:1.5}
label{display:block;font-weight:600;margin:16px 0 6px}
input{box-sizing:border-box;width:100%;padding:12px;border:1px solid #ccd3df;border-radius:7px;font-size:15px}
button{margin-top:22px;width:100%;padding:13px;background:#263f75;color:white;border:0;border-radius:7px;font-weight:700;font-size:15px;cursor:pointer}
.error{background:#fff0f0;color:#a21d27;padding:10px;border-radius:7px}
.note{font-size:13px}
</style></head>
<body><main>
<h1>Initial Super Administrator Setup</h1>
<p>Create the first administrator account for your department portal. This page becomes unavailable after the account is created.</p>
{% if error %}<div class="error">{{ error }}</div>{% endif %}
<form method="post">
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<label>Setup secret (your Render SECRET_KEY)</label><input type="password" name="setup_token" required autocomplete="off">
<label>Administrator DNo. / Username</label><input name="dno" required maxlength="40">
<label>Full name</label><input name="name" required maxlength="120">
<label>Password (minimum 12 characters)</label><input type="password" name="password" required minlength="12" autocomplete="new-password">
<label>Confirm password</label><input type="password" name="confirmation" required minlength="12" autocomplete="new-password">
<button type="submit">Create Super Administrator</button>
</form><p class="note">Keep your administrator username and password private.</p>
</main></body></html>
"""

SETUP_ADMIN_SUCCESS_HTML = """
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Administrator Created</title>
<style>body{font-family:Arial,sans-serif;background:#f3f5f9;min-height:100vh;display:grid;place-items:center;color:#172033}main{background:white;padding:32px;border-radius:14px;max-width:440px}a{color:#2456a6}</style></head>
<body><main><h1>Super Administrator created</h1><p>The first administrator account for <strong>{{ dno }}</strong> has been created successfully.</p><p>You can now <a href="{{ url_for('login') }}">go to the portal login page</a>.</p></main></body></html>
"""


@app.cli.command("init-db")
def init_db():
    """Create tables and apply the existing additive compatibility update."""
    db.create_all()
    ensure_resource_description_column()
    click.echo("Database schema initialized. No default administrator was created.")


@app.cli.command("bootstrap-admin")
def bootstrap_admin():
    """Interactively create the first HOD/Super Administrator."""
    db.create_all()
    ensure_resource_description_column()
    if User.query.filter_by(role="superadmin").count():
        click.echo("A Super Administrator already exists. Use HOD Handover to transfer the role.")
        return
    dno = click.prompt("Initial HOD DNo./username").strip()
    name = click.prompt("HOD full name").strip()
    if not dno or not name or User.query.filter_by(dno=dno).first():
        raise click.ClickException("Name and a unique DNo./username are required.")
    password = click.prompt("Set password (minimum 12 characters)", hide_input=True, confirmation_prompt=True)
    if len(password) < 12:
        raise click.ClickException("Use at least 12 characters for the initial administrator password.")
    db.session.add(User(dno=dno, name=name, password_hash=generate_password_hash(password), role="superadmin"))
    db.session.commit()
    click.echo(f"Initial Super Administrator created for {dno}. Store the credentials securely.")


@app.cli.command("reset-admin-password")
@click.option("--dno", prompt="Super Administrator DNo./username")
def reset_admin_password(dno):
    """Emergency password reset for the HOD, available only to the server operator."""
    admin = User.query.filter_by(dno=dno.strip(), role="superadmin", is_active_account=True).first()
    if not admin:
        raise click.ClickException("No active Super Administrator account was found for that DNo.")
    password = click.prompt("New password (minimum 12 characters)", hide_input=True, confirmation_prompt=True)
    if len(password) < 12:
        raise click.ClickException("Use at least 12 characters.")
    admin.password_hash = generate_password_hash(password)
    db.session.add(ActivityLog(user_id=admin.id, action="Super Administrator password reset by server operator CLI"))
    db.session.commit()
    click.echo(f"Password reset for {admin.dno}. Keep the new credential secure.")


@app.cli.command("backup-db")
def backup_db():
    """Create a timestamped SQLite backup; use pg_dump for PostgreSQL."""
    import shutil
    from datetime import datetime as dt
    if not db.engine.url.drivername.startswith("sqlite"):
        raise click.ClickException("SQLite backup only. Use pg_dump for PostgreSQL deployments.")
    db_path = db.engine.url.database
    if not db_path or db_path == ":memory:":
        raise click.ClickException("No file-backed SQLite database is configured.")
    if not os.path.isabs(db_path):
        db_path = os.path.join(app.instance_path, db_path)
    if not os.path.exists(db_path):
        raise click.ClickException("Database file does not exist yet.")
    os.makedirs("backups", exist_ok=True)
    target = os.path.join("backups", f"department_portal_{dt.now().strftime('%Y%m%d_%H%M%S')}.db")
    shutil.copy2(db_path, target)
    click.echo(f"Backup created: {target}")


# ============================================================
# RUN APPLICATION
# ============================================================

if __name__ == "__main__":
    app.run(
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "5000")),
        debug=os.getenv("FLASK_DEBUG", "0") == "1"
    )
