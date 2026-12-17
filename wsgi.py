"""WSGI entry point for production servers such as Gunicorn and Waitress."""
from app import app, db, ensure_resource_description_column, ensure_user_email_columns

# Render does not provide an interactive shell on the free web service.
# Create missing tables and apply the existing additive compatibility update
# when the production process starts. create_all() leaves existing tables intact.
with app.app_context():
    db.create_all()
    ensure_resource_description_column()
    ensure_user_email_columns()

__all__ = ["app"]
