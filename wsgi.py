"""WSGI entry point for production servers such as Gunicorn and Waitress."""
from app import app

__all__ = ["app"]
