"""Optional Supabase Storage and Brevo transactional email clients.

The portal keeps its own Flask authentication and PostgreSQL schema. Supabase
Storage is used only for private uploaded files; Brevo is used only to send
transactional messages. Credentials must be supplied through environment
variables and must never be committed to source control.
"""
import json
import os
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


class IntegrationError(RuntimeError):
    """Raised when a configured external integration cannot complete."""


def _request(url, method="GET", headers=None, body=None, timeout=25):
    request = Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.read()
            return response.status, raw
    except (HTTPError, URLError, TimeoutError) as exc:
        detail = ""
        if isinstance(exc, HTTPError):
            try:
                detail = exc.read(1024).decode("utf-8", errors="replace")
            except Exception:
                pass
        raise IntegrationError(f"External service request failed: {detail or type(exc).__name__}") from exc


class SupabaseStorage:
    def __init__(self):
        self.url = os.getenv("SUPABASE_URL", "").rstrip("/")
        self.key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "")
        self.bucket = os.getenv("SUPABASE_STORAGE_BUCKET", "portal-uploads")
        self.ttl = max(60, min(int(os.getenv("SUPABASE_STORAGE_SIGNED_URL_TTL", "300")), 3600))

    @property
    def configured(self):
        return bool(self.url and self.key and self.bucket)

    def _headers(self, content_type=None):
        if not self.configured:
            raise IntegrationError("Supabase Storage is not configured.")
        headers = {
            "apikey": self.key,
            "Authorization": f"Bearer {self.key}",
        }
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def upload(self, object_path, content, content_type):
        path = quote(object_path, safe="/")
        url = f"{self.url}/storage/v1/object/{quote(self.bucket, safe='')}/{path}"
        headers = self._headers(content_type)
        headers["x-upsert"] = "false"
        _request(url, "POST", headers, content)

    def delete(self, object_path):
        url = f"{self.url}/storage/v1/object/{quote(self.bucket, safe='')}"
        body = json.dumps({"prefixes": [object_path]}).encode("utf-8")
        headers = self._headers("application/json")
        _request(url, "DELETE", headers, body)

    def create_signed_url(self, object_path):
        path = quote(object_path, safe="/")
        url = f"{self.url}/storage/v1/object/sign/{quote(self.bucket, safe='')}/{path}"
        body = json.dumps({"expiresIn": self.ttl}).encode("utf-8")
        _, raw = _request(url, "POST", self._headers("application/json"), body)
        try:
            payload = json.loads(raw.decode("utf-8"))
            signed = payload.get("signedURL") or payload.get("signedUrl")
            if not signed:
                raise ValueError("No signed URL returned")

            # Supabase Storage may return a path relative to its API root
            # ("/object/sign/..."), rather than the project root. Include
            # "/storage/v1" when converting that path into a browser URL.
            if signed.startswith(("https://", "http://")):
                return signed
            if signed.startswith("/storage/v1/"):
                return f"{self.url}{signed}"
            if signed.startswith("/object/"):
                return f"{self.url}/storage/v1{signed}"
            if signed.startswith("object/"):
                return f"{self.url}/storage/v1/{signed}"
            raise ValueError("Unexpected signed URL format")
        except (ValueError, AttributeError) as exc:
            raise IntegrationError("Supabase Storage returned an invalid signed URL.") from exc


class BrevoMailer:
    def __init__(self):
        self.api_key = os.getenv("BREVO_API_KEY", "")
        self.sender_email = os.getenv("BREVO_SENDER_EMAIL", "")
        self.sender_name = os.getenv("BREVO_SENDER_NAME", "IT Department Academic Portal")

    @property
    def configured(self):
        return bool(self.api_key and self.sender_email)

    def send_email(self, recipient_email, recipient_name, subject, html_content, text_content=None):
        if not self.configured:
            raise IntegrationError("Brevo email is not configured.")
        payload = {
            "sender": {"name": self.sender_name, "email": self.sender_email},
            "to": [{"email": recipient_email, "name": recipient_name or recipient_email}],
            "subject": subject,
            "htmlContent": html_content,
        }
        if text_content:
            payload["textContent"] = text_content
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "api-key": self.api_key,
            "accept": "application/json",
            "content-type": "application/json",
        }
        _, raw = _request("https://api.brevo.com/v3/smtp/email", "POST", headers, body)
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            return {}


supabase_storage = SupabaseStorage()
brevo_mailer = BrevoMailer()
