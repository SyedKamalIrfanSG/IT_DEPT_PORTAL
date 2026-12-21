"""Tests for optional third-party integration clients."""
import json
import os
import unittest
from unittest.mock import patch, Mock

from integrations import BrevoMailer, SupabaseStorage, IntegrationError


class IntegrationClientTests(unittest.TestCase):
    @patch.dict(os.environ, {
        "SUPABASE_URL": "https://example.supabase.co",
        "SUPABASE_SERVICE_ROLE_KEY": "test-key",
        "SUPABASE_STORAGE_BUCKET": "portal-uploads",
    }, clear=True)
    @patch("integrations._request")
    def test_storage_upload_uses_private_storage_api(self, request_mock):
        storage = SupabaseStorage()
        storage.upload("folder/file.pdf", b"pdf", "application/pdf")
        args = request_mock.call_args.args
        self.assertEqual(args[0], "https://example.supabase.co/storage/v1/object/portal-uploads/folder/file.pdf")
        self.assertEqual(args[1], "POST")
        self.assertEqual(args[3], b"pdf")

    @patch.dict(os.environ, {
        "SUPABASE_URL": "https://example.supabase.co",
        "SUPABASE_SERVICE_ROLE_KEY": "test-key",
    }, clear=True)
    @patch("integrations._request", return_value=(200, b'{"signedURL":"/storage/v1/object/sign/portal-uploads/a.pdf?token=x"}'))
    def test_signed_url_is_absolute(self, request_mock):
        storage = SupabaseStorage()
        self.assertEqual(
            storage.create_signed_url("a.pdf"),
            "https://example.supabase.co/storage/v1/object/sign/portal-uploads/a.pdf?token=x"
        )

    @patch.dict(os.environ, {
        "BREVO_API_KEY": "test-key",
        "BREVO_SENDER_EMAIL": "portal@example.com",
    }, clear=True)
    @patch("integrations._request", return_value=(201, b'{"messageId":"abc"}'))
    def test_brevo_sends_transactional_email(self, request_mock):
        mailer = BrevoMailer()
        result = mailer.send_email("student@example.com", "Student", "Welcome", "<p>Activate</p>")
        self.assertEqual(result["messageId"], "abc")
        payload = json.loads(request_mock.call_args.args[3].decode("utf-8"))
        self.assertEqual(payload["to"][0]["email"], "student@example.com")

    @patch.dict(os.environ, {}, clear=True)
    def test_missing_storage_credentials_fail_closed(self):
        with self.assertRaises(IntegrationError):
            SupabaseStorage().upload("x", b"x", "application/octet-stream")


if __name__ == "__main__":
    unittest.main()
