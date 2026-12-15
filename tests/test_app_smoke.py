"""Fast, database-independent smoke tests for the Flask portal."""
import unittest

from app import app


class PortalApplicationSmokeTests(unittest.TestCase):
    def test_application_imports_and_registers_core_routes(self):
        endpoints = {rule.endpoint for rule in app.url_map.iter_rules()}
        expected = {
            "index",
            "login",
            "logout",
            "dashboard",
            "tests",
            "results",
            "examination_analytics",
            "academic_calendar",
            "manage_users",
            "bulk_add_students",
            "change_password",
            "assignments",
            "create_assignment",
            "submit_assignment",
            "view_submissions",
            "grade_submission",
        }
        self.assertTrue(expected.issubset(endpoints), expected - endpoints)

    def test_csrf_protection_is_registered(self):
        self.assertIn("csrf", app.extensions)

    def test_all_templates_can_be_loaded(self):
        from pathlib import Path

        with app.app_context():
            for template in Path("templates").glob("*.html"):
                with self.subTest(template=template.name):
                    app.jinja_env.get_template(template.name)

    def test_production_cookie_defaults_are_secure(self):
        # Production mode is selected from the environment before app creation.
        # This assertion protects the baseline configuration from accidental
        # weakening; production deployment must still set APP_ENV=production.
        self.assertTrue(app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(app.config["SESSION_COOKIE_SAMESITE"], "Lax")


if __name__ == "__main__":
    unittest.main()
