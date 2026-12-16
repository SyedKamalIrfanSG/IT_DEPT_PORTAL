"""Fast, database-independent smoke tests for the Flask portal."""
import re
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
            "health",
            "activate_account",
            "resend_student_activation",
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

    def test_profile_theme_and_calendar_controls_are_present(self):
        from pathlib import Path

        base = Path("templates/base.html").read_text(encoding="utf-8")
        calendar = Path("templates/academic_calendar.html").read_text(encoding="utf-8")
        self.assertIn('id="themeToggle"', base)
        self.assertIn('id="profileMenu"', base)
        self.assertIn("{{ current_user.name }}", base)
        self.assertIn("{{ current_user.role|title }}", base)
        self.assertIn("{{ current_user.dno }}", base)
        self.assertIn("change_password", base)
        self.assertIn("url_for('logout')", base)
        self.assertIn('localStorage.setItem("it-portal-theme"', base)
        self.assertIn("portal-theme-change", base)
        self.assertIn("calendar-summary-card", calendar)
        self.assertIn("calendar-view-switch", calendar)
        self.assertIn("Month", calendar)
        self.assertIn("Week", calendar)
        self.assertIn("Upcoming", calendar)
        self.assertIn("create_academic_event", calendar)
        css = Path("static/css/style.css").read_text(encoding="utf-8")
        self.assertRegex(css, r"@media\s*\(max-width:")
        self.assertIn("body.dark-mode", css)
        self.assertIn("day.events[:3]", calendar)
        self.assertIn("calendar-more-events", calendar)

    def test_every_analytics_chart_has_a_registered_dataset(self):
        from pathlib import Path

        template = Path("templates/examination_analytics.html").read_text(encoding="utf-8")
        canvas_ids = set(re.findall(r'<canvas[^>]*id="([^"]+)"', template))
        chart_ids = set(re.findall(r"id:\s*'([^']+)',\s*key:", template))
        self.assertEqual(canvas_ids, chart_ids)
        self.assertNotIn("question-results-scroll", template)
        self.assertNotIn("Question-wise accuracy", template)
        self.assertIn("portal-theme-change", template)
        self.assertIn("applyChartTheme", template)
        self.assertEqual(template.count("const charts = [];"), 1)
        self.assertIn("new Chart(canvas", template)
        self.assertIn("chart.umd.min.js", template)
        self.assertIn('name="test_id"', template)
        self.assertIn("professor-class-distribution", template)
        self.assertIn("admin-class-distribution", template)
        self.assertIn("monthly_class_trend", Path("app.py").read_text(encoding="utf-8"))


    def test_health_endpoint_checks_database_without_exposing_configuration(self):
        response = app.test_client().get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {
            "status": "ok", "database": "connected"
        })

    def test_production_readiness_checker_covers_critical_host_configuration(self):
        from pathlib import Path

        checker = Path("deployment_check.py").read_text(encoding="utf-8")
        for required in (
            'APP_ENV == "production"',
            'db.engine.dialect.name == "postgresql"',
            'SESSION_COOKIE_SECURE',
            "REQUIRED_TABLES",
            "Persistent upload directory",
            'role="superadmin"',
        ):
            with self.subTest(required=required):
                self.assertIn(required, checker)

    def test_production_cookie_defaults_are_secure(self):
        # Production mode is selected from the environment before app creation.
        # This assertion protects the baseline configuration from accidental
        # weakening; production deployment must still set APP_ENV=production.
        self.assertTrue(app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(app.config["SESSION_COOKIE_SAMESITE"], "Lax")


    def test_security_headers_and_session_protection_are_enabled(self):
        response = app.test_client().get("/")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("X-Frame-Options"), "SAMEORIGIN")
        self.assertEqual(response.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")
        self.assertIn("camera=()", response.headers.get("Permissions-Policy", ""))
        from app import login_manager
        self.assertEqual(login_manager.session_protection, "strong")


if __name__ == "__main__":
    unittest.main()
