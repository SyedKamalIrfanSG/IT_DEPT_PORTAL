"""Integration checks for role and class authorization boundaries."""
import unittest

from werkzeug.security import generate_password_hash

from app import app, db, User, ProfessorClass


class RoleAccessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.config.update(
            TESTING=True,
            WTF_CSRF_ENABLED=False,
            SQLALCHEMY_DATABASE_URI="sqlite://",
        )
        with app.app_context():
            db.create_all()
            admin = User(
                dno="CI-ADMIN", name="CI Administrator",
                password_hash=generate_password_hash("AdminPass123"),
                role="superadmin",
            )
            professor = User(
                dno="CI-PROF", name="CI Professor",
                password_hash=generate_password_hash("ProfessorPass123"),
                role="professor",
            )
            student = User(
                dno="CI-STUDENT", name="CI Student",
                password_hash=generate_password_hash("StudentPass123"),
                role="student", course="BCA", year="First Year", section="A",
            )
            db.session.add_all([admin, professor, student])
            db.session.flush()
            db.session.add(ProfessorClass(
                professor_id=professor.id,
                course="BCA", year="First Year", section="A",
            ))
            db.session.commit()

    @classmethod
    def tearDownClass(cls):
        with app.app_context():
            db.session.remove()
            db.drop_all()
            db.engine.dispose()

    def setUp(self):
        self.client = app.test_client()

    def login(self, dno, password):
        return self.client.post(
            "/login",
            data={"dno": dno, "password": password},
            follow_redirects=True,
        )

    def test_student_cannot_open_password_change(self):
        self.login("CI-STUDENT", "StudentPass123")
        response = self.client.get("/profile/password")
        self.assertEqual(response.status_code, 403)

    def test_professor_cannot_manage_professor_accounts(self):
        self.login("CI-PROF", "ProfessorPass123")
        response = self.client.get("/admin/users?role=professor")
        self.assertEqual(response.status_code, 403)

    def test_professor_cannot_view_students_outside_assigned_class(self):
        self.login("CI-PROF", "ProfessorPass123")
        response = self.client.get(
            "/admin/users?role=student&course=BCA&year=First%20Year&section=B"
        )
        self.assertEqual(response.status_code, 403)

    def test_dashboard_is_available_to_all_three_roles(self):
        for dno, password in [
            ("CI-ADMIN", "AdminPass123"),
            ("CI-PROF", "ProfessorPass123"),
            ("CI-STUDENT", "StudentPass123"),
        ]:
            with self.subTest(role=dno):
                self.client = app.test_client()
                self.login(dno, password)
                response = self.client.get("/dashboard")
                self.assertEqual(response.status_code, 200)

    def test_student_can_view_calendar_but_cannot_create_events(self):
        self.login("CI-STUDENT", "StudentPass123")
        calendar_response = self.client.get("/calendar")
        create_response = self.client.get("/calendar/events/create")
        self.assertEqual(calendar_response.status_code, 200)
        self.assertEqual(create_response.status_code, 403)

    def test_analytics_page_is_available_to_each_role(self):
        for dno, password in [
            ("CI-ADMIN", "AdminPass123"),
            ("CI-PROF", "ProfessorPass123"),
            ("CI-STUDENT", "StudentPass123"),
        ]:
            with self.subTest(role=dno):
                self.client = app.test_client()
                self.login(dno, password)
                response = self.client.get("/analytics")
                self.assertEqual(response.status_code, 200)

    def test_calendar_supports_week_and_upcoming_views(self):
        self.login("CI-STUDENT", "StudentPass123")
        for url in ("/calendar?view=week&week=2026-12-14", "/calendar?view=upcoming"):
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertEqual(response.status_code, 200)

    def test_professor_event_form_prefills_selected_calendar_date(self):
        self.login("CI-PROF", "ProfessorPass123")
        response = self.client.get("/calendar/events/create?date=2026-12-20")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'value="2026-12-20"', response.data)

    def test_professor_can_view_students_in_assigned_class(self):
        self.login("CI-PROF", "ProfessorPass123")
        response = self.client.get(
            "/admin/users?role=student&course=BCA&year=First%20Year&section=A"
        )
        self.assertEqual(response.status_code, 200)


if __name__ == "__main__":
    unittest.main()
