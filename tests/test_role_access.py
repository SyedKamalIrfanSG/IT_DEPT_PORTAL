"""Integration checks for role and class authorization boundaries."""
import unittest

from werkzeug.security import generate_password_hash

from app import app, db, User, ProfessorClass, Test, Attempt, Assignment, Submission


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


    def test_analytics_test_filter_limits_results_to_selected_test(self):
        with app.app_context():
            professor = User.query.filter_by(dno="CI-PROF").first()
            student = User.query.filter_by(dno="CI-STUDENT").first()
            first = Test(
                title="Analytics Test One", subject="Programming",
                course="BCA", year="First Year", section="A",
                total_marks=10, published=True, release_results=True,
                created_by=professor.id,
            )
            second = Test(
                title="Analytics Test Two", subject="Database",
                course="BCA", year="First Year", section="A",
                total_marks=10, published=True, release_results=True,
                created_by=professor.id,
            )
            db.session.add_all([first, second])
            db.session.flush()
            db.session.add_all([
                Attempt(test_id=first.id, student_id=student.id, score=8,
                        max_score=10, status="submitted"),
                Attempt(test_id=second.id, student_id=student.id, score=5,
                        max_score=10, status="submitted"),
            ])
            db.session.commit()
            selected_id = first.id
        self.login("CI-PROF", "ProfessorPass123")
        response = self.client.get(f"/analytics?test_id={selected_id}")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"80.0%", response.data)
        self.assertNotIn(b"50.0%", response.data)

    def test_professor_analytics_cannot_select_another_professors_test(self):
        with app.app_context():
            other = User(
                dno="CI-OTHER", name="Other Professor",
                password_hash=generate_password_hash("OtherPass123"),
                role="professor",
            )
            db.session.add(other)
            db.session.flush()
            test = Test(
                title="Private Other Test", subject="Security",
                course="BCA", year="First Year", section="A",
                total_marks=10, published=True, release_results=True,
                created_by=other.id,
            )
            db.session.add(test)
            db.session.commit()
            other_test_id = test.id
        self.login("CI-PROF", "ProfessorPass123")
        response = self.client.get(f"/analytics?test_id={other_test_id}")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"Private Other Test", response.data)
        self.assertIn(b"selected test is not available", response.data.lower())

    def test_assignment_submission_and_grading_are_class_scoped(self):
        with app.app_context():
            professor = User.query.filter_by(dno="CI-PROF").first()
            assignment = Assignment(
                title="Phase 2 Assignment", description="Workflow test",
                subject="Programming", course="BCA", year="First Year",
                section="A", created_by=professor.id,
            )
            db.session.add(assignment)
            db.session.flush()
            student = User.query.filter_by(dno="CI-STUDENT").first()
            submission = Submission(
                assignment_id=assignment.id, student_id=student.id,
                filename="ci-submission.txt", original_name="submission.txt",
            )
            db.session.add(submission)
            db.session.commit()
            assignment_id, submission_id = assignment.id, submission.id
        self.login("CI-PROF", "ProfessorPass123")
        response = self.client.get(f"/assignments/{assignment_id}/submissions")
        self.assertEqual(response.status_code, 200)
        response = self.client.post(
            f"/submissions/{submission_id}/grade",
            data={"marks": "9.5", "feedback": "Good work"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        with app.app_context():
            saved = db.session.get(Submission, submission_id)
            self.assertEqual(saved.marks, 9.5)
            self.assertEqual(saved.feedback, "Good work")

    def test_professor_cannot_grade_submission_outside_assigned_class(self):
        with app.app_context():
            student = User(
                dno="CI-STUDENT-B", name="Other Class Student",
                password_hash=generate_password_hash("StudentPass456"),
                role="student", course="BCA", year="First Year", section="B",
            )
            professor = User.query.filter_by(dno="CI-PROF").first()
            db.session.add(student)
            db.session.flush()
            assignment = Assignment(
                title="Other Section Work", subject="Programming",
                course="BCA", year="First Year", section="B",
                created_by=professor.id,
            )
            db.session.add(assignment)
            db.session.flush()
            submission = Submission(
                assignment_id=assignment.id, student_id=student.id,
                filename="ci-other.txt", original_name="other.txt",
            )
            db.session.add(submission)
            db.session.commit()
            submission_id = submission.id
        self.login("CI-PROF", "ProfessorPass123")
        response = self.client.post(
            f"/submissions/{submission_id}/grade",
            data={"marks": "10", "feedback": "Unauthorized"},
        )
        self.assertEqual(response.status_code, 403)

    def test_professor_can_view_students_in_assigned_class(self):
        self.login("CI-PROF", "ProfessorPass123")
        response = self.client.get(
            "/admin/users?role=student&course=BCA&year=First%20Year&section=A"
        )
        self.assertEqual(response.status_code, 200)


    def test_login_dno_is_case_insensitive_and_authenticated_pages_are_not_cached(self):
        response = self.client.post(
            "/login",
            data={"dno": "ci-student", "password": "StudentPass123"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        dashboard = self.client.get("/dashboard")
        self.assertEqual(dashboard.status_code, 200)
        self.assertEqual(dashboard.headers.get("Cache-Control"), "no-store")
        self.assertEqual(dashboard.headers.get("Pragma"), "no-cache")


if __name__ == "__main__":
    unittest.main()
