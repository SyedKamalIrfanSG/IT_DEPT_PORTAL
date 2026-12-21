"""Phase 4 academic-workflow and Phase 5 security regression coverage."""
import io
import os
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

from werkzeug.security import generate_password_hash, check_password_hash
from datetime import timedelta

from app import (
    app, db, User, ProfessorClass, Resource, Assignment, Submission,
    Announcement, AcademicEvent, LoginEvent, Test, Question, Attempt, StudentAnswer,
    AccountActivation, issue_account_activation, current_time
)


class PhaseFourFiveRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upload_dir = tempfile.mkdtemp(prefix="portal-phase45-")
        app.config.update(
            TESTING=True,
            WTF_CSRF_ENABLED=False,
            SQLALCHEMY_DATABASE_URI="sqlite://",
            UPLOAD_FOLDER=cls.upload_dir,
            MAX_CONTENT_LENGTH=1024 * 1024,
        )
        with app.app_context():
            db.create_all()
            admin = User(
                dno="P45-ADMIN", name="Phase 4/5 Admin",
                password_hash=generate_password_hash("AdminPassword123"),
                role="superadmin",
            )
            professor_a = User(
                dno="P45-PROFA", name="Professor A",
                password_hash=generate_password_hash("ProfessorPassword123"),
                role="professor",
            )
            professor_b = User(
                dno="P45-PROFB", name="Professor B",
                password_hash=generate_password_hash("ProfessorPassword123"),
                role="professor",
            )
            student_a = User(
                dno="P45-STUA", name="Student A",
                password_hash=generate_password_hash("StudentPassword123"),
                role="student", course="BCA", year="First Year", section="A",
            )
            student_b = User(
                dno="P45-STUB", name="Student B",
                password_hash=generate_password_hash("StudentPassword123"),
                role="student", course="BCA", year="First Year", section="B",
            )
            db.session.add_all([admin, professor_a, professor_b, student_a, student_b])
            db.session.flush()
            db.session.add_all([
                ProfessorClass(professor_id=professor_a.id, course="BCA",
                               year="First Year", section="A"),
                ProfessorClass(professor_id=professor_b.id, course="BCA",
                               year="First Year", section="B"),
            ])
            db.session.commit()
            cls.professor_a_id = professor_a.id
            cls.student_a_id = student_a.id

    @classmethod
    def tearDownClass(cls):
        with app.app_context():
            db.session.remove()
            db.drop_all()
            db.engine.dispose()
        for root, dirs, files in os.walk(cls.upload_dir, topdown=False):
            for filename in files:
                os.remove(os.path.join(root, filename))
            for dirname in dirs:
                os.rmdir(os.path.join(root, dirname))
        os.rmdir(cls.upload_dir)

    def setUp(self):
        self.client = app.test_client()
        # Each test starts with independent throttle and credential state.
        with app.app_context():
            LoginEvent.query.delete()
            professor = db.session.get(User, self.professor_a_id)
            professor.password_hash = generate_password_hash("ProfessorPassword123")
            professor.recovery_question = None
            professor.recovery_answer_hash = None
            db.session.commit()

    def login(self, dno, password):
        return self.client.post(
            "/login", data={"dno": dno, "password": password},
            follow_redirects=True,
        )

    def test_bulk_student_registration_reviews_then_creates_only_selected_record(self):
        self.login("P45-PROFA", "ProfessorPassword123")
        roster = (
            "DNo,Name,Email,Course,Year,Section\n"
            "P45-NEW01,Imported Student,imported.student@example.com,BCA,First Year,A\n"
        )
        response = self.client.post(
            "/admin/users/bulk",
            data={"document": (io.BytesIO(roster.encode()), "roster.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 302)
        token = parse_qs(urlparse(response.location).query)["token"][0]
        review = self.client.get(f"/admin/users/bulk?token={token}")
        self.assertEqual(review.status_code, 200)

        from integrations import brevo_mailer
        brevo_mailer.api_key = "test-key"
        brevo_mailer.sender_email = "no-reply@example.com"
        with patch("app.send_account_activation") as send_mock:
            confirm = self.client.post(
                "/admin/users/bulk",
                data={
                    "action": "confirm", "token": token, "selected_row": "0",
                    "dno_0": "P45-NEW01", "name_0": "Imported Student",
                    "email_0": "imported.student@example.com",
                    "course_0": "BCA", "year_0": "First Year", "section_0": "A",
                },
            )
        self.assertEqual(confirm.status_code, 302)
        send_mock.assert_called_once()
        with app.app_context():
            imported = User.query.filter_by(dno="P45-NEW01").one()
            self.assertEqual(imported.role, "student")
            self.assertEqual(imported.email, "imported.student@example.com")
            self.assertFalse(imported.email_verified)

    def test_document_quiz_staging_is_private_to_the_uploader(self):
        self.login("P45-PROFA", "ProfessorPassword123")
        source = (
            "An operating system manages computer hardware and software resources. "
            "A process is a program in execution. Memory management allocates and "
            "deallocates main memory. File systems organize data into files and folders. "
            "A kernel is the core component of an operating system."
        )
        response = self.client.post(
            "/tests/ai-generator",
            data={"document": (io.BytesIO(source.encode()), "study-notes.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 302)
        token = urlparse(response.location).path.rsplit("/", 1)[-1]
        self.assertEqual(self.client.get(f"/tests/ai-generator/{token}").status_code, 200)
        self.client.post("/logout")
        self.login("P45-PROFB", "ProfessorPassword123")
        self.assertEqual(self.client.get(f"/tests/ai-generator/{token}").status_code, 403)

    def test_resource_upload_is_visible_only_to_its_assigned_class(self):
        self.login("P45-PROFA", "ProfessorPassword123")
        response = self.client.post(
            "/resources/upload",
            data={
                "title": "Class A Notes", "category": "note",
                "subject": "Programming", "course": "BCA",
                "year": "First Year", "section": "A",
                "file": (io.BytesIO(b"sample class notes"), "notes.txt"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        with app.app_context():
            resource = Resource.query.filter_by(title="Class A Notes").one()
            stored_name = resource.filename
        self.client.post("/logout")
        self.login("P45-STUA", "StudentPassword123")
        self.assertEqual(self.client.get("/resources?category=note").status_code, 200)
        self.assertIn(b"Class A Notes", self.client.get("/resources?category=note").data)
        allowed_download = self.client.get(f"/uploads/{stored_name}")
        self.assertEqual(allowed_download.status_code, 200)
        self.assertEqual(allowed_download.data, b"sample class notes")
        self.client.post("/logout")
        self.login("P45-STUB", "StudentPassword123")
        self.assertNotIn(b"Class A Notes", self.client.get("/resources?category=note").data)
        self.assertEqual(self.client.get(f"/uploads/{stored_name}").status_code, 403)

    def test_assignment_submission_and_professor_grading_complete_the_workflow(self):
        with app.app_context():
            assignment = Assignment(
                title="Phase 4 Coursework", description="Submit a text file",
                subject="Programming", course="BCA", year="First Year",
                section="A", created_by=self.professor_a_id,
            )
            db.session.add(assignment)
            db.session.commit()
            assignment_id = assignment.id
        self.login("P45-STUA", "StudentPassword123")
        response = self.client.post(
            f"/assignments/{assignment_id}/submit",
            data={"file": (io.BytesIO(b"my assignment"), "answer.txt")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        with app.app_context():
            submission = Submission.query.filter_by(assignment_id=assignment_id).one()
            submission_id = submission.id
        self.client.post("/logout")
        self.login("P45-PROFA", "ProfessorPassword123")
        response = self.client.post(
            f"/submissions/{submission_id}/grade",
            data={"marks": "8.5", "feedback": "Good work"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        with app.app_context():
            saved = db.session.get(Submission, submission_id)
            self.assertEqual(saved.marks, 8.5)
            self.assertEqual(saved.feedback, "Good work")

    def test_announcement_visibility_and_department_wide_restriction(self):
        self.login("P45-PROFA", "ProfessorPassword123")
        response = self.client.post(
            "/announcements/create",
            data={"title": "Class A Notice", "body": "Bring your notes.",
                  "audience": "BCA|First Year|A"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        forbidden = self.client.post(
            "/announcements/create",
            data={"title": "Department Notice", "body": "All students.",
                  "audience": "department"},
        )
        self.assertEqual(forbidden.status_code, 403)
        self.client.post("/logout")
        self.login("P45-STUA", "StudentPassword123")
        self.assertIn(b"Class A Notice", self.client.get("/announcements").data)
        self.client.post("/logout")
        self.login("P45-STUB", "StudentPassword123")
        self.assertNotIn(b"Class A Notice", self.client.get("/announcements").data)

    def test_calendar_event_creation_and_class_visibility(self):
        self.login("P45-PROFA", "ProfessorPassword123")
        response = self.client.post(
            "/calendar/events/create",
            data={"title": "Class A Seminar", "description": "Department seminar",
                  "category": "seminar", "event_date": "2027-01-20",
                  "audience": "BCA|First Year|A"},
        )
        self.assertEqual(response.status_code, 302)
        with app.app_context():
            event = AcademicEvent.query.filter_by(title="Class A Seminar").one()
            event_id = event.id
        self.client.post("/logout")
        self.login("P45-STUA", "StudentPassword123")
        self.assertEqual(self.client.get(f"/calendar/events/{event_id}").status_code, 200)
        self.client.post("/logout")
        self.login("P45-STUB", "StudentPassword123")
        self.assertEqual(self.client.get(f"/calendar/events/{event_id}").status_code, 404)

    def test_professor_recovery_question_resets_password(self):
        with app.app_context():
            professor = db.session.get(User, self.professor_a_id)
            professor.recovery_question = "Favourite colour?"
            professor.recovery_answer_hash = generate_password_hash("blue")
            db.session.commit()
        response = self.client.post(
            "/forgot-professor-password",
            data={"dno": "P45-PROFA", "answer": "BLUE",
                  "new_password": "RecoveredPassword123"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Password reset", response.data)
        login_response = self.login("P45-PROFA", "RecoveredPassword123")
        self.assertIn(b"Dashboard", login_response.data)

    def test_upload_rejects_disallowed_extension_without_creating_record(self):
        self.login("P45-PROFA", "ProfessorPassword123")
        response = self.client.post(
            "/resources/upload",
            data={"title": "Bad upload", "category": "note",
                  "course": "BCA", "year": "First Year", "section": "A",
                  "file": (io.BytesIO(b"not executable"), "payload.exe")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"File type not allowed", response.data)
        with app.app_context():
            self.assertIsNone(Resource.query.filter_by(title="Bad upload").first())

    def test_eight_failed_logins_trigger_account_throttle(self):
        for _ in range(8):
            response = self.client.post(
                "/login", data={"dno": "P45-STUA", "password": "incorrect"}
            )
            self.assertIn(response.status_code, (200, 302))
        blocked = self.client.post(
            "/login", data={"dno": "P45-STUA", "password": "StudentPassword123"}
        )
        self.assertEqual(blocked.status_code, 429)
        with app.app_context():
            self.assertGreaterEqual(
                LoginEvent.query.filter_by(login_name="P45-STUA", event="failed_login").count(),
                8,
            )

    def test_student_cannot_create_calendar_events_or_access_staff_upload_tools(self):
        self.login("P45-STUA", "StudentPassword123")
        self.assertEqual(self.client.get("/calendar/events/create").status_code, 403)
        self.assertEqual(self.client.get("/resources/upload").status_code, 403)
        self.assertEqual(self.client.get("/admin/users/bulk").status_code, 403)


    def test_professor_creates_mcq_student_submits_and_results_are_released(self):
        self.login("P45-PROFA", "ProfessorPassword123")
        created = self.client.post(
            "/tests/create",
            data={
                "title": "Automated MCQ Test", "subject": "Programming",
                "course": "BCA", "year": "First Year", "section": "A",
                "duration": "10", "published": "on",
                "prompt[]": ["Which language is used for this portal backend?"],
                "option_a[]": ["Java"], "option_b[]": ["Python"],
                "option_c[]": ["C++"], "option_d[]": ["Ruby"],
                "correct[]": ["B"], "marks[]": ["5"],
            }, follow_redirects=True,
        )
        self.assertEqual(created.status_code, 200)
        with app.app_context():
            test = Test.query.filter_by(title="Automated MCQ Test").one()
            self.assertTrue(test.published)
            self.assertEqual(test.total_marks, 5)
            question_id, test_id = test.questions[0].id, test.id

        self.client.post("/logout")
        self.login("P45-STUA", "StudentPassword123")
        self.assertEqual(self.client.get(f"/tests/{test_id}/take").status_code, 200)
        submitted = self.client.post(
            f"/tests/{test_id}/take", data={str(question_id): "B"},
            follow_redirects=True,
        )
        self.assertEqual(submitted.status_code, 200)
        with app.app_context():
            attempt = Attempt.query.filter_by(
                test_id=test_id, student_id=self.student_a_id
            ).one()
            self.assertEqual(attempt.status, "submitted")
            self.assertEqual(attempt.score, 5)
            answer = StudentAnswer.query.filter_by(attempt_id=attempt.id).one()
            self.assertTrue(answer.is_correct)

        hidden_results = self.client.get("/results").data
        self.assertIn(b"No results have been released yet", hidden_results)
        self.assertIn(b"0 records", hidden_results)
        self.client.post("/logout")
        self.login("P45-PROFA", "ProfessorPassword123")
        released = self.client.post(
            f"/tests/{test_id}/manage", data={"action": "release_results"},
            follow_redirects=True,
        )
        self.assertEqual(released.status_code, 200)
        self.client.post("/logout")
        self.login("P45-STUA", "StudentPassword123")
        self.assertIn(b"Automated MCQ Test", self.client.get("/results").data)

    def test_professor_can_block_and_unblock_student_login(self):
        with app.app_context():
            student = db.session.get(User, self.student_a_id)
            student.is_active_account = True
            db.session.commit()
            student_id = student.id
        self.login("P45-PROFA", "ProfessorPassword123")
        self.assertEqual(self.client.post(
            f"/admin/users/{student_id}/toggle", follow_redirects=True
        ).status_code, 200)
        self.client.post("/logout")
        rejected = self.client.post(
            "/login", data={"dno": "P45-STUA", "password": "StudentPassword123"},
            follow_redirects=True,
        )
        self.assertIn(b"blocked", rejected.data.lower())

        self.client.post("/login", data={
            "dno": "P45-PROFA", "password": "ProfessorPassword123"
        })
        self.assertEqual(self.client.post(
            f"/admin/users/{student_id}/toggle", follow_redirects=True
        ).status_code, 200)
        self.client.post("/logout")
        accepted = self.login("P45-STUA", "StudentPassword123")
        self.assertEqual(accepted.status_code, 200)
        self.assertIn(b"Dashboard", accepted.data)

    def test_student_with_academic_history_cannot_be_hard_deleted(self):
        with app.app_context():
            test = Test(
                title="Deletion Guard Test", subject="Programming",
                course="BCA", year="First Year", section="A",
                created_by=self.professor_a_id,
            )
            db.session.add(test)
            db.session.flush()
            db.session.add(Attempt(
                test_id=test.id, student_id=self.student_a_id,
                score=0, max_score=0, status="submitted",
            ))
            db.session.commit()
            student_id = self.student_a_id
        self.login("P45-PROFA", "ProfessorPassword123")
        response = self.client.post(
            f"/admin/users/{student_id}/delete", follow_redirects=True
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"linked academic or audit records", response.data.lower())
        with app.app_context():
            self.assertIsNotNone(db.session.get(User, student_id))


    def test_student_activation_sets_password_verifies_email_and_is_one_time(self):
        with app.app_context():
            student = User(
                dno="P45-ACTIVATE", name="Activation Student",
                password_hash=generate_password_hash("temporary-unused-password"),
                role="student", email="activation@example.com",
                email_verified=False, course="BCA",
                year="First Year", section="A",
            )
            db.session.add(student)
            db.session.flush()
            raw_token = issue_account_activation(student)
            db.session.commit()
            student_id = student.id

        activation_url = f"/activate-account/{raw_token}"
        self.assertEqual(self.client.get(activation_url).status_code, 200)
        mismatch = self.client.post(activation_url, data={
            "password": "NewSecurePassword123",
            "confirmation": "DifferentPassword123",
        })
        self.assertEqual(mismatch.status_code, 200)
        with app.app_context():
            self.assertFalse(db.session.get(User, student_id).email_verified)

        activated = self.client.post(activation_url, data={
            "password": "NewSecurePassword123",
            "confirmation": "NewSecurePassword123",
        })
        self.assertEqual(activated.status_code, 302)
        with app.app_context():
            student = db.session.get(User, student_id)
            activation = AccountActivation.query.filter_by(user_id=student_id).one()
            self.assertTrue(student.email_verified)
            self.assertIsNotNone(activation.used_at)
            self.assertTrue(check_password_hash(student.password_hash, "NewSecurePassword123"))

        self.assertEqual(self.client.get(activation_url).status_code, 400)
        login_response = self.login("P45-ACTIVATE", "NewSecurePassword123")
        self.assertEqual(login_response.status_code, 200)
        self.assertIn(b"Dashboard", login_response.data)

    def test_expired_or_blocked_student_activation_links_are_rejected(self):
        with app.app_context():
            expired_student = User(
                dno="P45-EXPIRED", name="Expired Student",
                password_hash=generate_password_hash("unused-password"),
                role="student", email="expired@example.com",
                email_verified=False, course="BCA",
                year="First Year", section="A",
            )
            blocked_student = User(
                dno="P45-BLOCKED", name="Blocked Student",
                password_hash=generate_password_hash("unused-password"),
                role="student", email="blocked@example.com",
                email_verified=False, is_active_account=False,
                course="BCA", year="First Year", section="A",
            )
            db.session.add_all([expired_student, blocked_student])
            db.session.flush()
            expired_token = issue_account_activation(expired_student)
            blocked_token = issue_account_activation(blocked_student)
            expired_activation = AccountActivation.query.filter_by(
                user_id=expired_student.id
            ).one()
            expired_activation.expires_at = current_time() - timedelta(seconds=1)
            db.session.commit()

        self.assertEqual(self.client.get(f"/activate-account/{expired_token}").status_code, 400)
        self.assertEqual(self.client.get(f"/activate-account/{blocked_token}").status_code, 400)


if __name__ == "__main__":
    unittest.main()
