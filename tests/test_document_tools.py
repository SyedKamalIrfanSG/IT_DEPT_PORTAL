import unittest
from document_tools import generate_mcqs, normalize_course, normalize_year, parse_student_roster


class DocumentToolsTests(unittest.TestCase):
    def test_generate_questions_from_definition_notes(self):
        notes = (
            "An operating system is system software that manages computer hardware and software resources. "
            "A database is an organized collection of data that can be accessed and managed efficiently. "
            "A computer network is a group of connected devices that share information and resources. "
            "Python is a high level programming language used for general purpose software development. "
            "A compiler is a program that translates source code into machine code."
        )
        questions = generate_mcqs(notes, 5)
        self.assertGreaterEqual(len(questions), 4)
        for question in questions:
            self.assertIn(question["correct"], "ABCD")
            self.assertEqual(len({question[k] for k in ("option_a", "option_b", "option_c", "option_d")}), 4)

    def test_question_generation_excludes_existing_prompts(self):
        notes = "A database is an organized collection of data. A compiler is a program that translates source code into machine code. A network is a group of connected computers that exchange information. A protocol is a set of rules that controls communication between devices."
        first = generate_mcqs(notes, 2)
        more = generate_mcqs(notes, 2, {q["prompt"] for q in first})
        self.assertFalse({q["prompt"] for q in first} & {q["prompt"] for q in more})

    def test_parse_csv_roster(self):
        rows, errors = parse_student_roster(
            "DNo,Name,Course,Year,Section,Password\n"
            "24UBC001,Student One,BCA,Third Year,A,TempPass123"
        )
        self.assertFalse(errors)
        self.assertEqual(rows[0]["dno"], "24UBC001")
        self.assertEqual(rows[0]["section"], "A")

    def test_parse_roster_with_student_email(self):
        rows, errors = parse_student_roster(
            "DNo,Name,Email,Course,Year,Section\\n"
            "24UBC001,Student One,student@example.com,BCA,Third Year,A"
        )
        self.assertFalse(errors)
        self.assertEqual(rows[0]["email"], "student@example.com")

    def test_parse_pdf_style_roster_lines(self):
        rows, errors = parse_student_roster(
            "24UBC001 Syed Kamal Irfan BCA Third Year A\n"
            "24MCS002 Student Two MSc CS Second Year B"
        )
        self.assertFalse(errors)
        self.assertEqual(rows[1]["course"], "MSc CS")

    def test_normalize_class_values(self):
        self.assertEqual(normalize_course("Bachelor of Computer Applications"), "BCA")
        self.assertEqual(normalize_course("M.Sc. Computer Science"), "MSc CS")
        self.assertEqual(normalize_year("III Year"), "Third Year")


if __name__ == "__main__":
    unittest.main()
