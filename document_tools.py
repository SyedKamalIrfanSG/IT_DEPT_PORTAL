"""Local document extraction, lightweight NLP quiz generation and roster parsing.

No network calls or paid AI services are used. The quiz generator is deliberately
review-first: it produces editable draft questions, never publishes tests itself.
"""
from __future__ import annotations

import csv
import io
import re
import os
import tempfile
import subprocess
from collections import Counter
from pathlib import Path

MAX_TEXT_CHARS = 1_500_000


def _clean(text: str) -> str:
    text = (text or "").replace("\x00", " ").replace("\ufeff", " ")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()[:MAX_TEXT_CHARS]


def extract_document_text(filename: str, data: bytes) -> str:
    """Extract text from common office/PDF/text/spreadsheet formats."""
    ext = Path(filename).suffix.lower()
    if ext in {".txt", ".md", ".csv", ".tsv"}:
        return _clean(data.decode("utf-8-sig", errors="replace"))
    if ext == ".pdf":
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(data))
        return _clean("\n".join(page.extract_text() or "" for page in reader.pages))
    if ext == ".docx":
        from docx import Document
        doc = Document(io.BytesIO(data))
        parts = [p.text for p in doc.paragraphs]
        for table in doc.tables:
            parts.extend(" | ".join(cell.text for cell in row.cells) for row in table.rows)
        return _clean("\n".join(parts))
    if ext == ".pptx":
        from pptx import Presentation
        prs = Presentation(io.BytesIO(data))
        parts = []
        for slide in prs.slides:
            for shape in slide.shapes:
                if getattr(shape, "has_text_frame", False):
                    parts.append(shape.text)
                if getattr(shape, "has_table", False):
                    parts.extend(" | ".join(cell.text for cell in row.cells) for row in shape.table.rows)
        return _clean("\n".join(parts))
    if ext in {".xlsx", ".xlsm"}:
        from openpyxl import load_workbook
        wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
        rows = []
        for ws in wb.worksheets:
            rows.append(f"Sheet: {ws.title}")
            for row in ws.iter_rows():
                values = []
                for cell in row:
                    value = cell.value
                    if value is None or not str(value).strip():
                        continue
                    # Preserve leading zeroes for numeric register/DNo cells
                    # when the workbook uses a zero-padded number format.
                    if isinstance(value, int) and re.fullmatch(r"0+", str(cell.number_format or "")):
                        value = str(value).zfill(len(cell.number_format))
                    values.append(str(value).strip())
                if values:
                    rows.append(" | ".join(values))
        return _clean("\n".join(rows))
    if ext == ".xls":
        import xlrd
        book = xlrd.open_workbook(file_contents=data)
        rows = []
        for sheet in book.sheets():
            rows.append(f"Sheet: {sheet.name}")
            for row in range(sheet.nrows):
                values = [str(v).strip() for v in sheet.row_values(row) if str(v).strip()]
                if values:
                    rows.append(" | ".join(values))
        return _clean("\n".join(rows))
    if ext in {".doc", ".ppt"}:
        # Optional legacy Office support through local LibreOffice conversion.
        with tempfile.TemporaryDirectory(prefix="portal_doc_") as temp_dir:
            source = os.path.join(temp_dir, "source" + ext)
            with open(source, "wb") as handle:
                handle.write(data)
            if ext == ".doc":
                try:
                    result = subprocess.run(["antiword", source], capture_output=True, timeout=20)
                    if result.returncode == 0 and result.stdout.strip():
                        return _clean(result.stdout.decode("utf-8", errors="replace"))
                except (FileNotFoundError, subprocess.TimeoutExpired):
                    pass
                target_format = "txt:Text"
            else:
                target_format = "pptx"
            try:
                result = subprocess.run(["libreoffice", "--headless", "--convert-to", target_format,
                                         "--outdir", temp_dir, source], capture_output=True, timeout=45)
                converted = os.path.join(temp_dir, "source.txt" if ext == ".doc" else "source.pptx")
                if result.returncode == 0 and os.path.exists(converted):
                    with open(converted, "rb") as handle:
                        converted_data = handle.read()
                    return _clean(converted_data.decode("utf-8", errors="replace")) if ext == ".doc" else extract_document_text("source.pptx", converted_data)
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        raise ValueError(f"Legacy {ext} extraction requires antiword or LibreOffice. Save the file as {'DOCX' if ext == '.doc' else 'PPTX'} and retry.")
    raise ValueError("Unsupported file type. Use PDF, DOCX, PPTX, TXT, CSV, XLSX or XLS.")


def _sentences(text: str) -> list[str]:
    chunks = re.split(r"(?<=[.!?])\s+|\n+", text)
    return [re.sub(r"\s+", " ", s).strip(" •\t-") for s in chunks
            if 45 <= len(s.strip()) <= 650 and len(s.split()) >= 7]


def generate_mcqs(text: str, requested: int, excluded_prompts: set[str] | None = None) -> list[dict]:
    """Generate transparent, template-based MCQs from definition-like source sentences."""
    excluded_prompts = {p.casefold() for p in (excluded_prompts or set())}
    sentences = _sentences(text)
    candidates: list[tuple[str, str, str]] = []
    patterns = [
        re.compile(r"^(.{2,100}?)\s+(?:is|are|was|were)\s+(?:a|an|the)?\s*(.{20,})$", re.I),
        re.compile(r"^(.{2,100}?)\s+(?:refers to|means|is known as|can be defined as)\s+(.{15,})$", re.I),
    ]
    for sentence in sentences:
        clean = sentence.rstrip(" .;:")
        for pattern in patterns:
            match = pattern.match(clean)
            if match:
                term = match.group(1).strip(" ,:;")
                term = re.sub(r"^(?:a|an|the)\s+", "", term, flags=re.I)
                definition = match.group(2).strip(" ,:;")
                if 2 <= len(term.split()) <= 10 and len(definition) >= 18:
                    candidates.append((term, definition, sentence))
                break
    # Add useful sentence-completion candidates if definition patterns are sparse.
    if len(candidates) < 4:
        for sentence in sentences:
            words = re.findall(r"\b[A-Za-z][A-Za-z0-9-]{4,}\b", sentence)
            if len(words) >= 2:
                term = max(words, key=lambda w: (len(w), w.lower()))
                definition = term
                if re.search(rf"\b{re.escape(term)}\b", sentence, flags=re.I):
                    candidates.append((term, definition, sentence))
    unique = []
    seen = set()
    for term, definition, source in candidates:
        key = (term.casefold(), definition.casefold())
        if key not in seen:
            seen.add(key)
            unique.append((term, definition, source))
    definitions = [d for _, d, _ in unique]
    generated = []
    for index, (term, definition, source) in enumerate(unique):
        is_cloze = definition == term
        if is_cloze:
            prompt = re.sub(rf"\b{re.escape(term)}\b", "_____", source, count=1, flags=re.I)
            prompt = "Complete the statement based on the study material: " + prompt
        else:
            prompt = f"Which statement best describes {term}?"
        if prompt.casefold() in excluded_prompts:
            continue
        correct_text = definition[0].upper() + definition[1:]
        if len(correct_text) > 480:
            correct_text = correct_text[:477].rsplit(" ", 1)[0] + "..."
        distractors = []
        for offset in range(1, len(definitions) + 1):
            other = definitions[(index + offset) % len(definitions)]
            other = other[0].upper() + other[1:]
            if other.casefold() != correct_text.casefold() and other not in distractors:
                distractors.append(other[:480])
            if len(distractors) == 3:
                break
        if len(distractors) < 3:
            continue
        options = [correct_text] + distractors
        # Deterministic rotation makes correct letters vary while keeping regeneration reproducible.
        shift = index % 4
        options = options[shift:] + options[:shift]
        correct = "ABCD"[options.index(correct_text)]
        generated.append({
            "prompt": prompt,
            "option_a": options[0], "option_b": options[1],
            "option_c": options[2], "option_d": options[3],
            "correct": correct, "marks": 1,
            "source_excerpt": source[:500],
        })
        if len(generated) >= requested:
            break
    return generated


def normalize_course(value: str) -> str:
    value = re.sub(r"[^a-z0-9]+", " ", str(value or "").lower()).strip()
    if value == "bca" or "bachelor of computer application" in value:
        return "BCA"
    if "msc" in value or "master of science" in value or "m sc" in value:
        return "MSc CS"
    return str(value).strip()

def normalize_year(value: str) -> str:
    value = re.sub(r"[^a-z0-9]+", " ", str(value or "").lower()).strip()
    aliases = {
        "1": "First Year", "1st": "First Year", "first": "First Year", "first year": "First Year", "i year": "First Year",
        "2": "Second Year", "2nd": "Second Year", "second": "Second Year", "second year": "Second Year", "ii year": "Second Year",
        "3": "Third Year", "3rd": "Third Year", "third": "Third Year", "third year": "Third Year", "iii year": "Third Year",
    }
    return aliases.get(value, str(value).strip())

HEADER_ALIASES = {
    "dno": {"dno", "department number", "register number", "reg no", "register no", "roll no", "roll number", "student id", "admission no"},
    "name": {"name", "student name", "full name", "candidate name"},
    "course": {"course", "programme", "program", "degree"},
    "year": {"year", "academic year", "study year", "class year"},
    "section": {"section", "sec", "class section"},
    "password": {"password", "initial password", "login password"},
    "email": {"email", "email address", "student email", "e mail"},
}


def _norm_header(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(value or "").strip().lower()).strip()


def parse_student_roster(text: str) -> tuple[list[dict], list[str]]:
    """Parse delimited or table-like extracted text into normalized student rows."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return [], ["No readable text was found in the uploaded document."]
    sample = "\n".join(lines[:5])
    counts = {"\t": sample.count("\t"), "|": sample.count("|"), ",": sample.count(",")}
    delimiter = max(counts, key=counts.get) if max(counts.values()) else ","
    parsed = list(csv.reader(lines, delimiter=delimiter))
    header_idx = None
    mapping = {}
    for idx, row in enumerate(parsed[:15]):
        normalized = [_norm_header(v) for v in row]
        found = {}
        for field, aliases in HEADER_ALIASES.items():
            for col, value in enumerate(normalized):
                if value in aliases:
                    found[field] = col
                    break
        if "dno" in found and "name" in found:
            header_idx, mapping = idx, found
            break
    records = []
    errors = []
    if header_idx is not None:
        data_rows = parsed[header_idx + 1:]
        for row_num, row in enumerate(data_rows, header_idx + 2):
            def val(field, default=""):
                col = mapping.get(field)
                return str(row[col]).strip() if col is not None and col < len(row) else default
            dno, name = val("dno"), val("name")
            if not dno and not name:
                continue
            records.append({"dno": dno, "name": name, "course": val("course"),
                            "year": val("year"), "section": val("section").upper(),
                            "password": val("password"), "email": val("email")})
    else:
        # Fallback for simple lists: DNo | Name | Course | Year | Section [| Password].
        for row_num, row in enumerate(parsed, 1):
            if len(row) < 5:
                continue
            records.append({"dno": str(row[0]).strip(), "name": str(row[1]).strip(),
                            "course": str(row[2]).strip(), "year": str(row[3]).strip(),
                            "section": str(row[4]).strip().upper(),
                            "password": str(row[5]).strip() if len(row) > 5 else "",
                            "email": str(row[6]).strip() if len(row) > 6 else ""})
    if not records:
        # Heuristic for text extracted from PDF/Word tables that lost cell delimiters.
        row_pattern = re.compile(
            r"^(\S+)\s+(.+?)\s+(BCA|MSc\s*CS)\s+"
            r"(First Year|Second Year|Third Year)\s+([AB])(?:\s+(\S+))?$", re.I
        )
        for line in lines:
            match = row_pattern.match(re.sub(r"\s+", " ", line))
            if match:
                dno, name, course, year, section, password = match.groups()
                normalized_course = "MSc CS" if re.sub(r"\s+", "", course, flags=re.I).lower() == "msccs" else "BCA"
                records.append({"dno": dno, "name": name, "course": normalized_course,
                                "year": year.title(), "section": section.upper(),
                                "password": password or ""})
    if not records:
        errors.append("Could not identify student rows. Include column headings for DNo, Name, Course, Year and Section.")
    return records, errors
