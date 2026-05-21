from __future__ import annotations

from pathlib import Path
from typing import Any

from .classify import classify_source
from .redact import redact_text


def extract_text(path: str | Path) -> str:
    file_path = Path(path)
    suffix = file_path.suffix.lower()
    if suffix == ".pdf":
        from pypdf import PdfReader

        reader = PdfReader(str(file_path))
        return "\n".join(page.extract_text() or "" for page in reader.pages)
    if suffix == ".docx":
        from docx import Document

        doc = Document(str(file_path))
        return "\n".join(p.text for p in doc.paragraphs)
    if suffix == ".xlsx":
        from openpyxl import load_workbook

        wb = load_workbook(str(file_path), read_only=True, data_only=True)
        values = []
        for ws in wb.worksheets:
            for row in ws.iter_rows(values_only=True):
                values.extend(str(v) for v in row if v is not None)
        return "\n".join(values)
    if suffix in {".txt", ".csv", ".md", ".json", ".html", ".htm", ".xml", ".log"}:
        return file_path.read_text(encoding="utf-8", errors="ignore")
    return ""


def scan_file(path: str | Path) -> dict[str, Any]:
    text = extract_text(path)
    categories = classify_source(str(path), Path(path).name, text)
    return {"path": str(path), "categories": categories, "text_redacted": redact_text(text[:2000]), "has_text": bool(text)}
