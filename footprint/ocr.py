from __future__ import annotations

from pathlib import Path
from typing import Any

from .classify import classify_source
from .redact import redact_text


def scan_image(path: str | Path) -> dict[str, Any]:
    try:
        import pytesseract
        from PIL import Image
    except Exception as exc:
        return {"available": False, "error": f"OCR dependencies unavailable: {exc}", "text": "", "findings": []}
    try:
        text = pytesseract.image_to_string(Image.open(path))
    except Exception as exc:
        return {"available": False, "error": f"Tesseract OCR failed or is not installed: {exc}", "text": "", "findings": []}
    categories = classify_source("", Path(path).name, text)
    return {"available": True, "path": str(path), "text_redacted": redact_text(text), "categories": categories}
