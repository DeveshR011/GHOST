from __future__ import annotations

from pathlib import Path

from footprint.redact import AADHAAR_COMPACT_RE, AADHAAR_SPACED_RE, EMAIL_RE, MOBILE_RE, PAN_RE, UPI_RE

RISKY_NAMES = ["aadhaar", "pan", "passport", "bank", "statement", "passbook", "cheque", "kyc", "address proof", "resume", "cv", "rent agreement", "electricity bill", "phone bill"]
RISKY_EXTENSIONS = {".pdf", ".docx", ".xlsx", ".jpg", ".jpeg", ".png", ".zip"}
TEXT_EXTENSIONS = {".txt", ".csv", ".md", ".json", ".html", ".htm", ".xml", ".log"}


def scan_directory(path: str | Path) -> list[dict[str, str]]:
    root = Path(path)
    findings: list[dict[str, str]] = []
    for file_path in root.rglob("*"):
        if not file_path.is_file():
            continue
        lowered = file_path.name.lower()
        if file_path.suffix.lower() in RISKY_EXTENSIONS or any(term in lowered for term in RISKY_NAMES):
            findings.append({"path": str(file_path), "reason": "risky filename or extension", "action": "review local storage and sharing"})
        if file_path.suffix.lower() in TEXT_EXTENSIONS:
            findings.extend(scan_text_file(file_path))
    return findings


def scan_text_file(path: str | Path) -> list[dict[str, str]]:
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return []
    checks = [
        ("aadhaar", AADHAAR_SPACED_RE.search(text) or AADHAAR_COMPACT_RE.search(text)),
        ("pan", PAN_RE.search(text)),
        ("phone", MOBILE_RE.search(text)),
        ("email", EMAIL_RE.search(text)),
        ("upi", UPI_RE.search(text)),
    ]
    return [
        {"path": str(file_path), "reason": f"content pattern: {name}", "action": "review before upload/sharing; redact or move to secure storage"}
        for name, found in checks
        if found
    ]
