from __future__ import annotations

from .redact import AADHAAR_COMPACT_RE, AADHAAR_SPACED_RE, PAN_RE


def validate_draft(text: str, *, allow_full_private: bool = False) -> dict[str, object]:
    issues: list[str] = []
    lowered = text.lower()
    if "http" not in lowered and "identifier" not in lowered and "account" not in lowered:
        issues.append("Missing exact URL or account/source identifier.")
    if not allow_full_private and (AADHAAR_SPACED_RE.search(text) or AADHAAR_COMPACT_RE.search(text) or PAN_RE.search(text)):
        issues.append("Draft includes full Aadhaar/PAN by default.")
    if not any(term in lowered for term in ("delete", "remove", "redact", "suppress", "correct", "deindex", "erase", "opt out", "withdraw")):
        issues.append("Requested action is unclear.")
    if "confirm" not in lowered:
        issues.append("Draft does not ask for confirmation.")
    if "review before sending" not in lowered:
        issues.append("Draft lacks review warning.")
    if any(term in lowered for term in ("i will sue", "criminal charges", "police action unless")):
        issues.append("Draft tone may be threatening or overclaim legal position.")
    if "bank" in lowered and "where lawful" not in lowered and "retention" not in lowered:
        issues.append("Bank/KYC request may overclaim deletion rights where retention may be required.")
    return {"valid": not issues, "issues": issues}


def checklist() -> list[str]:
    return [
        "Exact URL or account identifier is included.",
        "Full Aadhaar/PAN/bank details are not included by default.",
        "Requested action is clear.",
        "Confirmation is requested.",
        "Tone is polite and factual.",
        "No threats or false legal claims.",
        "Review warning is included.",
        "Correct jurisdiction/template is used.",
        "Retention limits are acknowledged for regulated entities.",
    ]
