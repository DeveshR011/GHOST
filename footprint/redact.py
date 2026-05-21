from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

PUBLIC = "public"
REDACTED = "redacted"
PRIVATE_ENCRYPTED = "private-encrypted"
FULL_PRIVATE = "full-private"
DEFAULT_MODE = REDACTED

AADHAAR_SPACED_RE = re.compile(r"(?<![+\d])(\d{4})[ -](\d{4})[ -](\d{4})(?!\d)")
AADHAAR_COMPACT_RE = re.compile(r"(?<![+\d])\d{12}(?!\d)")
PAN_RE = re.compile(r"\b([A-Z]{5})([0-9]{4})([A-Z])\b", re.IGNORECASE)
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b([A-Z0-9._%+-]+)@([A-Z0-9.-]+\.[A-Z]{2,})\b", re.IGNORECASE)
UPI_RE = re.compile(
    r"\b([A-Z0-9._-]{2,})@(upi|ybl|ok[a-z]+|paytm|ibl|axl|apl|oksbi|okhdfcbank|okicici|kotak|barodampay|idfcbank)\b",
    re.IGNORECASE,
)
MOBILE_RE = re.compile(r"(?<!\d)(\+91[-\s]?|0)?([6-9]\d{4})[-\s]?(\d{5})(?!\d)")
ACCOUNT_CONTEXT_RE = re.compile(
    r"\b(account(?:\s+number)?|bank account|a/c|acct|passbook|cheque)\s*[:#-]?\s*(\d{9,18})\b",
    re.IGNORECASE,
)
DOB_CONTEXT_RE = re.compile(
    r"\b(dob|date of birth|birth date)\s*[:\-]?\s*(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\d{4}-\d{2}-\d{2})\b",
    re.IGNORECASE,
)
PASSPORT_RE = re.compile(r"\b[A-Z][0-9]{7}\b", re.IGNORECASE)
VOTER_RE = re.compile(r"\b[A-Z]{3}[0-9]{7}\b", re.IGNORECASE)
DL_RE = re.compile(r"\b[A-Z]{2}[-\s]?\d{2}[-\s]?\d{4}[-\s]?\d{7}\b", re.IGNORECASE)
CREDIT_CARD_RE = re.compile(r"\b[4-6]\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b")
GSTIN_RE = re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z]\d[Z][A-Z0-9]\b")

SENSITIVE_KEYS = {
    "aadhaar_full",
    "aadhaar_number",
    "pan_full",
    "pan_number",
    "bank_account",
    "account_number",
    "ifsc",
    "date_of_birth",
    "dob",
    "current_address",
    "previous_addresses",
    "address",
    "passport_ref",
    "voter_id_ref",
    "driving_licence_ref",
    "private_notes",
}

ADDRESS_KEYS = {"current_address", "previous_addresses", "address", "addresses"}


def _last4(value: Any) -> str:
    text = re.sub(r"\D", "", str(value or ""))
    return text[-4:] if len(text) >= 4 else str(value or "")[-4:]


def redact_aadhaar(match: re.Match[str]) -> str:
    text = match.group(0)
    digits = re.sub(r"\D", "", text)
    if " " in text or "-" in text:
        return f"XXXX-XXXX-{digits[-4:]}"
    return f"XXXXXXXX{digits[-4:]}"


def redact_pan(match: re.Match[str]) -> str:
    value = match.group(0).upper()
    return f"[REDACTED_PAN:{value[0]}***{value[-1]}]"


def redact_email_value(value: str) -> str:
    if "@" not in value:
        return "[REDACTED_EMAIL]"
    local, domain = value.split("@", 1)
    if len(local) <= 2:
        masked = local[0] + "*" if local else "*"
    else:
        masked = f"{local[0]}{'*' * max(1, len(local) - 2)}{local[-1]}"
    return f"{masked}@{domain}"


def redact_upi_value(value: str) -> str:
    if "@" not in value:
        return "[REDACTED_UPI]"
    user, provider = value.split("@", 1)
    if len(user) <= 2:
        masked = user[0] + "*" if user else "*"
    else:
        masked = f"{user[0]}{'*' * max(2, len(user) - 2)}{user[-1]}"
    return f"{masked}@{provider}"


def redact_mobile(match: re.Match[str]) -> str:
    prefix = match.group(1) or ""
    digits = re.sub(r"\D", "", match.group(2) + match.group(3))
    if prefix.startswith("+91"):
        return f"+91-XXXXXX{digits[-4:]}"
    if prefix == "0":
        return f"0XXXXXX{digits[-4:]}"
    return f"XXXXXX{digits[-4:]}"


def _redact_card(match: re.Match[str]) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    return f"[REDACTED_CARD:****{digits[-4:]}]"


def redact_text(value: Any, mode: str = DEFAULT_MODE) -> str:
    if mode == FULL_PRIVATE:
        return str(value)
    text = str(value)
    text = ACCOUNT_CONTEXT_RE.sub(lambda m: f"{m.group(1)} XXXXXXXX{m.group(2)[-4:]}", text)
    # Credit cards (16 digits) MUST be matched before Aadhaar (12 digits)
    # because Aadhaar's spaced regex would greedily consume the first 12 digits
    text = CREDIT_CARD_RE.sub(_redact_card, text)
    text = AADHAAR_SPACED_RE.sub(redact_aadhaar, text)
    text = AADHAAR_COMPACT_RE.sub(redact_aadhaar, text)
    text = PAN_RE.sub(redact_pan, text)
    text = GSTIN_RE.sub("[REDACTED_GSTIN]", text)
    text = IFSC_RE.sub("[REDACTED_IFSC]", text)
    text = EMAIL_RE.sub(lambda m: redact_email_value(m.group(0)), text)
    text = UPI_RE.sub(lambda m: redact_upi_value(m.group(0)), text)
    text = MOBILE_RE.sub(redact_mobile, text)
    text = DOB_CONTEXT_RE.sub(lambda m: f"{m.group(1)}: [REDACTED_DOB]", text)
    text = PASSPORT_RE.sub("[REDACTED_PASSPORT]", text)
    text = VOTER_RE.sub("[REDACTED_VOTER_ID]", text)
    text = DL_RE.sub("[REDACTED_DRIVING_LICENCE]", text)
    return redact_path(text)


def redact_path(value: str) -> str:
    if not any(sep in value for sep in ("\\", "/")):
        return value
    parts = re.split(r"([\\/])", value)
    clean: list[str] = []
    for part in parts:
        if part in {"\\", "/"}:
            clean.append(part)
            continue
        if EMAIL_RE.search(part) or MOBILE_RE.search(part) or PAN_RE.search(part) or AADHAAR_COMPACT_RE.search(part):
            clean.append("[REDACTED_PATH_SEGMENT]")
        else:
            clean.append(part)
    return "".join(clean)


def redact_value(key: str, value: Any, mode: str = DEFAULT_MODE) -> Any:
    if mode == FULL_PRIVATE:
        return value
    lowered = key.lower()
    if lowered in {"aadhaar_last4", "pan_last4", "pan_last4_or_masked", "account_last4"}:
        return value
    if lowered in ADDRESS_KEYS:
        if isinstance(value, list):
            return ["[REDACTED_ADDRESS]" for _ in value]
        return "[REDACTED_ADDRESS]"
    if lowered in {"dob", "date_of_birth"}:
        return "[REDACTED_DOB]"
    if lowered in {"ifsc", "ifsc_code"}:
        return "[REDACTED_IFSC]"
    if lowered in SENSITIVE_KEYS:
        return "[REDACTED_PRIVATE_FIELD]"
    if isinstance(value, str):
        return redact_text(value, mode=mode)
    return value


def redact_data(data: Any, mode: str = DEFAULT_MODE) -> Any:
    if mode == FULL_PRIVATE:
        return data
    if isinstance(data, Mapping):
        output = {}
        for k, v in data.items():
            key = str(k)
            if isinstance(v, (Mapping, list, tuple)) and key.lower() not in SENSITIVE_KEYS.union(ADDRESS_KEYS):
                output[key] = redact_data(v, mode=mode)
            else:
                output[key] = redact_value(key, v, mode=mode)
        return output
    if isinstance(data, list):
        return [redact_data(item, mode=mode) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_data(item, mode=mode) for item in data)
    if isinstance(data, str):
        return redact_text(data, mode=mode)
    return data


def assert_redacted_output(payload: Any) -> None:
    text = payload if isinstance(payload, str) else json.dumps(payload, default=str)
    redacted = redact_text(text)
    if redacted != text:
        raise ValueError("Output contains unredacted sensitive values.")


def redacted_json(data: Any) -> str:
    return json.dumps(redact_data(data), indent=2, sort_keys=True, default=str)


def safe_display_path(path: str | Path) -> str:
    return redact_path(str(path))
