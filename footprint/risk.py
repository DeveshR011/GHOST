from __future__ import annotations

from typing import Any

from .redact import AADHAAR_COMPACT_RE, AADHAAR_SPACED_RE, EMAIL_RE, IFSC_RE, MOBILE_RE, PAN_RE, UPI_RE

WEIGHTS = {
    "aadhaar_full": 40,
    "aadhaar_masked": 15,
    "pan": 35,
    "bank_document": 40,
    "upi_phone_name": 25,
    "full_address": 30,
    "phone": 20,
    "email": 10,
    "dob": 25,
    "family": 15,
    "employer_contact": 10,
    "public_document": 20,
    "id_image": 40,
    "search_high_priority": 15,
    "broker": 20,
    "breach": 35,
    "password": 45,
    "financial_fraud": 50,
}


def level_for_score(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def score_source(source: dict[str, Any]) -> dict[str, Any]:
    text = " ".join(str(source.get(k, "")) for k in ("url", "source_url", "title", "snippet", "notes", "redacted_summary")).lower()
    categories = set(source.get("categories") or ([source.get("category")] if source.get("category") else []))
    score = 0
    reasons: list[str] = []

    def add(key: str, reason: str) -> None:
        nonlocal score
        score += WEIGHTS[key]
        reasons.append(reason)

    if AADHAAR_SPACED_RE.search(text) or AADHAAR_COMPACT_RE.search(text) or "full aadhaar" in text or "aadhaar number" in text:
        add("aadhaar_full", "Full Aadhaar indicator")
        score = max(score, 80)
    elif "masked aadhaar" in text or "aadhaar" in text or "aadhaar_exposure" in categories:
        add("aadhaar_masked", "Aadhaar-related indicator")
    if PAN_RE.search(text) or "pan_exposure" in categories or " pan " in f" {text} ":
        add("pan", "PAN exposure indicator")
        score = max(score, 80)
    if IFSC_RE.search(text) or any(term in text for term in ("bank account", "statement", "passbook", "cheque", "ifsc", "kyc document")) or categories.intersection({"bank_or_upi_exposure", "kyc_document_exposure"}):
        add("bank_document", "Bank/KYC/financial document indicator")
        if IFSC_RE.search(text) or any(term in text for term in ("bank account", "statement", "passbook", "cheque", "ifsc", "kyc document")):
            score = max(score, 80)
    if UPI_RE.search(text) and (MOBILE_RE.search(text) or "phone" in text or "name" in text):
        add("upi_phone_name", "UPI combined with phone/name indicator")
    if any(term in text for term in ("full address", "home address", "residential address")):
        add("full_address", "Full residential address indicator")
        if MOBILE_RE.search(text) or EMAIL_RE.search(text) or "phone" in text or "email" in text:
            score = max(score, 80)
    if MOBILE_RE.search(text) or "phone_email_exposure" in categories or "mobile" in text or "phone" in text:
        add("phone", "Phone exposure indicator")
    if EMAIL_RE.search(text):
        add("email", "Email exposure indicator")
    if any(term in text for term in ("date of birth", " dob ", "dob:")):
        add("dob", "DOB indicator")
    if any(term in text for term in ("father name", "mother name", "relative", "family")):
        add("family", "Family/relative indicator")
    if "employer" in text and ("contact" in text or "phone" in text or "address" in text):
        add("employer_contact", "Employer plus contact indicator")
    if any(term in text for term in (".pdf", ".doc", ".docx", ".xls", ".xlsx", "filetype:", "resume", "cv", "invoice", "certificate")) or "public_pdf_document" in categories:
        add("public_document", "Public document indicator")
    if any(term in text for term in ("id document image", "aadhaar image", "pan image", "signature", "passport image")) or "image_media_exposure" in categories:
        add("id_image", "Image/signature identity document indicator")
    if "search_engine_result" in categories or source.get("visibility") == "high":
        add("search_high_priority", "High-visibility search result indicator")
    if categories.intersection({"global_data_broker", "indian_local_directory"}) or any(term in text for term in ("broker", "people search", "justdial", "sulekha")):
        add("broker", "Broker/aggregator indicator")
    if "breach_or_leak" in categories or any(term in text for term in ("breach", "leak", "dump", "paste")):
        add("breach", "Breach/leak indicator")
    if "password" in text:
        add("password", "Password exposure indicator")
        score = max(score, 80)
    if any(term in text for term in ("fraud", "unauthorized transaction", "financial misuse")):
        add("financial_fraud", "Financial fraud indicator")

    combination = combination_risk(source, text=text, categories=categories)
    if combination["score"] > 0:
        score += combination["score"]
        reasons.extend(combination["reasons"])
        if combination["level"] == "critical":
            score = max(score, 80)
        elif combination["level"] == "high":
            score = max(score, 55)

    threat_model = source.get("threat_model") or []
    threat_adjustment = threat_model_adjustment(threat_model, text, categories)
    if threat_adjustment["score"] > 0:
        score += threat_adjustment["score"]
        reasons.extend(threat_adjustment["reasons"])

    score = min(score, 100)
    dimensions = {
        "exploitability": min(100, score + (10 if "password" in text or "upi" in text else 0)),
        "visibility": 80 if "search_engine_result" in categories or "public" in text else 45,
        "sensitivity": min(100, score + 10),
        "removability": estimate_removability(categories, text),
        "urgency": score,
        "recurrence_risk": 75 if categories.intersection({"breach_or_leak", "global_data_broker", "indian_local_directory"}) else 40,
    }
    return {
        "risk_score": score,
        "risk_level": level_for_score(score),
        "reasons": reasons,
        "dimensions": dimensions,
        "combination_risk": combination,
        "source_quality": {
            "sensitivity": dimensions["sensitivity"],
            "visibility": dimensions["visibility"],
            "exploitability": dimensions["exploitability"],
            "removability": dimensions["removability"],
            "legal_leverage": estimate_legal_leverage(categories, text),
            "urgency": dimensions["urgency"],
            "reappearance_probability": dimensions["recurrence_risk"],
        },
    }


def combination_risk(source: dict[str, Any], *, text: str | None = None, categories: set[str] | None = None) -> dict[str, Any]:
    raw_text = text if text is not None else " ".join(str(source.get(k, "")) for k in ("url", "source_url", "title", "snippet", "notes", "redacted_summary")).lower()
    cats = categories if categories is not None else set(source.get("categories") or ([source.get("category")] if source.get("category") else []))
    has_aadhaar = bool(AADHAAR_SPACED_RE.search(raw_text) or AADHAAR_COMPACT_RE.search(raw_text) or "aadhaar" in raw_text or "aadhaar_exposure" in cats)
    has_pan = bool(PAN_RE.search(raw_text) or " pan " in f" {raw_text} " or "pan_exposure" in cats)
    has_phone = bool(MOBILE_RE.search(raw_text) or "phone" in raw_text or "mobile" in raw_text or "phone_email_exposure" in cats)
    has_email = bool(EMAIL_RE.search(raw_text) or "email" in raw_text)
    has_address = any(term in raw_text for term in ("full address", "home address", "residential address", "address")) or "residence_exposure" in cats
    has_bank = bool(IFSC_RE.search(raw_text) or any(term in raw_text for term in ("bank", "statement", "passbook", "cheque", "ifsc")) or "bank_or_upi_exposure" in cats)
    has_upi = bool(UPI_RE.search(raw_text) or "upi" in raw_text)
    has_dob = any(term in raw_text for term in ("date of birth", "dob:", " dob "))
    has_family = any(term in raw_text for term in ("father name", "mother name", "family", "relative"))
    has_resume = any(term in raw_text for term in ("resume", "cv", "curriculum vitae")) or "job_resume_exposure" in cats
    has_pdf = any(term in raw_text for term in (".pdf", "filetype:pdf", "public pdf")) or "public_pdf_document" in cats
    has_signature = "signature" in raw_text
    has_id_image = any(term in raw_text for term in ("id document image", "aadhaar image", "pan image", "passport image"))
    has_breach = "breach_or_leak" in cats or "breach" in raw_text or "leak" in raw_text
    has_password = "password" in raw_text or bool(source.get("password_exposed"))
    has_workplace = any(term in raw_text for term in ("workplace", "employer", "office address"))
    has_social = "social_profile" in cats or any(term in raw_text for term in ("linkedin", "instagram", "facebook", "telegram", "twitter", "x.com"))
    reasons: list[str] = []
    score = 0

    def combo(condition: bool, points: int, reason: str) -> None:
        nonlocal score
        if condition:
            score = max(score, points)
            reasons.append(reason)

    combo(has_aadhaar and has_phone, 35, "Critical combination: Aadhaar + phone")
    combo(has_aadhaar and has_address, 35, "Critical combination: Aadhaar + address")
    combo(has_pan and has_dob, 35, "Critical combination: PAN + DOB")
    combo(has_pan and has_phone, 30, "Critical combination: PAN + phone")
    combo(has_pan and (has_bank or has_upi), 35, "Critical combination: PAN + bank/UPI")
    combo(has_address and has_phone, 35, "Critical combination: full address + phone")
    combo(has_address and has_family, 30, "Critical combination: address + family members")
    combo((has_bank or has_upi) and has_phone, 30, "Critical combination: bank/UPI + phone")
    combo(has_dob and has_address and has_phone, 35, "Critical combination: DOB + address + phone")
    combo(has_resume and has_phone and has_address, 30, "High combination: resume + phone + address")
    combo(has_id_image and has_signature, 35, "Critical combination: ID document image + signature")
    combo(has_pdf and sum([has_aadhaar, has_pan, has_phone, has_email, has_address, has_bank, has_upi]) >= 2, 30, "High combination: public PDF + multiple identifiers")
    combo(has_breach and has_password, 35, "Critical combination: breached email + reused/exposed password")
    combo(has_email and has_bank and "old email" in raw_text, 25, "High combination: old email + active financial account")
    combo(has_phone and has_upi and ("name" in raw_text or source.get("title")), 30, "High combination: phone + UPI + public name")
    combo(has_address and has_workplace, 25, "High combination: address + workplace")
    combo(has_address and has_social, 25, "High combination: address + social profile")
    level = "critical" if score >= 35 else "high" if score >= 25 else "medium" if score else "low"
    return {"score": score, "level": level, "reasons": reasons}


def threat_model_adjustment(threat_model: list[str], text: str, categories: set[str]) -> dict[str, Any]:
    threats = set(threat_model or [])
    score = 0
    reasons: list[str] = []

    def add(condition: bool, points: int, reason: str) -> None:
        nonlocal score
        if condition:
            score = max(score, points)
            reasons.append(reason)

    identity_terms = {"identity theft", "aadhaar/pan misuse", "breach remediation"}
    stalking_terms = {"stalking/doxxing risk", "family/address exposure", "unwanted contact"}
    fraud_terms = {"financial fraud", "upi/payment misuse", "loan/fintech misuse"}
    if threats.intersection(identity_terms):
        add(bool(categories.intersection({"aadhaar_exposure", "pan_exposure", "kyc_document_exposure"})) or any(t in text for t in ("dob", "date of birth", "address")), 15, "Threat model boost: identity theft")
    if threats.intersection(stalking_terms):
        add(bool(categories.intersection({"residence_exposure", "phone_email_exposure", "social_profile"})) or any(t in text for t in ("family", "workplace", "address", "phone")), 15, "Threat model boost: stalking/doxxing")
    if threats.intersection(fraud_terms):
        add(bool(categories.intersection({"bank_or_upi_exposure", "breach_or_leak"})) or any(t in text for t in ("upi", "bank", "loan", "sim", "password")), 15, "Threat model boost: financial fraud")
    return {"score": score, "reasons": reasons}


def estimate_removability(categories: set[str], text: str) -> int:
    if categories.intersection({"court_or_public_record", "gst_mca_business_record"}) or any(term in text for term in ("court", "mca", "gst", "tax", "public record")):
        return 25
    if categories.intersection({"public_pdf_document", "social_profile", "old_account", "public_cloud_document"}):
        return 70
    if categories.intersection({"global_data_broker", "indian_local_directory"}):
        return 60
    return 50


def estimate_legal_leverage(categories: set[str], text: str) -> int:
    if categories.intersection({"court_or_public_record", "gst_mca_business_record"}) or any(term in text for term in ("court", "mca", "gst")):
        return 25
    if categories.intersection({"aadhaar_exposure", "pan_exposure", "bank_or_upi_exposure", "kyc_document_exposure", "residence_exposure"}):
        return 75
    if categories.intersection({"global_data_broker", "indian_local_directory", "public_cloud_document", "public_pdf_document"}):
        return 65
    return 50
