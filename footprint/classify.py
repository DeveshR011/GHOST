from __future__ import annotations

import re
from typing import Any

from .redact import AADHAAR_COMPACT_RE, AADHAAR_SPACED_RE, EMAIL_RE, IFSC_RE, MOBILE_RE, PAN_RE, UPI_RE
from .risk import score_source

# Higher number = higher priority when selecting primary category
CATEGORY_PRIORITY = {
    "aadhaar_exposure": 100,
    "pan_exposure": 90,
    "bank_or_upi_exposure": 85,
    "kyc_document_exposure": 80,
    "breach_or_leak": 75,
    "residence_exposure": 70,
    "phone_email_exposure": 65,
    "fintech_or_loan_app": 60,
    "telecom_or_kyc": 55,
    "job_resume_exposure": 50,
    "code_repository": 48,
    "public_pdf_document": 45,
    "public_cloud_document": 42,
    "image_media_exposure": 40,
    "social_profile": 38,
    "indian_local_directory": 35,
    "property_or_rental": 33,
    "gst_mca_business_record": 30,
    "court_or_public_record": 28,
    "global_data_broker": 25,
    "old_account": 20,
    "search_engine_result": 15,
    "domain_whois_dns": 10,
    "unknown": 0,
}

CATEGORIES = {
    "aadhaar_exposure",
    "pan_exposure",
    "bank_or_upi_exposure",
    "kyc_document_exposure",
    "residence_exposure",
    "phone_email_exposure",
    "job_resume_exposure",
    "indian_local_directory",
    "property_or_rental",
    "fintech_or_loan_app",
    "telecom_or_kyc",
    "public_pdf_document",
    "public_cloud_document",
    "social_profile",
    "old_account",
    "gst_mca_business_record",
    "court_or_public_record",
    "search_engine_result",
    "global_data_broker",
    "breach_or_leak",
    "code_repository",
    "domain_whois_dns",
    "image_media_exposure",
    "unknown",
}

INDIAN_DIRECTORIES = ("justdial", "sulekha", "indiamart", "tradeindia")
PROPERTY_SITES = ("99acres", "magicbricks", "nobroker", "housing.com", "commonfloor")
JOB_SITES = ("naukri", "foundit", "monster", "shine", "apna", "internshala", "linkedin", "indeed")
GLOBAL_BROKERS = ("whitepages", "spokeo", "beenverified", "peoplefinders", "truepeoplesearch", "intelius")
CLOUD_SITES = ("docs.google.com", "drive.google.com", "dropbox.com", "onedrive.live.com", "icloud.com", "notion.site", "trello.com", "s3.amazonaws.com", "storage.googleapis.com")
CODE_SITES = ("github.com", "gitlab.com", "bitbucket.org", "gist.github.com")
FINTECH_TERMS = ("loan app", "bnpl", "wallet", "paytm", "phonepe", "gpay", "demat", "trading", "mutual fund", "insurance")


def classify_source(url: str = "", title: str = "", snippet: str = "", notes: str = "", metadata: dict[str, Any] | None = None) -> list[str]:
    meta_text = " ".join(str(v) for v in (metadata or {}).values())
    raw = f"{url} {title} {snippet} {notes} {meta_text}"
    text = raw.lower()
    cats: set[str] = set()

    if AADHAAR_SPACED_RE.search(raw) or AADHAAR_COMPACT_RE.search(raw) or "aadhaar" in text or "uidai" in text:
        cats.add("aadhaar_exposure")
    if PAN_RE.search(raw) or "permanent account number" in text or re.search(r"\bPAN\b", raw) or re.search(r"\bpan\s*(?:card|number|no\.?)\b", text):
        cats.add("pan_exposure")
    if IFSC_RE.search(raw) or UPI_RE.search(raw) or any(term in text for term in ("upi", "bank account", "passbook", "cheque", "statement", "ifsc")):
        cats.add("bank_or_upi_exposure")
    if any(term in text for term in ("kyc", "ckyc", "kra", "address proof", "identity proof", "id proof")):
        cats.add("kyc_document_exposure")
    if any(term in text for term in ("residence", "home address", "flat no", "house no", "pincode", "pin code")) or re.search(r"\b(?:residential|current|permanent|postal|mailing|home)\s+address\b", text):
        cats.add("residence_exposure")
    if MOBILE_RE.search(raw) or EMAIL_RE.search(raw) or any(term in text for term in ("mobile", "phone", "email")):
        cats.add("phone_email_exposure")
    if any(site in text for site in JOB_SITES) or any(term in text for term in ("resume", "curriculum vitae", " cv ", "job profile")):
        cats.add("job_resume_exposure")
    if any(site in text for site in INDIAN_DIRECTORIES):
        cats.add("indian_local_directory")
    if any(site in text for site in PROPERTY_SITES) or any(term in text for term in ("rental", "tenant", "landlord", "property listing")):
        cats.add("property_or_rental")
    if any(term in text for term in FINTECH_TERMS):
        cats.add("fintech_or_loan_app")
    if any(term in text for term in ("telecom", "sim kyc", "mobile kyc")):
        cats.add("telecom_or_kyc")
    if any(text.endswith(ext) or ext in text for ext in (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".txt")) or "filetype:" in text:
        cats.add("public_pdf_document")
    if any(site in text for site in CLOUD_SITES):
        cats.add("public_cloud_document")
    if any(site in text for site in ("facebook", "instagram", "x.com", "twitter.com", "telegram", "linkedin.com", "reddit", "quora")):
        cats.add("social_profile")
    if any(term in text for term in ("old account", "unused account", "profile deletion")):
        cats.add("old_account")
    if any(term in text for term in ("gst", "mca", "director", "cin", "zauba", "tofler", "company master")):
        cats.add("gst_mca_business_record")
    if any(term in text for term in ("court", "judgement", "judgment", "tribunal", "ecourts", "case status")):
        cats.add("court_or_public_record")
    if any(term in text for term in ("google result", "bing result", "search result", "cached snippet", "outdated content")):
        cats.add("search_engine_result")
    if any(site in text for site in GLOBAL_BROKERS) or "people search" in text or "data broker" in text:
        cats.add("global_data_broker")
    if any(term in text for term in ("breach", "leak", "dump", "pastebin", "combo list")):
        cats.add("breach_or_leak")
    if any(site in text for site in CODE_SITES) or any(term in text for term in (".env", "api key", "secret", "config leak")):
        cats.add("code_repository")
    if any(term in text for term in ("whois", "rdap", "dns", "certificate transparency", "crt.sh")):
        cats.add("domain_whois_dns")
    if any(text.endswith(ext) or ext in text for ext in (".jpg", ".jpeg", ".png", ".webp", ".heic", ".tiff", ".gif")) or any(term in text for term in ("screenshot", "photo", "image", "exif")):
        cats.add("image_media_exposure")

    return sorted(cats) or ["unknown"]


def classify_and_score(source: dict[str, Any]) -> dict[str, Any]:
    cats = classify_source(
        source.get("url") or source.get("source_url", ""),
        source.get("title", ""),
        source.get("snippet", ""),
        source.get("notes", ""),
        source.get("metadata", {}),
    )
    result = dict(source)
    result["categories"] = cats
    # Pick highest-priority category instead of alphabetical first
    result["category"] = max(cats, key=lambda c: CATEGORY_PRIORITY.get(c, 0))
    result.update(score_source(result))
    result.setdefault("metadata", {})
    result["metadata"]["combination_risk"] = result.get("combination_risk")
    result["metadata"]["source_quality"] = result.get("source_quality")
    return result
