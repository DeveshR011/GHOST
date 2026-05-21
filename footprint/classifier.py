from __future__ import annotations

from typing import Any

from .classify import classify_source as _classify_source
from .risk import score_source

LABELS = {
    "aadhaar_exposure": "Aadhaar exposure",
    "pan_exposure": "PAN exposure",
    "bank_or_upi_exposure": "Bank/UPI exposure",
    "kyc_document_exposure": "KYC document exposure",
    "residence_exposure": "Residence/address exposure",
    "phone_email_exposure": "Phone/email exposure",
    "job_resume_exposure": "Job/resume exposure",
    "indian_local_directory": "Indian local directory",
    "property_or_rental": "Property/rental listing",
    "public_pdf_document": "Public PDF/document",
    "social_profile": "Social profile",
    "old_account": "Old account",
    "gst_mca_business_record": "Business/GST/MCA/director record",
    "court_or_public_record": "Court/legal/public record",
    "global_data_broker": "Global broker",
    "breach_or_leak": "Breach/leak",
    "unknown": "Unknown",
}


def classify_source(url: str = "", title: str = "", snippet: str = "") -> list[str]:
    return [LABELS.get(cat, cat) for cat in _classify_source(url, title, snippet)]


def risk_score(source: dict[str, Any]) -> dict[str, Any]:
    normalized = {
        "url": source.get("url", ""),
        "title": source.get("title", ""),
        "snippet": source.get("snippet", ""),
        "notes": source.get("notes", ""),
        "categories": [reverse_label(cat) for cat in source.get("categories", [])],
    }
    scored = score_source(normalized)
    return {
        "risk": scored["risk_level"].title(),
        "score": scored["risk_score"],
        "reasons": scored["reasons"],
    }


def reverse_label(label: str) -> str:
    for key, value in LABELS.items():
        if value == label:
            return key
    return label
