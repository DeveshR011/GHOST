from __future__ import annotations

from typing import Any

SUBSCORES = {
    "identity_exposure": {"aadhaar_exposure", "pan_exposure", "kyc_document_exposure"},
    "financial_exposure": {"bank_or_upi_exposure", "fintech_or_loan_app"},
    "residence_exposure": {"residence_exposure", "property_or_rental"},
    "contact_exposure": {"phone_email_exposure", "social_profile"},
    "breach_exposure": {"breach_or_leak"},
    "search_visibility": {"search_engine_result"},
    "broker_visibility": {"global_data_broker", "indian_local_directory"},
    "account_sprawl": {"old_account"},
    "document_exposure": {"public_pdf_document", "public_cloud_document", "image_media_exposure"},
    "reappearance_risk": {"global_data_broker", "indian_local_directory", "breach_or_leak"},
}

RESOLVED = {"removed", "redacted", "suppressed", "deindexed", "account_deleted", "false_positive"}


def attack_surface(records: list[dict[str, Any]]) -> dict[str, Any]:
    open_records = [r for r in records if r.get("status") not in RESOLVED]
    subs: dict[str, int] = {}
    reasons: list[str] = []
    for name, cats in SUBSCORES.items():
        relevant = [r for r in open_records if r.get("category") in cats or set(r.get("metadata", {}).get("categories", [])).intersection(cats)]
        score = min(100, sum(int(r.get("risk_score", 0)) for r in relevant) // max(1, len(relevant)) if relevant else 0)
        if relevant:
            score = min(100, score + min(30, len(relevant) * 5))
            reasons.extend(f"{name}: {r.get('id')} {r.get('category')} risk={r.get('risk_score')}" for r in relevant[:3])
        subs[name] = score
    current = min(100, sum(subs.values()) // len(subs) if subs else 0)
    fastest = sorted(open_records, key=lambda r: (int(r.get("metadata", {}).get("source_quality", {}).get("removability", 50)), int(r.get("risk_score", 0))), reverse=True)[:10]
    return {
        "score": current,
        "subscores": subs,
        "top_reasons": reasons[:10],
        "fastest_ways_to_reduce": [{"id": r.get("id"), "risk": r.get("risk_score"), "next_step": r.get("next_step")} for r in fastest],
        "highest_risk_unresolved": sorted(open_records, key=lambda r: int(r.get("risk_score", 0)), reverse=True)[:10],
    }
