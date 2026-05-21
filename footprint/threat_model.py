from __future__ import annotations

from typing import Any

THREATS = [
    "general privacy",
    "identity theft",
    "financial fraud",
    "stalking/doxxing risk",
    "unwanted contact",
    "employer/recruiter visibility",
    "family/address exposure",
    "aadhaar/pan misuse",
    "upi/payment misuse",
    "loan/fintech misuse",
    "public reputation cleanup",
    "old account cleanup",
    "breach remediation",
]

FOLLOWUP_OVERRIDES = {
    "identity theft": [1, 3, 7, 14, 30],
    "financial fraud": [0, 1, 3, 7, 14, 30],
    "stalking/doxxing risk": [1, 3, 7, 14],
    "aadhaar/pan misuse": [1, 3, 7, 14, 30],
    "upi/payment misuse": [0, 1, 3, 7, 14],
}

RECOMMENDATIONS = {
    "identity theft": ["Prioritize Aadhaar/PAN/DOB/address combinations.", "Preserve evidence before takedown requests.", "Monitor breach and KYC misuse indicators."],
    "financial fraud": ["Prioritize UPI, bank, PAN, SIM-swap, loan-app, and breached email records.", "Run bank fraud checklist for critical records.", "Verify password changes and 2FA within 7 days."],
    "stalking/doxxing risk": ["Prioritize residence, phone, family, workplace, and live-location clues.", "Remove address from resumes/social profiles first.", "Check broker reappearance frequently."],
    "general privacy": ["Reduce high-visibility search and broker exposure.", "Close old accounts.", "Prefer aliases and minimized profile fields."],
}


def normalize(threats: list[str]) -> list[str]:
    allowed = {t.lower(): t for t in THREATS}
    output = []
    for threat in threats:
        key = threat.strip().lower()
        if key in allowed and allowed[key] not in output:
            output.append(allowed[key])
    return output or ["general privacy"]


def profile(threats: list[str]) -> dict[str, Any]:
    selected = normalize(threats)
    actions: list[str] = []
    followups: set[int] = set()
    for threat in selected:
        actions.extend(RECOMMENDATIONS.get(threat, []))
        followups.update(FOLLOWUP_OVERRIDES.get(threat, []))
    return {
        "threats": selected,
        "risk_adjustment": "Selected threats boost matching categories during scoring and task ordering.",
        "recommended_actions": list(dict.fromkeys(actions)),
        "follow_up_days": sorted(followups) or [7, 14, 30],
    }


def prioritize(records: list[dict[str, Any]], threats: list[str]) -> list[dict[str, Any]]:
    selected = set(normalize(threats))
    boosted = []
    for record in records:
        score = int(record.get("risk_score", 0))
        category = record.get("category", "")
        text = " ".join(str(record.get(k, "")) for k in ("title", "redacted_summary", "notes")).lower()
        if selected.intersection({"identity theft", "aadhaar/pan misuse"}) and category in {"aadhaar_exposure", "pan_exposure", "kyc_document_exposure"}:
            score += 25
        if selected.intersection({"financial fraud", "upi/payment misuse", "loan/fintech misuse"}) and (category in {"bank_or_upi_exposure", "breach_or_leak"} or any(t in text for t in ("upi", "loan", "bank"))):
            score += 25
        if selected.intersection({"stalking/doxxing risk", "family/address exposure", "unwanted contact"}) and category in {"residence_exposure", "phone_email_exposure", "social_profile"}:
            score += 25
        item = dict(record)
        item["threat_model_priority"] = min(score, 100)
        boosted.append(item)
    return sorted(boosted, key=lambda r: (-int(r.get("threat_model_priority", 0)), -int(r.get("risk_score", 0))))


def report(records: list[dict[str, Any]], threats: list[str]) -> str:
    prof = profile(threats)
    ranked = prioritize(records, threats)[:15]
    lines = ["Threat Model Report", "", "Selected threats:"]
    lines.extend(f"- {t}" for t in prof["threats"])
    lines.append("")
    lines.append("Recommended actions:")
    lines.extend(f"- {a}" for a in prof["recommended_actions"])
    lines.append("")
    lines.append("Top threat-model-prioritized records:")
    lines.extend(f"- {r.get('id')}: priority={r.get('threat_model_priority')} risk={r.get('risk_score')} {r.get('category')} {r.get('title') or r.get('source_url')}" for r in ranked)
    return "\n".join(lines)
