from __future__ import annotations

from typing import Any

BASE = {
    "evidence_to_collect": ["URL", "screenshot", "date/time", "visible personal data categories", "search query or referring source"],
    "follow_up_schedule": ["3/7/14/30 days for critical", "7/14/30 days for high", "30/60/90 days for reappearance-prone brokers"],
    "verification_steps": ["Open source manually", "check search snippet/cache", "save confirmation", "schedule recheck"],
    "reappearance_monitoring": ["Compare normalized URL", "compare snippet/title/hash", "check broker/search reappearance"],
    "limitations": ["No guaranteed deletion", "public/legal/regulated records may remain", "no auto-submission"],
}

PLAYBOOK_IDS = [
    "aadhaar-public-exposure",
    "pan-public-exposure",
    "residential-address-exposed",
    "phone-number-exposed",
    "upi-id-exposed",
    "bank-document-exposed",
    "kyc-document-exposed",
    "resume-cv-exposed",
    "job-portal-cleanup",
    "local-directory-cleanup",
    "property-rental-listing-cleanup",
    "fintech-loan-app-cleanup",
    "telecom-kyc-app-cleanup",
    "public-pdf-document-cleanup",
    "cloud-document-public-leak",
    "github-code-leak",
    "social-profile-cleanup",
    "cyber-financial-fraud-response",
    "breached-email-response",
    "google-result-cleanup",
    "bing-result-cleanup",
    "global-data-broker-optout",
    "old-account-deletion",
    "domain-whois-privacy-cleanup",
    "public-image-reverse-image-cleanup",
    "breach-remediation",
    "password-manager-account-inventory-cleanup",
]

def infer_request(pid: str) -> str:
    if "aadhaar" in pid:
        return "aadhaar_copy_deletion_from_private_entity"
    if "pan" in pid:
        return "pan_redaction_from_public_page"
    if "address" in pid or "property" in pid:
        return "residence_address_redaction"
    if "bank" in pid or "kyc" in pid:
        return "bank_kyc_data_minimization"
    if "google" in pid or "bing" in pid:
        return "search_engine_deindex_after_source_removal"
    if "broker" in pid:
        return "global_broker_optout"
    if "account" in pid or "portal" in pid:
        return "generic_privacy_request"
    return "generic_privacy_request"


def infer_escalation(pid: str) -> list[str]:
    if "bank" in pid or "financial" in pid:
        return ["bank grievance", "cybercrime complaint if fraud occurred", "RBI Ombudsman note/manual tracking"]
    if "aadhaar" in pid:
        return ["UIDAI complaint/reference", "company privacy/grievance contact"]
    if "google" in pid or "bing" in pid:
        return ["search engine removal appeal"]
    return ["platform grievance officer", "company privacy contact", "DPDP grievance where applicable"]


PLAYBOOKS: dict[str, dict[str, Any]] = {}
for pid in PLAYBOOK_IDS:
    title = pid.replace("-", " ").title()
    PLAYBOOKS[pid] = {
        "id": pid,
        "title": title,
        "discovery_steps": ["Generate relevant manual queries", "Import confirmed results", "Classify and risk-score source"],
        "evidence_to_collect": BASE["evidence_to_collect"],
        "removal_request_type": infer_request(pid),
        "escalation_path": infer_escalation(pid),
        "follow_up_schedule": BASE["follow_up_schedule"],
        "verification_steps": BASE["verification_steps"],
        "reappearance_monitoring": BASE["reappearance_monitoring"],
        "limitations": BASE["limitations"],
    }


def list_playbooks() -> list[dict[str, str]]:
    return [{"id": pid, "title": pb["title"]} for pid, pb in PLAYBOOKS.items()]


def get_playbook(pid: str) -> dict[str, Any]:
    if pid not in PLAYBOOKS:
        raise KeyError(pid)
    return PLAYBOOKS[pid]
