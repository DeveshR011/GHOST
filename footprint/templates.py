from __future__ import annotations

from typing import Any

from .redact import redact_data, redact_text

TEMPLATE_TYPES = {
    "india_dpdp_access": "India DPDP access request",
    "india_dpdp_correction": "India DPDP correction request",
    "india_dpdp_completion": "India DPDP completion request",
    "india_dpdp_updating": "India DPDP updating request",
    "india_dpdp_erasure": "India DPDP erasure request",
    "india_dpdp_consent_withdrawal": "India DPDP consent withdrawal request",
    "india_dpdp_grievance": "India DPDP grievance request",
    "aadhaar_copy_deletion_from_private_entity": "Aadhaar copy deletion/replacement request",
    "pan_redaction_from_public_page": "PAN redaction request",
    "residence_address_redaction": "Residence address redaction request",
    "bank_kyc_data_minimization": "Bank/KYC data minimization request",
    "fintech_account_deletion": "Fintech account deletion request",
    "loan_app_account_deletion": "Loan app account deletion request",
    "job_portal_profile_deletion": "Job portal profile deletion request",
    "property_listing_redaction": "Property listing redaction request",
    "local_directory_removal": "Local directory removal request",
    "public_pdf_redaction": "Public PDF redaction request",
    "search_engine_deindex_after_source_removal": "Search engine deindex request after source removal",
    "global_broker_optout": "Global broker opt-out request",
    "gdpr_erasure": "GDPR erasure request",
    "ccpa_deletion": "CCPA deletion request",
    "generic_privacy_request": "Generic privacy request",
    "follow_up": "Follow-up request",
    "escalation": "Escalation request",
}

DPDP_ALIAS = {
    "access": "india_dpdp_access",
    "correction": "india_dpdp_correction",
    "completion": "india_dpdp_completion",
    "updating": "india_dpdp_updating",
    "erasure": "india_dpdp_erasure",
    "consent-withdrawal": "india_dpdp_consent_withdrawal",
    "grievance": "india_dpdp_grievance",
    "follow-up": "follow_up",
    "escalation": "escalation",
}

ACTION_BY_TYPE = {
    "india_dpdp_access": "provide access to the personal data you process about me, including purposes and source of collection",
    "india_dpdp_correction": "correct inaccurate personal data",
    "india_dpdp_completion": "complete incomplete personal data",
    "india_dpdp_updating": "update outdated personal data",
    "india_dpdp_erasure": "erase, suppress, anonymize, or deindex the personal data where lawful and no retention obligation applies",
    "india_dpdp_consent_withdrawal": "withdraw my consent and stop processing personal data that depends on consent",
    "india_dpdp_grievance": "treat this as a grievance and provide a dated resolution",
    "aadhaar_copy_deletion_from_private_entity": "delete or replace any unmasked Aadhaar copy with masked Aadhaar where lawful and accepted",
    "pan_redaction_from_public_page": "redact my PAN from the public page and associated snippets",
    "residence_address_redaction": "remove or redact my residential address and personal contact information",
    "bank_kyc_data_minimization": "minimize, suppress, or redact exposed bank/KYC data where lawful; I understand regulated retention may apply",
    "fintech_account_deletion": "delete or deactivate my unused account and erase non-retained personal data where lawful",
    "loan_app_account_deletion": "delete or deactivate my unused loan-app account and erase non-retained personal data where lawful",
    "job_portal_profile_deletion": "delete, hide, or anonymize my job profile and resume data",
    "property_listing_redaction": "redact personal contact details and residential address from the property/rental listing",
    "local_directory_removal": "remove or suppress my personal listing from the directory",
    "public_pdf_redaction": "remove, replace, or redact the public document containing my personal data",
    "search_engine_deindex_after_source_removal": "remove outdated cached/snippet content after the source has been changed or removed",
    "global_broker_optout": "opt me out, suppress, or delete my listing according to your privacy process",
    "gdpr_erasure": "erase personal data where GDPR applies and no lawful retention basis remains",
    "ccpa_deletion": "delete personal information where CCPA/CPRA applies and no exception applies",
    "generic_privacy_request": "delete, correct, suppress, or minimize my personal data as appropriate",
    "follow_up": "provide a status update and completion date for my earlier request",
    "escalation": "escalate this unresolved request to the grievance officer or responsible privacy contact",
}


def _profile_bits(profile: dict[str, Any]) -> tuple[str, str]:
    safe = redact_data(profile)
    name = safe.get("legal_name") or safe.get("full_legal_name") or "[your name]"
    emails = safe.get("email_addresses") or ["[your contact email]"]
    return str(name), str(emails[0])


def request_draft(profile: dict[str, Any], source: dict[str, Any], template_type: str) -> str:
    template_type = DPDP_ALIAS.get(template_type, template_type)
    title = TEMPLATE_TYPES.get(template_type, "Privacy request")
    action = ACTION_BY_TYPE.get(template_type, "take the requested privacy action")
    name, email = _profile_bits(profile)
    safe_source = redact_data(source)
    url = safe_source.get("source_url") or safe_source.get("url") or safe_source.get("entity_name") or safe_source.get("id") or "[exact URL/source identifier]"
    categories = safe_source.get("categories") or [safe_source.get("category", "personal data")]
    if isinstance(categories, list):
        category_text = ", ".join(str(c) for c in categories)
    else:
        category_text = str(categories)

    draft = f"""Subject: {title}

Review before sending.

Hello,

I am an Indian resident contacting you about personal data associated with me.

Name: {name}
Contact email: {email}
Exact URL/source/account identifier: {url}
Personal data categories involved: {category_text}

Requested action:
Please {action}. Please confirm once completed, or explain the specific legal basis if you believe retention is required.

If this request concerns India Digital Personal Data Protection Act, 2023 obligations, please route it to your responsible privacy or grievance contact. If identity verification is necessary, I can provide appropriately redacted proof through a suitable channel.

Do not attach unmasked Aadhaar/PAN unless absolutely required. Do not include full bank account details, IFSC, or unnecessary identity documents in ordinary email.

Regards,
{name}
"""
    return redact_text(draft)


def dpdp_request(profile: dict[str, Any], source: dict[str, Any], request_type: str) -> str:
    return request_draft(profile, source, DPDP_ALIAS.get(request_type, request_type))


def residence_request(profile: dict[str, Any], source: dict[str, Any]) -> str:
    return request_draft(profile, source, "residence_address_redaction")


def account_delete_request(profile: dict[str, Any], account: dict[str, Any]) -> str:
    category = str(account.get("category", "")).lower()
    if "loan" in category:
        template = "loan_app_account_deletion"
    elif "fintech" in category or "wallet" in category or "bnpl" in category:
        template = "fintech_account_deletion"
    elif "job" in category:
        template = "job_portal_profile_deletion"
    else:
        template = "generic_privacy_request"
    source = dict(account)
    source["source_url"] = account.get("url") or account.get("account_identifier") or account.get("platform")
    return request_draft(profile, source, template)
