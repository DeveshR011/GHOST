from __future__ import annotations

from typing import Any

DEFAULT_COUNTRY = "India"

PROFILE_FIELDS = {
    "identity": ["legal_name", "previous_names", "nicknames", "date_of_birth", "gender", "city", "state", "country"],
    "contact": ["mobile_numbers", "email_addresses", "current_address", "previous_addresses", "alternate_contact_numbers"],
    "india_identifiers": ["aadhaar_last4", "aadhaar_full", "pan_last4_or_masked", "pan_full", "passport_ref", "voter_id_ref", "driving_licence_ref"],
    "financial_kyc": ["banks_used", "bank_account_last4", "ifsc", "upi_ids", "wallet_apps", "bnpl_apps", "loan_apps", "trading_demat_apps", "mutual_fund_platforms", "insurance_providers", "ckyc_kra_notes"],
    "online_identity": ["usernames", "social_handles", "social_profile_urls", "job_portals", "old_email_addresses", "domains_owned", "code_usernames", "public_cloud_accounts", "old_websites_blogs_forums"],
    "business_public": ["company_director_references", "gst_references", "mca_references", "professional_listings", "property_rental_portals"],
}

FULL_PRIVATE_FIELDS = {"aadhaar_full", "pan_full", "ifsc", "date_of_birth", "current_address", "previous_addresses"}


def merge_profile(existing: dict[str, Any], updates: dict[str, Any], *, allow_full_private: bool = False) -> dict[str, Any]:
    result = dict(existing)
    for key, value in updates.items():
        if value in (None, "", []):
            continue
        if key in FULL_PRIVATE_FIELDS and not allow_full_private and key not in {"date_of_birth", "current_address", "previous_addresses"}:
            continue
        result[key] = value
    result.setdefault("country", DEFAULT_COUNTRY)
    return result


def delete_field(profile: dict[str, Any], field: str) -> dict[str, Any]:
    updated = dict(profile)
    updated.pop(field, None)
    return updated
