BROKER_FIELDS = [
    "broker_name",
    "country",
    "website",
    "opt_out_url",
    "privacy_policy_url",
    "email",
    "required_fields",
    "verification_method",
    "identity_document_required",
    "removal_type",
    "expected_response_time",
    "jurisdiction_notes",
    "manual_steps",
    "captcha_expected",
    "status",
    "last_verified",
    "notes",
]

INDIA_BROKERS = [
    {"broker_name": "Justdial", "country": "India", "removal_type": "delete/suppress/unclear", "manual_steps": "Review listing and contact official support/grievance flow."},
    {"broker_name": "Sulekha", "country": "India", "removal_type": "delete/suppress/unclear", "manual_steps": "Review listing and contact official support/grievance flow."},
    {"broker_name": "IndiaMART", "country": "India", "removal_type": "delete/suppress/unclear", "manual_steps": "Review profile/listing and request redaction where appropriate."},
    {"broker_name": "TradeIndia", "country": "India", "removal_type": "delete/suppress/unclear", "manual_steps": "Review profile/listing and request redaction where appropriate."},
]

GLOBAL_BROKERS = [
    {"broker_name": "Whitepages", "country": "US", "removal_type": "opt-out", "manual_steps": "Manual opt-out; identity verification may be required."},
    {"broker_name": "Spokeo", "country": "US", "removal_type": "opt-out", "manual_steps": "Manual opt-out; captcha may be expected."},
    {"broker_name": "BeenVerified", "country": "US", "removal_type": "opt-out", "manual_steps": "Manual opt-out; list is not exhaustive."},
]
