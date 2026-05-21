INDIA_CHECKLIST = [
    "Use masked Aadhaar instead of unmasked Aadhaar where accepted.",
    "Use VID where accepted.",
    "Keep Aadhaar biometrics locked if not actively needed.",
    "Avoid sending Aadhaar/PAN over WhatsApp/email unless necessary.",
    "Watermark ID documents with purpose/date/entity before sharing.",
    "Use city-only address on resumes and job portals.",
    "Use separate email aliases for banking, shopping, job hunting, and public accounts.",
    "Avoid phone-number-based public UPI IDs where possible.",
    "Restrict WhatsApp/Telegram profile visibility.",
    "Remove phone/address from social profiles.",
    "Close unused fintech/loan/wallet/trading accounts.",
    "Audit public Google Drive/Docs links.",
    "Strip EXIF metadata before uploading images.",
    "Use WHOIS privacy for domains.",
    "Avoid publishing invoices/courier labels/screenshots.",
]

DOCUMENT_SHARING = [
    "Use masked Aadhaar where accepted.",
    "Add purpose-specific watermark: For verification by [Entity] only, [Date].",
    "Avoid sharing unmasked Aadhaar.",
    "Avoid unsecured channels.",
    "Track who received which document.",
    "Request deletion after verification where appropriate.",
    "Store evidence of submission.",
    "Follow up for deletion.",
    "Some entities may reject modified documents.",
]


def checklist(kind: str = "india") -> list[str]:
    if kind == "document-sharing":
        return DOCUMENT_SHARING
    return INDIA_CHECKLIST
