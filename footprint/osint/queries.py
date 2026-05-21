from __future__ import annotations

from typing import Any

INDIA_PLATFORMS = [
    "Naukri",
    "Foundit",
    "Shine",
    "Apna",
    "Internshala",
    "LinkedIn",
    "Justdial",
    "Sulekha",
    "IndiaMART",
    "TradeIndia",
    "99acres",
    "MagicBricks",
    "NoBroker",
    "Housing.com",
    "CommonFloor",
    "GST",
    "MCA",
    "Zauba",
    "Tofler",
    "court",
    "judgement",
    "PDF India",
]

GLOBAL_QUERIES = [
    '"{name}"',
    '"{name}" people search',
    '"{name}" data broker',
    '"{name}" filetype:pdf',
    'site:github.com "{email}"',
    'site:gitlab.com "{email}"',
    'site:pastebin.com "{email}"',
    'site:trello.com "{email}"',
    'site:docs.google.com "{name}"',
    'site:drive.google.com "{name}"',
    'site:s3.amazonaws.com "{name}"',
    'site:storage.googleapis.com "{name}"',
]

CATEGORY_TERMS = {
    "aadhaar": ["Aadhaar", "masked Aadhaar", "UIDAI", '"identity proof"', '"address proof"'],
    "residence": ["address", '"home address"', '"residential address"', "pincode", "rent", "tenant"],
    "bank": ["bank", "UPI", "IFSC", "passbook", "cheque", "statement", "KYC", "loan app"],
    "documents": ["filetype:pdf", "filetype:doc", "filetype:docx", "filetype:xls", "filetype:xlsx", "resume", "invoice", "certificate"],
    "code": ["site:github.com", "site:gitlab.com", "site:bitbucket.org", '".env"', '"api key"'],
}


def quote(value: str) -> str:
    return f'"{value}"'


def phone_formats(phone: str) -> list[str]:
    digits = "".join(ch for ch in phone if ch.isdigit())
    if digits.startswith("91") and len(digits) == 12:
        digits = digits[2:]
    if len(digits) != 10:
        return [phone]
    return [digits, f"+91{digits}", f"+91 {digits[:5]} {digits[5:]}", f"0{digits}"]


def generate_queries(profile: dict[str, Any], *, scope: str = "india", category: str | None = None) -> list[dict[str, str]]:
    names = [profile.get("legal_name") or profile.get("full_legal_name") or "", *profile.get("previous_names", []), *profile.get("nicknames", [])]
    names = [n for n in names if n]
    emails = profile.get("email_addresses", []) + profile.get("old_email_addresses", [])
    phones = profile.get("mobile_numbers", []) + profile.get("alternate_contact_numbers", [])
    upis = profile.get("upi_ids", [])
    usernames = profile.get("usernames", []) + profile.get("social_handles", [])
    addresses = [profile.get("current_address", ""), *profile.get("previous_addresses", [])]
    city = profile.get("city", "")
    state = profile.get("state", "")
    domains = profile.get("domains_owned", [])
    rows: list[dict[str, str]] = []

    for name in names:
        if scope in {"india", "all"}:
            base = [
                quote(name),
                f'{quote(name)} India',
                f'{quote(name)} {city}'.strip(),
                f'{quote(name)} {state}'.strip(),
                f'{quote(name)} mobile',
                f'{quote(name)} email',
                f'{quote(name)} address',
                f'{quote(name)} resume',
                f'{quote(name)} CV',
                f'{quote(name)} filetype:pdf',
                f'{quote(name)} filetype:doc',
                f'{quote(name)} filetype:docx',
                f'{quote(name)} filetype:xls',
                f'{quote(name)} filetype:xlsx',
                f'{quote(name)} Aadhaar',
                f'{quote(name)} PAN',
                f'{quote(name)} UPI',
                f'{quote(name)} bank',
                f'{quote(name)} KYC',
                f'{quote(name)} "date of birth"',
                f'{quote(name)} "father name"',
                f'{quote(name)} "address proof"',
                f'{quote(name)} "identity proof"',
            ]
            for query in base:
                rows.append(item(query, "india", "manual search, no scraping"))
            for platform in INDIA_PLATFORMS:
                rows.append(item(f'{quote(name)} {platform}', "india-platform", f"manual check for {platform} exposure"))
            for operator in [
                "site:linkedin.com/in",
                "site:naukri.com",
                "site:justdial.com",
                "site:sulekha.com",
                "site:indiamart.com",
                "site:tradeindia.com",
                "site:99acres.com",
                "site:magicbricks.com",
                "site:nobroker.in",
                "site:housing.com",
            ]:
                rows.append(item(f'{operator} {quote(name)}', "site-operator", "manual platform query"))
        if scope == "global":
            for template in GLOBAL_QUERIES:
                for email in emails or [""]:
                    rows.append(item(template.format(name=name, email=email), "global", "manual global query"))
        if category:
            for term in CATEGORY_TERMS.get(category, []):
                rows.append(item(f'{quote(name)} {term}', category, f"{category} exposure discovery"))

    for phone in phones:
        for formatted in phone_formats(phone):
            rows.append(item(quote(formatted), "exact-phone", "manual exact phone query"))
    for email in emails:
        rows.append(item(quote(email), "exact-email", "manual exact email query"))
        rows.extend(item(template.format(name=names[0] if names else "", email=email), "code-cloud", "manual public leak query") for template in GLOBAL_QUERIES if "{email}" in template)
    for upi in upis:
        rows.append(item(quote(upi), "exact-upi", "manual exact UPI query"))
    for username in usernames:
        rows.append(item(quote(username), "exact-username", "manual reverse username query"))
    for address in addresses:
        if address:
            fragment = str(address).split(",")[0]
            rows.append(item(quote(fragment), "address-fragment", "manual address fragment query"))
    for domain in domains:
        rows.append(item(quote(domain), "owned-domain", "manual owned domain footprint query"))

    return dedupe(rows)


def item(query: str, intent: str, instructions: str) -> dict[str, str]:
    return {"query": query.strip(), "risk_intent": intent, "manual_instructions": instructions}


def dedupe(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[str] = set()
    output = []
    for row in rows:
        if row["query"] and row["query"] not in seen:
            seen.add(row["query"])
            output.append(row)
    return output
