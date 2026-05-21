from __future__ import annotations

CATEGORIES = {
    "banking": "Use only for banks, insurance, tax, securities, and regulated finance.",
    "job_hunting": "Use for job portals, recruiters, resumes, and professional profiles.",
    "shopping": "Use for e-commerce, courier, loyalty, and marketplace accounts.",
    "public_social": "Use for public profiles, forums, GitHub, portfolios, and newsletters.",
    "government": "Use for government portals where email is required.",
}


def plan_aliases(current_emails: list[str]) -> list[dict[str, str]]:
    primary = current_emails[0] if current_emails else "current email"
    return [
        {"category": category, "recommended_alias": f"{category.replace('_', '-')}@your-alias-domain.example", "migration_from": primary, "notes": notes}
        for category, notes in CATEGORIES.items()
    ]
