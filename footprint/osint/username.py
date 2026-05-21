def permutations(username: str) -> list[str]:
    base = username.strip().lstrip("@")
    values = {base, base.lower(), base.replace(".", ""), base.replace("_", ""), base.replace("-", "")}
    return sorted(v for v in values if v)


def checklist() -> list[str]:
    return [
        "Manually check user-approved social, forum, and developer sites.",
        "Do not brute force, attempt logins, or enumerate private services.",
        "Track account deletion, anonymization, or privacy-hardening status.",
    ]
