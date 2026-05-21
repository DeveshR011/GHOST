from __future__ import annotations


def exact_queries(email: str) -> list[str]:
    return [
        f'"{email}"',
        f'site:github.com "{email}"',
        f'site:gitlab.com "{email}"',
        f'site:pastebin.com "{email}"',
        f'site:trello.com "{email}"',
    ]


def checklist() -> list[str]:
    return [
        "Optional HIBP integration only when API key is configured.",
        "Do not send email to unknown enumeration services without approval.",
        "Search local mailbox/password-manager exports manually where user provides files.",
        "Replace exposed email with aliases where practical.",
    ]
