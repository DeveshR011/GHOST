from __future__ import annotations

import csv
from pathlib import Path

PASSWORD_FIELDS = {"password", "passwd", "pass", "otp", "totp", "notes"}


def import_password_manager_csv(path: str | Path) -> list[dict[str, str]]:
    accounts: list[dict[str, str]] = []
    with Path(path).open(newline="", encoding="utf-8-sig") as handle:
        for row in csv.DictReader(handle):
            clean = {k: v for k, v in row.items() if k and k.lower() not in PASSWORD_FIELDS}
            accounts.append(
                {
                    "platform": clean.get("name") or clean.get("title") or clean.get("url") or "unknown",
                    "account_identifier": clean.get("username") or clean.get("login") or clean.get("email") or "",
                    "url": clean.get("url") or clean.get("website") or "",
                }
            )
    return accounts
