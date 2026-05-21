from __future__ import annotations

from collections import defaultdict
from typing import Any
from urllib.parse import urlparse


def cluster_accounts(accounts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    clusters: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for account in accounts:
        identifier = (account.get("account_identifier") or account.get("entity_name") or "").lower()
        domain = account.get("domain") or urlparse(account.get("source_url", "")).netloc.lower()
        key = identifier or domain or account.get("platform", "unknown")
        clusters[key].append(account)
    output = []
    for key, rows in clusters.items():
        recommendation = "delete unused accounts"
        if any(term in " ".join(str(r.get("platform", "")).lower() for r in rows) for term in ("bank", "finance", "insurance", "tax")):
            recommendation = "keep if legally/financially needed; harden and minimize profile"
        elif len(rows) > 3:
            recommendation = "change email alias and delete/anonymize old accounts"
        output.append({"cluster": key, "count": len(rows), "recommendation": recommendation, "accounts": rows})
    return sorted(output, key=lambda row: row["count"], reverse=True)
