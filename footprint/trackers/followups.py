from __future__ import annotations

from datetime import date
from typing import Any


def due(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    today = date.today().isoformat()
    return [r for r in records if r.get("follow_up_at") and r["follow_up_at"] <= today and r.get("status") not in {"removed", "redacted", "deindexed", "account_deleted", "false_positive"}]
