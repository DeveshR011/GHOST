from __future__ import annotations

from typing import Any

WINDOWS = {
    "urgent": {"minutes": 15, "count": 5, "risk": {"critical"}},
    "today": {"minutes": 60, "count": 12, "risk": {"critical", "high"}},
    "week": {"minutes": 180, "count": 25, "risk": {"critical", "high", "medium"}},
    "month": {"minutes": 240, "count": 50, "risk": {"critical", "high", "medium", "low"}},
}


def plan(records: list[dict[str, Any]], window: str) -> list[dict[str, Any]]:
    cfg = WINDOWS[window]
    candidates = [r for r in records if r.get("status") not in {"removed", "redacted", "deindexed", "account_deleted", "false_positive"} and r.get("risk_level") in cfg["risk"]]
    ordered = sorted(candidates, key=lambda r: (-int(r.get("risk_score", 0)), r.get("follow_up_at") or "9999"))[: cfg["count"]]
    return [
        {
            "task": r.get("title") or r.get("source_url") or r.get("entity_name") or r.get("id"),
            "risk_reduced": r.get("risk_score"),
            "estimated_effort": "15-30 min" if r.get("risk_level") in {"critical", "high"} else "10-15 min",
            "exact_next_step": r.get("next_step"),
            "required_evidence": "screenshot, URL, date, source category",
            "expected_follow_up": r.get("follow_up_at") or "schedule after request",
        }
        for r in ordered
    ]
