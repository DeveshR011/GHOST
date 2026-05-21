from __future__ import annotations

from datetime import date, timedelta
from typing import Any

SCHEDULES = {
    "critical": [3, 7, 14, 30],
    "high": [7, 14, 30],
    "medium": [14, 30, 60],
    "low": [30, 90],
}


def schedule_for(record: dict[str, Any]) -> list[int]:
    rtype = record.get("type")
    category = record.get("category")
    if rtype == "broker" or category in {"global_data_broker", "indian_local_directory"}:
        return [30, 60, 90]
    if rtype == "search_cleanup" or category == "search_engine_result":
        return [7, 14, 30]
    if rtype == "breach" or category == "breach_or_leak":
        return [0, 7, 30]
    return SCHEDULES.get(record.get("risk_level", "low"), SCHEDULES["low"])


def create_followups(record: dict[str, Any]) -> list[dict[str, Any]]:
    today = date.today()
    return [
        {
            "id": f"fu_{record.get('id')}_{days}",
            "record_id": record.get("id"),
            "due_at": (today + timedelta(days=days)).isoformat(),
            "status": "open",
            "summary": f"Recheck {record.get('id')} after {days} days",
        }
        for days in schedule_for(record)
    ]


def due_followups(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    today = date.today().isoformat()
    return [r for r in records if r.get("type") == "followup" and r.get("status") != "completed" and (r.get("follow_up_at") or r.get("metadata", {}).get("due_at") or "9999") <= today]
