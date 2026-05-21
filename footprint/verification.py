from __future__ import annotations

from datetime import date, timedelta
from typing import Any

STATES = {
    "unverified",
    "source still live",
    "source changed",
    "source removed",
    "source redacted",
    "cache still live",
    "search result still live",
    "search result removed",
    "snippet still exposes data",
    "reappeared",
    "manually verified",
    "cannot verify",
}

CHECKLIST = [
    "Open original URL manually.",
    "Check cached/snippet result.",
    "Search exact name + source.",
    "Search phone/email/address fragment.",
    "Check Google result.",
    "Check Bing result.",
    "Check broker profile reappeared.",
    "Save screenshot/evidence.",
    "Set next recheck date.",
]

STATE_TO_STATUS = {
    "source removed": "removed",
    "source redacted": "redacted",
    "search result removed": "deindexed",
    "reappeared": "reappeared",
    "cannot verify": "verification_pending",
    "source still live": "needs_follow_up",
    "cache still live": "needs_follow_up",
    "snippet still exposes data": "needs_follow_up",
    "manually verified": "monitoring",
}


def checklist(record: dict[str, Any]) -> list[str]:
    return [f"{item} ({record.get('source_url') or record.get('entity_name') or record.get('id')})" for item in CHECKLIST]


def schedule_days(record: dict[str, Any], days: int) -> str:
    return (date.today() + timedelta(days=days)).isoformat()
