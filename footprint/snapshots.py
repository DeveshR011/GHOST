from __future__ import annotations

import json
from typing import Any

from .reports import monthly_report
from .score import attack_surface
from .workspace import Workspace, make_id, utc_now


def create_snapshot(ws: Workspace, period: str) -> dict[str, Any]:
    records = ws.list_records()
    score = attack_surface(records)["score"]
    report = monthly_report({"records": records}, redacted=True)
    sid = make_id("snap")
    path = ws.root / "reports" / f"{period}.monthly.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report, encoding="utf-8")
    data = {"record_count": len(records), "categories": category_counts(records)}
    with ws.connect() as con:
        con.execute(
            "INSERT INTO snapshots(id, period, score, report_path, data_json, created_at) VALUES(?,?,?,?,?,?)",
            (sid, period, score, str(path), json.dumps(data), utc_now()),
        )
    return {"id": sid, "period": period, "score": score, "report_path": str(path), "data": data}


def category_counts(records: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in records:
        counts[record.get("category", "unknown")] = counts.get(record.get("category", "unknown"), 0) + 1
    return counts


def diff_snapshots(ws: Workspace, from_period: str, to_period: str) -> dict[str, Any]:
    with ws.connect() as con:
        rows = con.execute("SELECT * FROM snapshots WHERE period IN (?,?) ORDER BY period", (from_period, to_period)).fetchall()
    snaps = {row["period"]: dict(row) for row in rows}
    if from_period not in snaps or to_period not in snaps:
        return {"error": "snapshot missing", "available": list(snaps)}
    old = json.loads(snaps[from_period]["data_json"])
    new = json.loads(snaps[to_period]["data_json"])
    old_cats = old.get("categories", {})
    new_cats = new.get("categories", {})
    cats = sorted(set(old_cats) | set(new_cats))
    return {
        "from": from_period,
        "to": to_period,
        "score_delta": snaps[to_period]["score"] - snaps[from_period]["score"],
        "record_delta": new.get("record_count", 0) - old.get("record_count", 0),
        "categories": {cat: new_cats.get(cat, 0) - old_cats.get(cat, 0) for cat in cats},
    }
