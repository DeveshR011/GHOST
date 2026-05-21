from __future__ import annotations

from datetime import date, timedelta
from typing import Any

from .workspace import Workspace, fingerprint_record, make_id, utc_now

RESOLVED = {"completed", "removed", "redacted", "deindexed", "false_positive"}


def task_blueprints(source: dict[str, Any]) -> list[dict[str, Any]]:
    category = source.get("category", "")
    combo = source.get("metadata", {}).get("combination_risk", {}) or {}
    risk_score = int(source.get("risk_score", 0))
    risk_level = source.get("risk_level", "low")
    due_days = 1 if risk_level == "critical" else 7 if risk_level == "high" else 14
    tasks = [
        ("preserve_evidence", "Preserve evidence: screenshot, URL, timestamp, visible data categories", 100 if risk_level == "critical" else 70),
        ("verify_source", "Manually verify whether the source is live and what data it exposes", max(risk_score, 50)),
    ]
    if category == "aadhaar_exposure" or any("Aadhaar" in reason for reason in combo.get("reasons", [])):
        tasks.append(("draft_aadhaar_request", "Draft private-entity Aadhaar deletion/replacement request", 100))
    if category in {"pan_exposure", "bank_or_upi_exposure", "kyc_document_exposure"}:
        tasks.append(("draft_financial_request", "Draft PAN/bank/KYC redaction or minimization request", 95))
    if category == "residence_exposure":
        tasks.append(("draft_residence_request", "Draft residential address redaction request", 90))
    if source.get("source_url"):
        tasks.append(("check_search_cache", "Check Google/Bing snippets and cache after source changes", 80))
    return [
        {
            "source_id": source.get("id"),
            "title": title,
            "task_type": task_type,
            "priority": priority,
            "due_at": (date.today() + timedelta(days=due_days)).isoformat(),
            "required_evidence": "screenshot, URL, timestamp, category, redacted notes",
            "expected_followup": "critical: 3/7/14/30 days; high: 7/14/30 days",
        }
        for task_type, title, priority in tasks
    ]


def ensure_tasks_for_source(ws: Workspace, source: dict[str, Any]) -> list[dict[str, Any]]:
    created = []
    with ws.connect() as con:
        for task in task_blueprints(source):
            tid = make_id("task")
            fp = fingerprint_record(task["source_id"], task["task_type"])
            con.execute(
                """
                INSERT OR IGNORE INTO tasks(
                  id, source_id, title, task_type, status, priority, due_at, required_evidence, expected_followup, created_at, fingerprint
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                """,
                (tid, task["source_id"], task["title"], task["task_type"], "open", task["priority"], task["due_at"], task["required_evidence"], task["expected_followup"], utc_now(), fp),
            )
        rows = con.execute("SELECT * FROM tasks WHERE source_id=? ORDER BY priority DESC, due_at ASC", (source.get("id"),)).fetchall()
        created = [dict(row) for row in rows]
    return created


def list_tasks(ws: Workspace, *, status: str | None = None) -> list[dict[str, Any]]:
    where = "WHERE status=?" if status else ""
    params = [status] if status else []
    with ws.connect() as con:
        rows = con.execute(f"SELECT * FROM tasks {where} ORDER BY status='completed', priority DESC, due_at ASC", params).fetchall()
    return [dict(row) for row in rows]


def next_tasks(ws: Workspace, limit: int = 10) -> list[dict[str, Any]]:
    with ws.connect() as con:
        rows = con.execute("SELECT * FROM tasks WHERE status NOT IN ('completed','cancelled') ORDER BY priority DESC, due_at ASC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]


def complete_task(ws: Workspace, task_id: str) -> dict[str, Any]:
    now = utc_now()
    with ws.connect() as con:
        con.execute("UPDATE tasks SET status='completed', completed_at=? WHERE id=?", (now, task_id))
        row = con.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
    if not row:
        raise KeyError(task_id)
    return dict(row)
