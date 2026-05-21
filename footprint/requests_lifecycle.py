from __future__ import annotations

from typing import Any

from .redact import redact_text
from .request_validator import validate_draft
from .workspace import Workspace, make_id, utc_now


def save_draft(ws: Workspace, source_id: str, request_type: str, draft_text: str) -> dict[str, Any]:
    validation = validate_draft(draft_text)
    rid = make_id("req")
    path = ws.root / "requests" / f"{rid}.{request_type}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(redact_text(draft_text), encoding="utf-8")
    now = utc_now()
    with ws.connect() as con:
        con.execute(
            "INSERT INTO requests(id, source_id, request_type, status, draft_path, validation_json, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?)",
            (rid, source_id, request_type, "drafted", str(path), __import__("json").dumps(validation), now, now),
        )
        con.execute(
            "INSERT INTO request_versions(id, request_id, version, draft_path, validation_json, created_at) VALUES(?,?,?,?,?,?)",
            (make_id("reqv"), rid, 1, str(path), __import__("json").dumps(validation), now),
        )
    return {"id": rid, "source_id": source_id, "request_type": request_type, "draft_path": str(path), "validation": validation}


def update_request_status(ws: Workspace, request_id: str, status: str) -> dict[str, Any]:
    now = utc_now()
    column = {
        "user_reviewed": None,
        "submitted_manually": "submitted_at",
        "response_received": "response_at",
        "escalated": "escalation_at",
        "resolved": "resolved_at",
    }.get(status)
    with ws.connect() as con:
        if column:
            con.execute(f"UPDATE requests SET status=?, {column}=?, updated_at=? WHERE id=?", (status, now, now, request_id))
        else:
            con.execute("UPDATE requests SET status=?, updated_at=? WHERE id=?", (status, now, request_id))
        row = con.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
    if not row:
        raise KeyError(request_id)
    return dict(row)


def list_requests(ws: Workspace) -> list[dict[str, Any]]:
    with ws.connect() as con:
        rows = con.execute("SELECT * FROM requests ORDER BY updated_at DESC").fetchall()
    return [dict(row) for row in rows]
