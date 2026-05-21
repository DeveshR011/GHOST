from __future__ import annotations

import difflib
import json
from pathlib import Path
from typing import Any

from .request_validator import validate_draft
from .requests_lifecycle import update_request_status
from .workspace import Workspace, make_id, utc_now


def open_request(ws: Workspace, request_id: str) -> dict[str, Any]:
    with ws.connect() as con:
        row = con.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
    if not row:
        raise KeyError(request_id)
    data = dict(row)
    path = Path(data["draft_path"])
    data["draft_text"] = path.read_text(encoding="utf-8") if path.exists() else ""
    data["validation"] = json.loads(data.get("validation_json") or "{}")
    return data


def review_request(ws: Workspace, request_id: str) -> dict[str, Any]:
    data = open_request(ws, request_id)
    validation = validate_draft(data.get("draft_text", ""))
    update_request_status(ws, request_id, "user_reviewed")
    return {"request": data, "validation": validation}


def approve_manual(ws: Workspace, request_id: str) -> dict[str, Any]:
    return update_request_status(ws, request_id, "user_reviewed")


def mark_submitted(ws: Workspace, request_id: str) -> dict[str, Any]:
    return update_request_status(ws, request_id, "submitted_manually")


def save_version(ws: Workspace, request_id: str, draft_text: str) -> dict[str, Any]:
    request = open_request(ws, request_id)
    with ws.connect() as con:
        current = con.execute("SELECT COALESCE(MAX(version), 0) FROM request_versions WHERE request_id=?", (request_id,)).fetchone()[0]
    version = int(current) + 1
    vid = make_id("reqv")
    path = ws.root / "requests" / f"{request_id}.v{version}.md"
    path.write_text(draft_text, encoding="utf-8")
    validation = validate_draft(draft_text)
    with ws.connect() as con:
        con.execute(
            "INSERT INTO request_versions(id, request_id, version, draft_path, validation_json, created_at) VALUES(?,?,?,?,?,?)",
            (vid, request_id, version, str(path), json.dumps(validation), utc_now()),
        )
        con.execute("UPDATE requests SET draft_path=?, validation_json=?, updated_at=? WHERE id=?", (str(path), json.dumps(validation), utc_now(), request_id))
    return {"id": vid, "request_id": request_id, "version": version, "draft_path": str(path), "validation": validation, "previous_path": request["draft_path"]}


def diff_versions(ws: Workspace, request_id: str, old_version: int | None = None, new_version: int | None = None) -> str:
    versions = []
    with ws.connect() as con:
        rows = con.execute("SELECT * FROM request_versions WHERE request_id=? ORDER BY version", (request_id,)).fetchall()
        versions = [dict(row) for row in rows]
    if len(versions) < 2:
        return "Need at least two saved versions to diff."
    old = next((v for v in versions if v["version"] == old_version), versions[-2])
    new = next((v for v in versions if v["version"] == new_version), versions[-1])
    old_text = Path(old["draft_path"]).read_text(encoding="utf-8").splitlines()
    new_text = Path(new["draft_path"]).read_text(encoding="utf-8").splitlines()
    return "\n".join(difflib.unified_diff(old_text, new_text, fromfile=f"v{old['version']}", tofile=f"v{new['version']}", lineterm=""))
