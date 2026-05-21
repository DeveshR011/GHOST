from __future__ import annotations

import json
from typing import Any

from .workspace import Workspace


class SourceRepo:
    def __init__(self, ws: Workspace) -> None:
        self.ws = ws

    def list(self, *, status: str | None = None, critical: bool = False) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if status:
            clauses.append("status=?")
            params.append(status)
        if critical:
            clauses.append("risk_level='critical'")
        where = "WHERE " + " AND ".join(clauses) if clauses else ""
        with self.ws.connect() as con:
            rows = con.execute(f"SELECT * FROM sources {where} ORDER BY risk_score DESC, updated_at DESC", params).fetchall()
        return [self._row(row) for row in rows]

    def get(self, source_id: str) -> dict[str, Any] | None:
        with self.ws.connect() as con:
            row = con.execute("SELECT * FROM sources WHERE id=?", (source_id,)).fetchone()
        return self._row(row) if row else None

    def _row(self, row) -> dict[str, Any]:
        data = dict(row)
        data["combination_risk"] = json.loads(data.get("combination_risk_json") or "{}")
        data["source_quality"] = json.loads(data.get("source_quality_json") or "{}")
        data.pop("combination_risk_json", None)
        data.pop("source_quality_json", None)
        data["type"] = "source"
        return data


class EvidenceRepo:
    def __init__(self, ws: Workspace) -> None:
        self.ws = ws

    def list(self, source_id: str | None = None) -> list[dict[str, Any]]:
        where = "WHERE source_id=?" if source_id else ""
        params = [source_id] if source_id else []
        with self.ws.connect() as con:
            rows = con.execute(f"SELECT * FROM evidence {where} ORDER BY captured_at DESC", params).fetchall()
        return [dict(row) for row in rows]


class FollowupRepo:
    def __init__(self, ws: Workspace) -> None:
        self.ws = ws

    def list(self, source_id: str | None = None) -> list[dict[str, Any]]:
        where = "WHERE source_id=?" if source_id else ""
        params = [source_id] if source_id else []
        with self.ws.connect() as con:
            rows = con.execute(f"SELECT * FROM followups {where} ORDER BY due_at ASC", params).fetchall()
        return [dict(row) for row in rows]


class RequestRepo:
    def __init__(self, ws: Workspace) -> None:
        self.ws = ws

    def get(self, request_id: str) -> dict[str, Any] | None:
        with self.ws.connect() as con:
            row = con.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
        return dict(row) if row else None

    def versions(self, request_id: str) -> list[dict[str, Any]]:
        with self.ws.connect() as con:
            rows = con.execute("SELECT * FROM request_versions WHERE request_id=? ORDER BY version", (request_id,)).fetchall()
        return [dict(row) for row in rows]
