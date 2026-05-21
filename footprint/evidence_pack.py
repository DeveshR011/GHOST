from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .redact import redact_data
from .repositories import EvidenceRepo, FollowupRepo
from .requests_lifecycle import list_requests
from .workspace import Workspace, utc_now


def build_evidence_pack(ws: Workspace, source_id: str, output_dir: str | Path | None = None) -> dict[str, Any]:
    source = ws.get_record(source_id)
    if not source:
        raise KeyError(source_id)
    evidence = EvidenceRepo(ws).list(source_id)
    requests = [r for r in list_requests(ws) if r.get("source_id") == source_id]
    followups = FollowupRepo(ws).list(source_id)
    packet = redact_data(
        {
            "generated_at": utc_now(),
            "source": source,
            "evidence_index": evidence,
            "request_timeline": requests,
            "follow_up_history": followups,
            "current_status": source.get("status"),
        }
    )
    out = Path(output_dir) if output_dir else ws.root / "exports" / f"evidence-pack-{source_id}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.redacted.json").write_text(json.dumps(packet, indent=2, sort_keys=True, default=str), encoding="utf-8")
    (out / "README.md").write_text(render_markdown(packet), encoding="utf-8")
    return {"path": str(out), "packet": packet}


def render_markdown(packet: dict[str, Any]) -> str:
    source = packet["source"]
    lines = [
        "# Redacted Evidence Pack",
        "",
        f"Generated: {packet['generated_at']}",
        f"Source: {source.get('id')} {source.get('source_url', '')}",
        f"Status: {packet['current_status']}",
        "",
        "## Evidence",
    ]
    lines.extend(f"- {e.get('id')}: {e.get('evidence_type')} sha256={e.get('sha256')} path={e.get('path')}" for e in packet["evidence_index"])
    lines.append("\n## Requests")
    lines.extend(f"- {r.get('id')}: {r.get('request_type')} status={r.get('status')} draft={r.get('draft_path')}" for r in packet["request_timeline"])
    lines.append("\n## Follow-ups")
    lines.extend(f"- {f.get('id')}: due={f.get('due_at')} status={f.get('status')}" for f in packet["follow_up_history"])
    return "\n".join(lines)
