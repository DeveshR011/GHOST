from __future__ import annotations

import json
from typing import Any

from .plugins import PLUGIN_REGISTRY
from .workspace import Workspace, make_id, utc_now


def run_plugin(ws: Workspace, plugin_name: str, *, dry_run: bool = True, approve_network: bool = False, timeout: int = 30) -> dict[str, Any]:
    plugin = PLUGIN_REGISTRY.get(plugin_name)
    if not plugin:
        raise KeyError(plugin_name)
    network = bool(plugin["network_access_required"])
    if network and not approve_network:
        status = "blocked_network_requires_explicit_approval"
    elif not dry_run:
        status = "blocked_no_live_plugin_implementation"
    else:
        status = "dry_run_preview"
    run = {
        "id": make_id("plugrun"),
        "plugin_name": plugin_name,
        "dry_run": dry_run,
        "network_access_required": network,
        "pii_disclosure": plugin.get("pii_sent"),
        "timeout": timeout,
        "status": status,
        "started_at": utc_now(),
        "finished_at": utc_now(),
        "safety_notes": plugin.get("safety_notes"),
    }
    with ws.connect() as con:
        con.execute(
            "INSERT INTO plugin_runs(id, plugin_name, dry_run, network_access_required, pii_disclosure_json, status, started_at, finished_at, audit_json) VALUES(?,?,?,?,?,?,?,?,?)",
            (run["id"], plugin_name, int(dry_run), int(network), json.dumps({"pii_sent": plugin.get("pii_sent")}), status, run["started_at"], run["finished_at"], json.dumps(run)),
        )
    return run
