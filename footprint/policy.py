from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .tasks import ensure_tasks_for_source

DEFAULT_RULES = {
    "rules": [
        {
            "id": "aadhaar-phone-critical",
            "if_category": "aadhaar_exposure",
            "if_combination_contains": "Aadhaar + phone",
            "assign_playbook": "aadhaar-public-exposure",
            "create_tasks": True,
        },
        {
            "id": "broker-removed-recheck",
            "if_category_in": ["global_data_broker", "indian_local_directory"],
            "if_status": "removed",
            "followups": [60, 90],
        },
    ]
}


def ensure_policy_file(workspace_root: Path) -> Path:
    path = workspace_root / "policy_rules.yaml"
    if not path.exists():
        path.write_text(yaml.safe_dump(DEFAULT_RULES, sort_keys=False), encoding="utf-8")
    return path


def load_rules(workspace_root: Path) -> dict[str, Any]:
    path = ensure_policy_file(workspace_root)
    return yaml.safe_load(path.read_text(encoding="utf-8")) or DEFAULT_RULES


def apply_rules(ws, source: dict[str, Any]) -> list[str]:
    rules = load_rules(ws.root).get("rules", [])
    applied: list[str] = []
    for rule in rules:
        if rule.get("if_category") and rule["if_category"] != source.get("category"):
            continue
        if rule.get("if_category_in") and source.get("category") not in rule["if_category_in"]:
            continue
        if rule.get("if_status") and source.get("status") != rule["if_status"]:
            continue
        combo_reasons = " ".join(source.get("metadata", {}).get("combination_risk", {}).get("reasons", []))
        if rule.get("if_combination_contains") and rule["if_combination_contains"] not in combo_reasons:
            continue
        if rule.get("assign_playbook"):
            source.setdefault("metadata", {})["playbook_id"] = rule["assign_playbook"]
        if rule.get("create_tasks"):
            ensure_tasks_for_source(ws, source)
        applied.append(rule["id"])
    return applied
