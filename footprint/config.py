from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG = {
    "default_threat_model": ["general privacy"],
    "follow_up_schedules": {"critical": [3, 7, 14, 30], "high": [7, 14, 30], "medium": [14, 30, 60], "low": [30, 90]},
    "watermark_text": "For verification by {entity} only, {date}",
    "plugins": {"enabled": []},
    "redaction_mode": "redacted",
    "report_preferences": {"format": "markdown"},
}


def config_path(root: Path) -> Path:
    return root / "config.yaml"


def ensure_config(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    path = config_path(root)
    if not path.exists():
        path.write_text(yaml.safe_dump(DEFAULT_CONFIG, sort_keys=False), encoding="utf-8")
    return path


def load_config(root: Path) -> dict[str, Any]:
    path = ensure_config(root)
    return yaml.safe_load(path.read_text(encoding="utf-8")) or DEFAULT_CONFIG
