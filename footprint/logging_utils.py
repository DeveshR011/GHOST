from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .redact import redact_data
from .workspace import utc_now


def log_jsonl(root: Path, event: str, **payload: Any) -> None:
    path = root / "logs" / "footprint.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {"ts": utc_now(), "event": event, **redact_data(payload)}
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, sort_keys=True, default=str) + "\n")
