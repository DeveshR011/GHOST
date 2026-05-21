from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .redact import redact_data
from .vault import Vault


def redacted_export(data: dict[str, Any], path: str | Path | None = None) -> str:
    text = json.dumps(redact_data(data), indent=2, sort_keys=True, default=str)
    if path:
        Path(path).write_text(text, encoding="utf-8")
    return text


def private_encrypted_export(vault: Vault, destination: str | Path | None = None) -> Path:
    return vault.backup_encrypted(destination)
