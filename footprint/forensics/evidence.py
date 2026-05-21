from __future__ import annotations

import hashlib
from pathlib import Path


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def evidence_record(path: str | Path, *, source_url: str = "", category: str = "", notes: str = "") -> dict[str, str]:
    file_path = Path(path)
    return {
        "path": str(file_path),
        "sha256": sha256_file(file_path),
        "source_url": source_url,
        "category": category,
        "notes": notes,
    }
