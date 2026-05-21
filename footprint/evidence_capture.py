from __future__ import annotations

import hashlib
import shutil
from pathlib import Path
from typing import Any

from .workspace import Workspace, make_id, utc_now


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def import_evidence(ws: Workspace, input_path: str | Path, evidence_type: str, *, source_id: str = "", chain: str = "", notes: str = "") -> dict[str, Any]:
    src = Path(input_path)
    if not src.exists():
        raise FileNotFoundError(src)
    eid = make_id("ev")
    dest_dir = ws.root / {"screenshot": "screenshots", "html": "evidence", "pdf": "evidence"}.get(evidence_type, "evidence")
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"{eid}{src.suffix}"
    shutil.copy2(src, dest)
    digest = sha256(dest)
    now = utc_now()
    record = {
        "id": eid,
        "source_id": source_id,
        "evidence_type": evidence_type,
        "path": str(dest),
        "sha256": digest,
        "captured_at": now,
        "chain_of_custody": chain,
        "notes": notes,
    }
    with ws.connect() as con:
        con.execute(
            "INSERT INTO evidence(id, source_id, evidence_type, path, sha256, captured_at, chain_of_custody, notes, metadata_json) VALUES(?,?,?,?,?,?,?,?,?)",
            (eid, source_id, evidence_type, str(dest), digest, now, chain, notes, "{}"),
        )
    return record
