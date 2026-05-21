from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from .security import create_salt, decrypt_bytes, encrypt_bytes, secure_write

DEFAULT_DATA: dict[str, Any] = {
    "meta": {
        "schema": 1,
        "india_first": True,
        "created_on": None,
    },
    "profile": {},
    "sources": [],
    "incidents": [],
    "accounts": [],
    "bank_exposures": [],
    "search_cleanup": [],
    "actions": [],
    "evidence": [],
}


class VaultStore:
    def __init__(self, root: Path | str = ".ghost") -> None:
        self.root = Path(root)
        self.vault_path = self.root / "vault.enc"
        self.salt_path = self.root / "salt.bin"
        self.evidence_dir = self.root / "evidence"

    def exists(self) -> bool:
        return self.vault_path.exists() and self.salt_path.exists()

    def init(self, passphrase: str, india_first: bool = True) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        if not self.salt_path.exists():
            self.salt_path.write_bytes(create_salt())
        data = json.loads(json.dumps(DEFAULT_DATA))
        data["meta"]["created_on"] = date.today().isoformat()
        data["meta"]["india_first"] = india_first
        self.save(data, passphrase)

    def load(self, passphrase: str) -> dict[str, Any]:
        if not self.exists():
            raise FileNotFoundError("Vault not initialized. Run: footprint init --india-first")
        salt = self.salt_path.read_bytes()
        decrypted = decrypt_bytes(self.vault_path.read_bytes(), passphrase, salt)
        return json.loads(decrypted.decode("utf-8"))

    def save(self, data: dict[str, Any], passphrase: str) -> None:
        salt = self.salt_path.read_bytes()
        payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
        secure_write(self.vault_path, encrypt_bytes(payload, passphrase, salt))

    def mutate(self, passphrase: str, callback) -> dict[str, Any]:
        data = self.load(passphrase)
        callback(data)
        self.save(data, passphrase)
        return data


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex[:10]}"


def add_action(
    data: dict[str, Any],
    *,
    action_type: str,
    source: str,
    status: str = "planned",
    evidence: str = "",
    follow_up_days: int = 14,
    notes: str = "",
) -> dict[str, Any]:
    item = {
        "id": new_id("act"),
        "date": date.today().isoformat(),
        "type": action_type,
        "status": status,
        "source": source,
        "evidence": evidence,
        "follow_up_deadline": (date.today() + timedelta(days=follow_up_days)).isoformat(),
        "notes": notes,
    }
    data.setdefault("actions", []).append(item)
    return item
