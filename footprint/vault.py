from __future__ import annotations

import base64
import getpass
import json
import os
import shutil
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .workspace import Workspace, utc_now

PBKDF2_ITERATIONS = 390_000

DEFAULT_VAULT = {
    "schema": 2,
    "created_at": None,
    "updated_at": None,
    "india_first": True,
    "profile": {},
    "private_notes": {},
}


class VaultError(RuntimeError):
    pass


def get_passphrase(confirm: bool = False) -> str:
    env_value = os.environ.get("GHOST_PASSPHRASE")
    if env_value:
        return env_value
    first = getpass.getpass("Vault passphrase: ")
    if confirm:
        second = getpass.getpass("Confirm vault passphrase: ")
        if first != second:
            raise VaultError("Passphrases did not match.")
    if not first:
        raise VaultError("A non-empty passphrase is required.")
    return first


def derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


class Vault:
    def __init__(self, workspace: Workspace | None = None) -> None:
        self.workspace = workspace or Workspace()

    @property
    def path(self) -> Path:
        return self.workspace.vault_path

    @property
    def salt_path(self) -> Path:
        return self.workspace.salt_path

    def exists(self) -> bool:
        return self.path.exists() and self.salt_path.exists()

    def init(self, passphrase: str, india_first: bool = True) -> None:
        self.workspace.ensure()
        if not self.salt_path.exists():
            self.salt_path.write_bytes(os.urandom(16))
        data = json.loads(json.dumps(DEFAULT_VAULT))
        data["created_at"] = utc_now()
        data["updated_at"] = data["created_at"]
        data["india_first"] = india_first
        self.save(data, passphrase)

    def _fernet(self, passphrase: str) -> Fernet:
        if not self.salt_path.exists():
            raise VaultError("Vault salt is missing. Run `footprint init --india-first`.")
        return Fernet(derive_key(passphrase, self.salt_path.read_bytes()))

    def load(self, passphrase: str) -> dict[str, Any]:
        if not self.exists():
            raise VaultError("Vault not initialized. Run `footprint init --india-first`.")
        try:
            payload = self._fernet(passphrase).decrypt(self.path.read_bytes())
        except InvalidToken as exc:
            raise VaultError("Could not decrypt vault. Wrong passphrase or corrupted vault.") from exc
        return json.loads(payload.decode("utf-8"))

    def save(self, data: dict[str, Any], passphrase: str) -> None:
        self.workspace.ensure()
        data["updated_at"] = utc_now()
        token = self._fernet(passphrase).encrypt(json.dumps(data, sort_keys=True, indent=2).encode("utf-8"))
        tmp = self.path.with_suffix(".enc.tmp")
        tmp.write_bytes(token)
        tmp.replace(self.path)

    def change_password(self, old_passphrase: str, new_passphrase: str) -> None:
        data = self.load(old_passphrase)
        self.salt_path.write_bytes(os.urandom(16))
        self.save(data, new_passphrase)

    def backup_encrypted(self, destination: str | Path | None = None) -> Path:
        if not self.exists():
            raise VaultError("Vault not initialized.")
        dest = Path(destination) if destination else self.workspace.root / "exports" / f"vault-backup-{utc_now().replace(':', '')}.enc"
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(self.path, dest)
        # Also back up the salt — without it the backup is unrecoverable
        salt_dest = dest.with_suffix(".salt")
        shutil.copy2(self.salt_path, salt_dest)
        return dest

    def status(self) -> dict[str, Any]:
        return {
            "initialized": self.exists(),
            "vault_path": str(self.path),
            "salt_path": str(self.salt_path),
            "database_path": str(self.workspace.db_path),
            "workspace": str(self.workspace.root),
            "network_integrations_enabled": False,
            "plugins_enabled_by_default": False,
        }
