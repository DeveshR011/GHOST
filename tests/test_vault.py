from pathlib import Path

import pytest

from footprint.vault import Vault, VaultError
from footprint.workspace import Workspace


def test_new_vault_encrypts_and_wrong_password_fails(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / ".ghost")
    vault = Vault(ws)
    vault.init("correct")
    data = vault.load("correct")
    data["profile"] = {"legal_name": "Asha Sharma", "aadhaar_full": "1234 5678 9012"}
    vault.save(data, "correct")

    raw = vault.path.read_bytes()

    assert b"Asha Sharma" not in raw
    assert b"1234 5678 9012" not in raw
    with pytest.raises(VaultError):
        vault.load("wrong")
