from pathlib import Path

from footprint.store import VaultStore


def test_vault_encrypts_plain_profile(tmp_path: Path) -> None:
    store = VaultStore(tmp_path / ".ghost")
    passphrase = "test-passphrase"
    store.init(passphrase)
    data = store.load(passphrase)
    data["profile"] = {"full_legal_name": "Asha Sharma", "aadhaar_last4": "9012"}
    store.save(data, passphrase)

    raw = store.vault_path.read_bytes()

    assert b"Asha Sharma" not in raw
    assert b"9012" not in raw
    assert store.load(passphrase)["profile"]["aadhaar_last4"] == "9012"
