"""CLI integration tests — verify commands work through the main() entry point."""
from __future__ import annotations

from footprint.cli import main


def test_init_command(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-pass")
    result = main(["--workspace", str(tmp_path / ".ghost"), "init", "--india-first"])
    assert result == 0


def test_vault_status_after_init(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-pass")
    main(["--workspace", str(tmp_path / ".ghost"), "init", "--india-first"])
    result = main(["--workspace", str(tmp_path / ".ghost"), "vault", "status"])
    assert result == 0


def test_profile_add_and_show(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-pass")
    main(["--workspace", str(tmp_path / ".ghost"), "init", "--india-first"])
    result = main([
        "--workspace", str(tmp_path / ".ghost"), "profile", "add",
        "--legal-name", "Test User", "--email", "test@example.com", "--city", "Mumbai",
    ])
    assert result == 0
    result = main(["--workspace", str(tmp_path / ".ghost"), "profile", "show", "--redacted"])
    assert result == 0


def test_sources_add_and_list(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-pass")
    main(["--workspace", str(tmp_path / ".ghost"), "init", "--india-first"])
    result = main(["--workspace", str(tmp_path / ".ghost"), "sources", "add", "--url", "https://example.com/test"])
    assert result == 0
    result = main(["--workspace", str(tmp_path / ".ghost"), "sources", "list"])
    assert result == 0


def test_dashboard(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-pass")
    main(["--workspace", str(tmp_path / ".ghost"), "init", "--india-first"])
    result = main(["--workspace", str(tmp_path / ".ghost"), "dashboard"])
    assert result == 0


def test_score(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-pass")
    main(["--workspace", str(tmp_path / ".ghost"), "init", "--india-first"])
    result = main(["--workspace", str(tmp_path / ".ghost"), "score"])
    assert result == 0


def test_tasks_list(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-pass")
    main(["--workspace", str(tmp_path / ".ghost"), "init", "--india-first"])
    result = main(["--workspace", str(tmp_path / ".ghost"), "tasks", "list"])
    assert result == 0


def test_db_status(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-pass")
    main(["--workspace", str(tmp_path / ".ghost"), "init", "--india-first"])
    result = main(["--workspace", str(tmp_path / ".ghost"), "db", "status"])
    assert result == 0


def test_config_show(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-pass")
    main(["--workspace", str(tmp_path / ".ghost"), "init", "--india-first"])
    result = main(["--workspace", str(tmp_path / ".ghost"), "config", "show"])
    assert result == 0


def test_vault_backup(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-pass")
    main(["--workspace", str(tmp_path / ".ghost"), "init", "--india-first"])
    result = main(["--workspace", str(tmp_path / ".ghost"), "vault", "backup", "--encrypted"])
    assert result == 0
    # Verify salt was also backed up
    exports = tmp_path / ".ghost" / "exports"
    enc_files = list(exports.glob("*.enc"))
    salt_files = list(exports.glob("*.salt"))
    assert len(enc_files) >= 1, "No .enc backup file found"
    assert len(salt_files) >= 1, "Salt was NOT backed up — this was the critical bug"
