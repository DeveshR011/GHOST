"""Security utilities for GHOST encryption and auditing.

This module re-exports core crypto primitives from vault.py to avoid duplication,
and provides additional utilities: raw byte encryption, secure file writing,
file permission checking, and startup security audits.
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

# Single source of truth for crypto primitives — eliminates the prior duplication
from .vault import VaultError, derive_key


def create_salt() -> bytes:
    """Generate a cryptographically random 16-byte salt."""
    return os.urandom(16)


def encrypt_bytes(payload: bytes, passphrase: str, salt: bytes) -> bytes:
    """Encrypt raw bytes using Fernet with PBKDF2 key derivation."""
    return Fernet(derive_key(passphrase, salt)).encrypt(payload)


def decrypt_bytes(token: bytes, passphrase: str, salt: bytes) -> bytes:
    """Decrypt raw Fernet token bytes."""
    try:
        return Fernet(derive_key(passphrase, salt)).decrypt(token)
    except InvalidToken as exc:
        raise VaultError("Could not decrypt vault. Check GHOST_PASSPHRASE or passphrase.") from exc


def secure_write(path: Path, payload: bytes) -> None:
    """Atomically write bytes to a file using a temporary file then rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(payload)
    tmp.replace(path)


def check_file_permissions(path: Path) -> list[str]:
    """Check if a file or directory has overly permissive access.

    On Unix, checks that the file/directory is not world-readable.
    On Windows, just verifies the path exists (fine-grained ACL checks
    would require pywin32 which is an optional dependency).
    """
    warnings: list[str] = []
    if not path.exists():
        return warnings
    if sys.platform != "win32":
        mode = path.stat().st_mode
        if mode & stat.S_IROTH:
            warnings.append(f"WARNING: {path} is world-readable (mode {oct(mode)}). Run: chmod 700 {path}")
        if mode & stat.S_IWOTH:
            warnings.append(f"WARNING: {path} is world-writable (mode {oct(mode)}). Run: chmod 700 {path}")
    return warnings


def startup_security_audit(workspace_root: Path) -> list[str]:
    """Run a security audit on the workspace at startup.

    Returns a list of warning strings. An empty list means no issues found.
    """
    warnings: list[str] = []

    # Check workspace directory permissions
    warnings.extend(check_file_permissions(workspace_root))

    # Check vault file permissions
    vault_path = workspace_root / "vault.enc"
    if vault_path.exists():
        warnings.extend(check_file_permissions(vault_path))

    salt_path = workspace_root / "vault.salt"
    if salt_path.exists():
        warnings.extend(check_file_permissions(salt_path))

    # Check database permissions
    db_path = workspace_root / "footprint.db"
    if db_path.exists():
        warnings.extend(check_file_permissions(db_path))

    # Check if passphrase is in env (acceptable but warn about CI/logging exposure)
    if os.environ.get("GHOST_PASSPHRASE"):
        warnings.append(
            "INFO: GHOST_PASSPHRASE is set in the environment. "
            "Ensure it is not logged or exposed in CI output."
        )

    return warnings
