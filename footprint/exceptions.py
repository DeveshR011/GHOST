"""Centralized exception hierarchy for the footprint package."""
from __future__ import annotations


class GhostError(Exception):
    """Base exception for all footprint errors."""


class VaultError(GhostError):
    """Vault encryption/decryption errors."""


class VaultDecryptionError(VaultError):
    """Wrong passphrase or corrupted vault."""


class VaultNotInitializedError(VaultError):
    """Vault has not been initialized."""


class SourceNotFoundError(GhostError):
    """Requested source/record not found."""


class ValidationError(GhostError):
    """Input validation failed."""


class PolicyError(GhostError):
    """Policy rule application error."""


class SecurityError(GhostError):
    """Security check failure."""


class MigrationError(GhostError):
    """Database migration error."""
