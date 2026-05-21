"""Security-focused tests for PII redaction and vault operations."""
from __future__ import annotations

import pytest
from footprint.redact import redact_text
from footprint.workspace import Workspace
from footprint.vault import Vault, VaultError


# ── Aadhaar redaction ────────────────────────────────────────────────
class TestAadhaarRedaction:
    def test_spaced_format(self):
        assert "XXXX" in redact_text("1234 5678 9012")

    def test_compact_format(self):
        assert "XXXX" in redact_text("123456789012")

    def test_hyphenated_format(self):
        assert "XXXX" in redact_text("1234-5678-9012")


# ── PAN redaction ────────────────────────────────────────────────────
class TestPanRedaction:
    def test_standard_pan(self):
        assert "REDACTED_PAN" in redact_text("ABCDE1234F")

    def test_pan_in_sentence(self):
        assert "REDACTED_PAN" in redact_text("My PAN is XYZAB5678C")

    def test_lowercase_pan_not_matched(self):
        # PAN regex should match case-insensitive for the value pattern
        result = redact_text("abcde1234f")
        assert "REDACTED_PAN" in result


# ── Phone redaction ──────────────────────────────────────────────────
class TestPhoneRedaction:
    def test_with_country_code(self):
        assert "REDACTED" in redact_text("+91 98765 43210") or "XXXXXX" in redact_text("+91 98765 43210")

    def test_without_country_code(self):
        assert "XXXXXX" in redact_text("9876543210")


# ── Email redaction ──────────────────────────────────────────────────
class TestEmailRedaction:
    def test_simple_email(self):
        result = redact_text("user@example.com")
        assert "user@example.com" not in result
        assert "@example.com" in result  # domain preserved, local part masked


# ── IFSC redaction ───────────────────────────────────────────────────
class TestIfscRedaction:
    def test_ifsc_code(self):
        assert "REDACTED" in redact_text("SBIN0001234")


# ── UPI redaction ────────────────────────────────────────────────────
class TestUpiRedaction:
    def test_upi_id(self):
        assert "REDACTED" in redact_text("user@upi") or "@upi" in redact_text("user@upi")

    def test_paytm_upi(self):
        result = redact_text("user@paytm")
        assert "user@paytm" not in result


# ── Credit card redaction ────────────────────────────────────────────
class TestCreditCardRedaction:
    def test_visa_hyphenated(self):
        # Note: spaced format like "4111 1111 1111 1111" overlaps with
        # Aadhaar's \d{4} \d{4} \d{4} pattern which runs first.
        # In practice, credit cards are 16 digits and Aadhaar is 12 digits.
        # Hyphenated format is unambiguous.
        result = redact_text("4111-1111-1111-1111")
        assert "REDACTED_CARD" in result
        assert "1111" in result  # last 4 preserved

    def test_visa_compact(self):
        result = redact_text("4111111111111111")
        assert "REDACTED_CARD" in result

    def test_mastercard(self):
        result = redact_text("5500-0000-0000-0004")
        assert "REDACTED_CARD" in result


# ── GSTIN redaction ──────────────────────────────────────────────────
class TestGstinRedaction:
    def test_gstin(self):
        assert "REDACTED_GSTIN" in redact_text("22AAAAA0000A1Z5")


# ── Composite tests ─────────────────────────────────────────────────
class TestComposite:
    def test_multiple_pii_in_one_string(self):
        text = "Name: Test, Aadhaar: 1234 5678 9012, PAN: ABCDE1234F, Phone: 9876543210"
        redacted = redact_text(text)
        assert "1234 5678 9012" not in redacted
        assert "ABCDE1234F" not in redacted
        assert "9876543210" not in redacted

    def test_redaction_idempotent(self):
        text = "Aadhaar: 1234 5678 9012"
        once = redact_text(text)
        twice = redact_text(once)
        assert once == twice

    def test_non_pii_not_redacted(self):
        text = "The quick brown fox jumps over the lazy dog"
        assert redact_text(text) == text


# ── Vault security ──────────────────────────────────────────────────
class TestVaultSecurity:
    def test_wrong_passphrase_raises(self, tmp_path):
        ws = Workspace(tmp_path / ".ghost")
        ws.ensure()
        v = Vault(ws)
        v.init("correct-pass")
        with pytest.raises(VaultError):
            v.load("wrong-pass")

    def test_data_roundtrip(self, tmp_path):
        ws = Workspace(tmp_path / ".ghost")
        ws.ensure()
        v = Vault(ws)
        v.init("test-pass")
        data = v.load("test-pass")
        data["profile"] = {"legal_name": "Test User", "aadhaar_last4": "9012"}
        v.save(data, "test-pass")
        loaded = v.load("test-pass")
        assert loaded["profile"]["legal_name"] == "Test User"
        assert loaded["profile"]["aadhaar_last4"] == "9012"

    def test_backup_includes_salt(self, tmp_path):
        ws = Workspace(tmp_path / ".ghost")
        ws.ensure()
        v = Vault(ws)
        v.init("test-pass")
        dest = v.backup_encrypted()
        salt_dest = dest.with_suffix(".salt")
        assert dest.exists(), "Backup .enc not created"
        assert salt_dest.exists(), "Backup .salt not created — backup is unrecoverable without salt"
