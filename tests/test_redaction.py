from footprint.redaction import redact_data, redact_text


def test_redacts_indian_identifiers_and_dob() -> None:
    text = "Aadhaar 1234 5678 9012 PAN ABCDE1234F account 123456789012 IFSC HDFC0001234 DOB 1990-01-31 phone +91 98765 43210 alt 09876543210 email example.name@gmail.com UPI example.name@upi"

    redacted = redact_text(text)

    assert "1234 5678 9012" not in redacted
    assert "ABCDE1234F" not in redacted
    assert "123456789012" not in redacted
    assert "HDFC0001234" not in redacted
    assert "1990-01-31" not in redacted
    assert "+91 98765 43210" not in redacted
    assert "09876543210" not in redacted
    assert "example.name@gmail.com" not in redacted
    assert "example.name@upi" not in redacted
    assert "XXXX-XXXX-9012" in redacted
    assert "[REDACTED_PAN:A***F]" in redacted
    assert "+91-XXXXXX3210" in redacted
    assert "0XXXXXX3210" in redacted
    assert "e**********e@gmail.com" in redacted
    assert "e**********e@upi" in redacted


def test_redacts_sensitive_profile_fields() -> None:
    profile = {
        "full_legal_name": "Asha Sharma",
        "current_address": "Flat 1, Example Road, Pune",
        "aadhaar_last4": "9012",
        "pan": "ABCDE1234F",
    }

    redacted = redact_data(profile)

    assert redacted["current_address"] == "[REDACTED_ADDRESS]"
    assert redacted["aadhaar_last4"] == "9012"
    assert redacted["pan"] == "[REDACTED_PAN:A***F]"
