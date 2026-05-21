from footprint.classifier import classify_source, risk_score


def test_classifies_india_critical_document_exposure() -> None:
    source = {
        "url": "https://example.com/resume.pdf",
        "title": "Resume with Aadhaar number",
        "snippet": "Full Aadhaar 1234 5678 9012, home address and mobile 9876543210",
    }

    categories = classify_source(source["url"], source["title"], source["snippet"])
    source["categories"] = categories
    scored = risk_score(source)

    assert "Aadhaar exposure" in categories
    assert "Residence/address exposure" in categories
    assert "Job/resume exposure" in categories
    assert scored["risk"] == "Critical"


def test_classifies_indian_platforms() -> None:
    # Updated: bare "address" no longer triggers residence_exposure (prevents
    # false positives like "email address"). Use "residential address" for context.
    categories = classify_source("https://www.justdial.com/example", "Local listing", "mobile and residential address")

    assert "Indian local directory" in categories
    assert "Residence/address exposure" in categories
    assert "Phone/email exposure" in categories


def test_bare_address_no_false_positive() -> None:
    """Bare 'address' should NOT trigger residence_exposure."""
    categories = classify_source("", "Update email address", "Change your address settings")
    assert "Residence/address exposure" not in categories
