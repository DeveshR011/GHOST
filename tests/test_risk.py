from footprint.classify import classify_and_score


def test_aadhaar_exposure_scores_critical() -> None:
    result = classify_and_score({"url": "https://example.com/aadhaar.pdf", "snippet": "Full Aadhaar 1234 5678 9012"})

    assert "aadhaar_exposure" in result["categories"]
    assert result["risk_level"] == "critical"


def test_bank_upi_exposure_scores_critical() -> None:
    result = classify_and_score({"snippet": "Bank statement with IFSC HDFC0001234 and phone 9876543210"})

    assert "bank_or_upi_exposure" in result["categories"]
    assert result["risk_level"] == "critical"


def test_email_only_is_low_or_medium() -> None:
    result = classify_and_score({"snippet": "Contact me at example.name@gmail.com"})

    assert "phone_email_exposure" in result["categories"]
    assert result["risk_level"] in {"low", "medium"}


def test_global_broker_and_public_pdf_classification() -> None:
    result = classify_and_score({"url": "https://spokeo.example/person.pdf", "snippet": "people search PDF"})

    assert "global_data_broker" in result["categories"]
    assert "public_pdf_document" in result["categories"]
