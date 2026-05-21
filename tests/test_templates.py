from footprint.templates import dpdp_request


def test_dpdp_template_warns_against_full_id_documents() -> None:
    profile = {"full_legal_name": "Asha Sharma", "email_addresses": ["asha@example.com"], "pan": "ABCDE1234F"}
    source = {"url": "https://example.com/profile", "categories": ["Phone/email exposure"], "risk": "Medium"}

    draft = dpdp_request(profile, source, "erasure")

    assert "Digital Personal Data Protection Act, 2023" in draft
    assert "Review before sending" in draft
    assert "Do not attach unmasked Aadhaar/PAN unless absolutely required" in draft
    assert "ABCDE1234F" not in draft


def test_bank_template_avoids_overclaiming_deletion() -> None:
    profile = {"legal_name": "Asha Sharma", "email_addresses": ["asha@example.com"]}
    source = {"source_url": "https://bank.example/doc", "category": "bank_or_upi_exposure"}

    draft = dpdp_request(profile, source, "bank_kyc_data_minimization")

    assert "where lawful" in draft
    assert "retention is required" in draft
