from pathlib import Path

from footprint.classify import classify_and_score
from footprint.documents import watermark_copy
from footprint.followups import create_followups
from footprint.forensics.evidence import sha256_file
from footprint.forensics.password_manager import import_password_manager_csv
from footprint.graph import bridge_identifiers, build_graph
from footprint.monitoring import detect_reappearances
from footprint.plugins import list_plugins
from footprint.request_validator import validate_draft
from footprint.score import attack_surface
from footprint.threat_model import prioritize


def test_threat_model_changes_prioritization() -> None:
    records = [
        {"id": "addr", "category": "residence_exposure", "risk_score": 60},
        {"id": "bank", "category": "bank_or_upi_exposure", "risk_score": 55},
    ]

    ranked = prioritize(records, ["financial fraud"])

    assert ranked[0]["id"] == "bank"


def test_graph_identifies_bridge_identifier() -> None:
    profile = {"legal_name": "Asha Sharma", "email_addresses": ["asha@example.com"]}
    records = [
        {"id": "s1", "source_url": "https://a.example", "redacted_summary": "asha@example.com"},
        {"id": "s2", "source_url": "https://b.example", "redacted_summary": "asha@example.com"},
    ]

    bridges = bridge_identifiers(build_graph(profile, records))

    assert bridges
    assert bridges[0]["linked_sources"] >= 2


def test_combination_risk_cases() -> None:
    aadhaar = classify_and_score({"snippet": "Aadhaar 1234 5678 9012 home address"})
    pan = classify_and_score({"snippet": "PAN ABCDE1234F date of birth 1990-01-01"})
    upi = classify_and_score({"snippet": "Public name Asha UPI asha@upi phone 9876543210"})
    pdf = classify_and_score({"url": "https://example.com/resume.pdf", "snippet": "resume phone 9876543210 full address"})

    assert aadhaar["risk_level"] == "critical"
    assert pan["risk_level"] == "critical"
    assert upi["risk_level"] in {"high", "critical"}
    assert pdf["risk_level"] in {"high", "critical"}
    assert aadhaar["combination_risk"]["score"] > 0


def test_request_validator_rejects_full_aadhaar_pan() -> None:
    draft = "Review before sending. Please delete https://example.com and confirm. Aadhaar 1234 5678 9012 PAN ABCDE1234F"

    result = validate_draft(draft)

    assert result["valid"] is False
    assert any("Aadhaar/PAN" in issue for issue in result["issues"])


def test_plugin_registry_disables_network_plugins_by_default() -> None:
    plugins = list_plugins()

    assert all(plugin["enabled_by_default"] is False for plugin in plugins)
    assert any(plugin["network_access_required"] for plugin in plugins)


def test_password_manager_import_discards_password_fields(tmp_path: Path) -> None:
    csv_path = tmp_path / "pm.csv"
    csv_path.write_text("name,username,password,url\nExample,asha@example.com,secret,https://example.com\n", encoding="utf-8")

    rows = import_password_manager_csv(csv_path)

    assert rows[0]["account_identifier"] == "asha@example.com"
    assert "secret" not in str(rows)
    assert "password" not in rows[0]


def test_document_watermark_does_not_overwrite_original(tmp_path: Path) -> None:
    src = tmp_path / "doc.txt"
    out = tmp_path / "doc-watermarked.txt"
    src.write_text("original", encoding="utf-8")

    watermark_copy(src, out, "Bank KYC 2026-05-21")

    assert src.read_text(encoding="utf-8") == "original"
    assert "WATERMARK" in out.read_text(encoding="utf-8")


def test_evidence_hashing_and_reappearance_detection(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence.txt"
    evidence.write_text("proof", encoding="utf-8")
    existing = [{"id": "src1", "source_url": "https://www.example.com/a", "status": "removed"}]
    imported = [{"url": "https://example.com/a/"}]

    assert len(sha256_file(evidence)) == 64
    matches = detect_reappearances(existing, imported)
    assert matches[0]["status"] == "reappeared"


def test_followup_scheduler_and_attack_score_decrease() -> None:
    critical = {"id": "src1", "risk_level": "critical", "risk_score": 90, "category": "aadhaar_exposure", "status": "confirmed_exposure"}
    removed = dict(critical, status="removed")

    followups = create_followups(critical)
    high_score = attack_surface([critical])["score"]
    low_score = attack_surface([removed])["score"]

    assert [f["due_at"] for f in followups]
    assert high_score > low_score
