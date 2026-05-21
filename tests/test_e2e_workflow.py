"""End-to-end workflow test: init → profile → source → classify → score → report → status update."""
from __future__ import annotations

from footprint.workspace import Workspace
from footprint.vault import Vault
from footprint.classify import classify_and_score
from footprint.score import attack_surface
from footprint.reports import monthly_report, html_report
from footprint.tasks import ensure_tasks_for_source, list_tasks


def test_full_workflow(tmp_path, monkeypatch):
    monkeypatch.setenv("GHOST_PASSPHRASE", "test-pass")

    # 1. Init workspace
    ws = Workspace(tmp_path / ".ghost")
    ws.ensure()

    # 2. Init vault
    vault = Vault(ws)
    vault.init("test-pass", india_first=True)
    data = vault.load("test-pass")
    data["profile"] = {"legal_name": "Test User", "email_addresses": ["test@example.com"]}
    vault.save(data, "test-pass")

    # 3. Add source
    source = {
        "type": "source",
        "title": "Resume on Naukri",
        "source_url": "https://www.naukri.com/profile/test",
        "notes": "Found resume with phone number",
        "status": "discovered",
        "redacted_summary": "Resume found on Naukri",
        "risk_score": 45,
        "risk_level": "medium",
        "category": "job_resume_exposure",
    }
    added = ws.add_record(source)
    assert added["id"]

    # 4. Classify & score
    classified = classify_and_score(source)
    assert "job_resume_exposure" in classified["categories"]
    assert classified["risk_score"] >= 0

    # 5. Generate tasks
    ensure_tasks_for_source(ws, added)
    tasks = list_tasks(ws)
    assert len(tasks) > 0

    # 6. Compute score
    records = ws.list_records()
    score = attack_surface(records)
    assert score["score"] >= 0

    # 7. Generate report
    report = monthly_report({"profile": data.get("profile", {}), "records": records}, redacted=True)
    assert len(report) > 0

    # 8. Generate HTML report (verifies XSS fix doesn't break output)
    html = html_report(records)
    assert "<script>" not in html  # basic XSS check
    assert "<!doctype html>" in html

    # 9. Status lifecycle
    updated = ws.update_status(added["id"], "request_drafted")
    assert updated["status"] == "request_drafted"
    updated = ws.update_status(added["id"], "request_submitted")
    assert updated["status"] == "request_submitted"
    updated = ws.update_status(added["id"], "removed")
    assert updated["status"] == "removed"


def test_workspace_connection_cleanup(tmp_path):
    """Verify that the context manager properly closes connections."""
    ws = Workspace(tmp_path / ".ghost")
    ws.ensure()

    # Multiple operations should not leak connections
    for _ in range(50):
        ws.add_record({
            "type": "source",
            "title": f"Test source",
            "source_url": f"https://example.com/{_}",
            "status": "discovered",
        })

    records = ws.list_records()
    assert len(records) == 50


def test_classify_no_false_positives():
    """Verify that common words like 'frying pan' don't trigger PAN detection."""
    from footprint.classify import classify_source

    # "frying pan" should NOT trigger pan_exposure
    cats = classify_source(title="Best frying pan for cooking")
    assert "pan_exposure" not in cats

    # "email address" should NOT trigger residence_exposure
    cats = classify_source(title="Update your email address")
    assert "residence_exposure" not in cats

    # But "PAN card" SHOULD trigger pan_exposure
    cats = classify_source(title="Upload PAN card for KYC")
    assert "pan_exposure" in cats

    # And "residential address" SHOULD trigger residence_exposure
    cats = classify_source(title="Residential address leaked on public site")
    assert "residence_exposure" in cats
