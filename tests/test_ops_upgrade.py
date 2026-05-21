from pathlib import Path

from footprint.config import load_config
from footprint.evidence_capture import import_evidence
from footprint.forensics.local_files import scan_directory
from footprint.requests_lifecycle import list_requests, save_draft, update_request_status
from footprint.snapshots import create_snapshot, diff_snapshots
from footprint.tasks import ensure_tasks_for_source, list_tasks
from footprint.workspace import Workspace


def test_schema_migration_creates_typed_tables(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / ".ghost")
    ws.ensure()
    status = ws.schema_status()

    for table in ["sources", "requests", "evidence", "followups", "documents_shared", "breaches", "accounts", "graph_edges", "tasks", "snapshots"]:
        assert table in status["tables"]
    assert status["migrations"]


def test_task_engine_generates_actionable_tasks(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / ".ghost")
    ws.ensure()
    source = ws.add_record(
        {
            "id": "src_1",
            "type": "source",
            "category": "aadhaar_exposure",
            "risk_score": 90,
            "risk_level": "critical",
            "source_url": "https://example.com/aadhaar.pdf",
            "metadata": {"combination_risk": {"reasons": ["Critical combination: Aadhaar + phone"]}},
        }
    )

    ensure_tasks_for_source(ws, source)
    tasks = list_tasks(ws)

    assert any(task["task_type"] == "preserve_evidence" for task in tasks)
    assert any(task["task_type"] == "draft_aadhaar_request" for task in tasks)


def test_request_lifecycle_validates_and_tracks_status(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / ".ghost")
    ws.ensure()
    draft = "Review before sending.\nURL: https://example.com\nPlease redact and confirm. Where lawful retention applies, explain it."

    saved = save_draft(ws, "src_1", "erasure", draft)
    updated = update_request_status(ws, saved["id"], "submitted_manually")

    assert saved["validation"]["valid"] is True
    assert updated["status"] == "submitted_manually"
    assert list_requests(ws)


def test_evidence_import_hashes_and_copies(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / ".ghost")
    ws.ensure()
    source = tmp_path / "shot.html"
    source.write_text("<html>proof</html>", encoding="utf-8")

    record = import_evidence(ws, source, "html", source_id="src_1", chain="manual import")

    assert len(record["sha256"]) == 64
    assert Path(record["path"]).exists()
    assert Path(record["path"]) != source


def test_local_content_scanner_finds_sensitive_patterns(tmp_path: Path) -> None:
    folder = tmp_path / "files"
    folder.mkdir()
    (folder / "leak.txt").write_text("PAN ABCDE1234F phone 9876543210 email asha@example.com", encoding="utf-8")

    findings = scan_directory(folder)

    reasons = " ".join(item["reason"] for item in findings)
    assert "pan" in reasons
    assert "phone" in reasons
    assert "email" in reasons


def test_snapshots_diff_score_trend(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / ".ghost")
    ws.ensure()
    ws.add_record({"id": "src_1", "type": "source", "category": "aadhaar_exposure", "risk_score": 90, "risk_level": "critical", "status": "confirmed_exposure"})
    create_snapshot(ws, "2026-05")
    ws.update_status("src_1", "removed")
    create_snapshot(ws, "2026-06")

    diff = diff_snapshots(ws, "2026-05", "2026-06")

    assert diff["score_delta"] < 0


def test_config_file_defaults(tmp_path: Path) -> None:
    cfg = load_config(tmp_path / ".ghost")

    assert cfg["redaction_mode"] == "redacted"
    assert cfg["plugins"]["enabled"] == []
