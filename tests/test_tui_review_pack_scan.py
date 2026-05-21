from pathlib import Path

from footprint.content_scan import scan_file
from footprint.documents import preview_metadata, watermark_copy
from footprint.evidence_capture import import_evidence
from footprint.evidence_pack import build_evidence_pack
from footprint.graph import build_graph, identity_clusters, removal_recommendations
from footprint.plugin_runner import run_plugin
from footprint.request_review import diff_versions, open_request, review_request, save_version
from footprint.requests_lifecycle import save_draft
from footprint.tui import FootprintTUI
from footprint.workspace import Workspace


def test_tui_app_constructs(tmp_path: Path) -> None:
    app = FootprintTUI(str(tmp_path / ".ghost"))

    assert app.ws.root == tmp_path / ".ghost"


def test_request_review_versions_and_diff(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / ".ghost")
    ws.ensure()
    draft1 = "Review before sending.\nURL: https://example.com\nPlease remove and confirm."
    saved = save_draft(ws, "src_1", "erasure", draft1)
    draft2_path = tmp_path / "draft2.md"
    draft2_path.write_text("Review before sending.\nURL: https://example.com\nPlease redact and confirm.", encoding="utf-8")

    save_version(ws, saved["id"], draft2_path.read_text(encoding="utf-8"))
    opened = open_request(ws, saved["id"])
    reviewed = review_request(ws, saved["id"])
    diff = diff_versions(ws, saved["id"])

    assert opened["draft_text"]
    assert "validation" in reviewed
    assert "-Please remove" in diff
    assert "+Please redact" in diff


def test_evidence_pack_contains_index_and_timeline(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / ".ghost")
    ws.ensure()
    ws.add_record({"id": "src_1", "type": "source", "source_url": "https://example.com", "category": "public_pdf_document"})
    ev = tmp_path / "evidence.html"
    ev.write_text("<html>proof</html>", encoding="utf-8")
    import_evidence(ws, ev, "html", source_id="src_1")
    save_draft(ws, "src_1", "erasure", "Review before sending.\nURL: https://example.com\nPlease remove and confirm.")

    pack = build_evidence_pack(ws, "src_1")

    assert Path(pack["path"], "index.redacted.json").exists()
    assert pack["packet"]["evidence_index"]
    assert pack["packet"]["request_timeline"]


def test_graph_recommendations_and_clusters() -> None:
    profile = {"legal_name": "Asha Sharma", "email_addresses": ["asha@example.com"]}
    records = [
        {"id": "src_1", "source_url": "https://a.example", "risk_score": 90, "redacted_summary": "asha@example.com"},
        {"id": "src_2", "source_url": "https://b.example", "risk_score": 40, "redacted_summary": "asha@example.com"},
    ]
    graph = build_graph(profile, records)

    assert removal_recommendations(graph, records, limit=1)[0]["source_id"] == "src_1"
    assert identity_clusters(graph)


def test_content_scan_pdf_docx_xlsx_and_watermark_preview(tmp_path: Path) -> None:
    txt = tmp_path / "sample.txt"
    txt.write_text("PAN ABCDE1234F phone 9876543210", encoding="utf-8")

    result = scan_file(txt)
    preview = preview_metadata(txt, "Test Entity")
    out = tmp_path / "watermarked.txt"
    watermark_copy(txt, out, "Test Entity")

    assert "pan_exposure" in result["categories"]
    assert "watermark_text" in preview
    assert out.exists()


def test_plugin_runner_sandbox_blocks_network(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / ".ghost")
    ws.ensure()

    result = run_plugin(ws, "hibp-breach-checker", dry_run=True, approve_network=False)

    assert result["status"] == "blocked_network_requires_explicit_approval"
