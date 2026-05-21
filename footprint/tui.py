from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Vertical
from textual.widgets import DataTable, Footer, Header, Static, TabbedContent, TabPane

from .graph import bridge_identifiers, build_graph
from .redact import redact_data
from .repositories import EvidenceRepo, SourceRepo
from .request_review import approve_manual, review_request
from .requests_lifecycle import list_requests
from .score import attack_surface
from .tasks import complete_task, list_tasks
from .vault import Vault
from .workspace import Workspace, make_id, utc_now

PLAYBOOK_BY_CATEGORY = {
    "aadhaar_exposure": "aadhaar-public-exposure",
    "pan_exposure": "pan-public-exposure",
    "bank_or_upi_exposure": "upi-id-exposed",
    "kyc_document_exposure": "kyc-document-exposed",
    "residence_exposure": "residential-address-exposed",
    "job_resume_exposure": "resume-cv-exposed",
    "public_pdf_document": "public-pdf-document-cleanup",
    "public_cloud_document": "cloud-document-public-leak",
    "code_repository": "github-code-leak",
    "global_data_broker": "global-data-broker-optout",
}


class FootprintTUI(App):
    CSS = """
    Screen { background: #111318; color: #e6edf3; }
    DataTable { height: 1fr; }
    .score { border: solid #00d7ff; padding: 1; }
    """
    BINDINGS = [
        ("q", "quit", "Quit"),
        ("r", "refresh", "Refresh"),
        ("enter", "detail", "Details"),
        ("c", "complete_task", "Complete task"),
        ("s", "advance_status", "Advance status"),
        ("f", "schedule_followup", "Follow-up"),
        ("a", "assign_or_approve", "Assign/approve"),
    ]

    def __init__(self, workspace: str = ".ghost") -> None:
        super().__init__()
        self.ws = Workspace(Path(workspace))
        self.task_rows: list[dict] = []
        self.source_rows: list[dict] = []
        self.evidence_rows: list[dict] = []
        self.request_rows: list[dict] = []
        self.followup_rows: list[dict] = []

    def compose(self) -> ComposeResult:
        yield Header()
        yield Static("Enter=details | c=complete task | s=advance source status | f=schedule follow-up | a=assign playbook / approve request", id="status_bar")
        with TabbedContent():
            with TabPane("Tasks", id="tasks"):
                with Vertical():
                    yield DataTable(id="tasks_table")
                    yield Static("", id="tasks_detail")
            with TabPane("Sources", id="sources"):
                with Vertical():
                    yield DataTable(id="sources_table")
                    yield Static("", id="sources_detail")
            with TabPane("Evidence", id="evidence"):
                with Vertical():
                    yield DataTable(id="evidence_table")
                    yield Static("", id="evidence_detail")
            with TabPane("Requests", id="requests"):
                with Vertical():
                    yield DataTable(id="requests_table")
                    yield Static("", id="requests_detail")
            with TabPane("Calendar", id="calendar"):
                with Vertical():
                    yield DataTable(id="calendar_table")
                    yield Static("", id="calendar_detail")
            with TabPane("Graph", id="graph"):
                with Vertical():
                    yield DataTable(id="graph_table")
                    yield Static("", id="graph_detail")
            with TabPane("Score", id="score"):
                yield Static("", id="score_panel", classes="score")
        yield Footer()

    def on_mount(self) -> None:
        self.ws.ensure()
        self.refresh_tables()

    def action_refresh(self) -> None:
        self.refresh_tables()

    def refresh_tables(self) -> None:
        self.fill_tasks()
        self.fill_sources()
        self.fill_evidence()
        self.fill_requests()
        self.fill_calendar()
        self.fill_graph()
        self.fill_score()

    def reset_table(self, selector: str, columns: list[str]) -> DataTable:
        table = self.query_one(selector, DataTable)
        table.clear(columns=True)
        for col in columns:
            table.add_column(col)
        return table

    def fill_tasks(self) -> None:
        table = self.reset_table("#tasks_table", ["id", "priority", "status", "task", "due"])
        self.task_rows = list_tasks(self.ws)
        for task in self.task_rows:
            table.add_row(task["id"], str(task["priority"]), task["status"], task["title"], str(task.get("due_at") or ""))

    def fill_sources(self) -> None:
        table = self.reset_table("#sources_table", ["id", "risk", "category", "status", "url"])
        self.source_rows = SourceRepo(self.ws).list()
        for source in self.source_rows:
            table.add_row(source["id"], f"{source['risk_level']}:{source['risk_score']}", source["category"], source["status"], source.get("source_url") or "")

    def fill_evidence(self) -> None:
        table = self.reset_table("#evidence_table", ["id", "source", "type", "sha256", "path"])
        self.evidence_rows = EvidenceRepo(self.ws).list()
        for ev in self.evidence_rows:
            table.add_row(ev["id"], ev.get("source_id") or "", ev.get("evidence_type") or "", ev.get("sha256") or "", ev.get("path") or "")

    def fill_requests(self) -> None:
        table = self.reset_table("#requests_table", ["id", "source", "type", "status", "draft"])
        self.request_rows = list_requests(self.ws)
        for req in self.request_rows:
            table.add_row(req["id"], req.get("source_id") or "", req.get("request_type") or "", req.get("status") or "", req.get("draft_path") or "")

    def fill_calendar(self) -> None:
        table = self.reset_table("#calendar_table", ["id", "source", "due", "status", "summary"])
        with self.ws.connect() as con:
            rows = con.execute("SELECT * FROM followups ORDER BY due_at ASC").fetchall()
        self.followup_rows = [dict(row) for row in rows]
        for row in self.followup_rows:
            table.add_row(row["id"], row["source_id"] or "", row["due_at"] or "", row["status"] or "", row["summary"] or "")

    def _load_profile(self) -> dict:
        """Try to load vault profile for graph building. Returns {} if unavailable."""
        import os
        try:
            passphrase = os.environ.get("GHOST_PASSPHRASE")
            if not passphrase:
                # Can't prompt in TUI context; use empty profile
                return {}
            vault = Vault(self.ws)
            if vault.exists():
                data = vault.load(passphrase)
                return data.get("profile", {})
        except Exception:
            pass
        return {}

    def fill_graph(self) -> None:
        table = self.reset_table("#graph_table", ["identifier", "kind", "linked sources"])
        profile = self._load_profile()
        graph = build_graph(profile, self.ws.list_records())
        bridges = bridge_identifiers(graph)
        if not bridges:
            table.add_row("(no bridge identifiers found)", "", "")
            return
        for bridge in bridges:
            node = bridge["node"]
            table.add_row(node.get("label", ""), node.get("kind", ""), str(bridge.get("linked_sources", 0)))

    def fill_score(self) -> None:
        score = attack_surface(self.ws.list_records())
        self.query_one("#score_panel", Static).update(
            f"Attack Surface Score: {score['score']}\n\nTop reasons:\n" + "\n".join(f"- {r}" for r in score["top_reasons"][:10])
        )

    def active_tab(self) -> str:
        try:
            return str(self.query_one(TabbedContent).active or "")
        except Exception:
            return ""

    def selected_row(self, table_selector: str, rows: list[dict]) -> dict | None:
        if not rows:
            return None
        table = self.query_one(table_selector, DataTable)
        try:
            index = max(0, int(table.cursor_coordinate.row))
        except Exception:
            index = 0
        return rows[min(index, len(rows) - 1)]

    def show_status(self, message: str) -> None:
        self.query_one("#status_bar", Static).update(message)

    def render_detail(self, selector: str, payload: dict | None) -> None:
        text = json.dumps(redact_data(payload or {}), indent=2, sort_keys=True, default=str)
        self.query_one(selector, Static).update(text)

    def action_detail(self) -> None:
        active = self.active_tab()
        if active == "tasks":
            self.render_detail("#tasks_detail", self.selected_row("#tasks_table", self.task_rows))
        elif active == "sources":
            self.render_detail("#sources_detail", self.selected_row("#sources_table", self.source_rows))
        elif active == "evidence":
            self.render_detail("#evidence_detail", self.selected_row("#evidence_table", self.evidence_rows))
        elif active == "requests":
            req = self.selected_row("#requests_table", self.request_rows)
            if req:
                detail = review_request(self.ws, req["id"])
                self.render_detail("#requests_detail", detail)
        elif active == "calendar":
            self.render_detail("#calendar_detail", self.selected_row("#calendar_table", self.followup_rows))
        elif active == "graph":
            graph = build_graph({}, self.ws.list_records())
            self.render_detail("#graph_detail", {"bridge_identifiers": bridge_identifiers(graph)})

    def action_complete_task(self) -> None:
        if self.active_tab() != "tasks":
            self.show_status("Switch to Tasks and select a task to complete.")
            return
        task = self.selected_row("#tasks_table", self.task_rows)
        if not task:
            self.show_status("No task selected.")
            return
        complete_task(self.ws, task["id"])
        self.show_status(f"Completed task {task['id']}.")
        self.refresh_tables()

    def action_advance_status(self) -> None:
        if self.active_tab() != "sources":
            self.show_status("Switch to Sources and select a source to advance status.")
            return
        source = self.selected_row("#sources_table", self.source_rows)
        if not source:
            self.show_status("No source selected.")
            return
        statuses = ["discovered", "needs_review", "confirmed_exposure", "request_drafted", "request_submitted", "verification_pending", "removed"]
        current = source.get("status") or "discovered"
        next_status = statuses[(statuses.index(current) + 1) % len(statuses)] if current in statuses else "needs_review"
        # BUG FIX: was using ws.add_record() which does INSERT OR IGNORE —
        # silently fails because the fingerprint already exists.
        # Use ws.update_status() which correctly UPDATEs the existing record.
        self.ws.update_status(source["id"], next_status)
        self.show_status(f"Source {source['id']} moved to {next_status}.")
        self.refresh_tables()

    def action_schedule_followup(self) -> None:
        if self.active_tab() != "sources":
            self.show_status("Switch to Sources and select a source to schedule a follow-up.")
            return
        source = self.selected_row("#sources_table", self.source_rows)
        if not source:
            self.show_status("No source selected.")
            return
        due_at = (date.today() + timedelta(days=30)).isoformat()
        with self.ws.connect() as con:
            con.execute(
                "INSERT INTO followups(id, source_id, due_at, status, summary, created_at) VALUES(?,?,?,?,?,?)",
                (make_id("fu"), source["id"], due_at, "open", f"TUI recheck for {source['id']}", utc_now()),
            )
        self.show_status(f"Scheduled 30-day follow-up for {source['id']}.")
        self.refresh_tables()

    def action_assign_or_approve(self) -> None:
        active = self.active_tab()
        if active == "sources":
            source = self.selected_row("#sources_table", self.source_rows)
            if not source:
                self.show_status("No source selected.")
                return
            playbook = PLAYBOOK_BY_CATEGORY.get(source.get("category"), "generic-privacy-request")
            # BUG FIX: was using ws.add_record() which silently fails on duplicate fingerprint.
            # Use update_status + log instead.
            self.ws.log("playbook_assign", source["id"], source.get("status", "discovered"), f"Assigned playbook: {playbook}")
            self.show_status(f"Assigned playbook {playbook} to {source['id']}.")
            self.refresh_tables()
        elif active == "requests":
            req = self.selected_row("#requests_table", self.request_rows)
            if not req:
                self.show_status("No request selected.")
                return
            approve_manual(self.ws, req["id"])
            self.show_status(f"Approved request {req['id']} for manual submission.")
            self.refresh_tables()
        else:
            self.show_status("Use 'a' on Sources to assign a playbook or Requests to approve a draft.")


def run(workspace: str = ".ghost") -> None:
    FootprintTUI(workspace).run()
