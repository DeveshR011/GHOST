from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

WORKSPACE_DIRS = [
    "evidence",
    "reports",
    "exports",
    "requests",
    "screenshots",
    "imports",
    "logs",
]

VALID_STATUSES = {
    "discovered",
    "needs_review",
    "confirmed_exposure",
    "request_drafted",
    "request_submitted",
    "verification_pending",
    "removed",
    "redacted",
    "suppressed",
    "deindexed",
    "rejected",
    "retained_due_to_law",
    "account_deleted",
    "account_anonymized",
    "account_deactivated_only",
    "needs_follow_up",
    "reappeared",
    "duplicate",
    "likely_duplicate",
    "reposted",
    "cached_copy",
    "mirror",
    "false_positive",
    "cannot_remove",
    "monitoring",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def in_git_repo(path: Path) -> bool:
    try:
        subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=path,
            capture_output=True,
            text=True,
            check=True,
        )
        return True
    except Exception:
        return False


def is_git_ignored(path: Path, pattern: str = ".ghost/") -> bool:
    try:
        result = subprocess.run(
            ["git", "check-ignore", "-q", pattern],
            cwd=path,
            capture_output=True,
            text=True,
        )
        return result.returncode == 0
    except Exception:
        return False


def is_git_tracked(path: Path, target: Path) -> bool:
    try:
        result = subprocess.run(
            ["git", "ls-files", "--error-unmatch", str(target)],
            cwd=path,
            capture_output=True,
            text=True,
        )
        return result.returncode == 0
    except Exception:
        return False


def fingerprint_record(*parts: str) -> str:
    normalized = "|".join((part or "").strip().lower() for part in parts)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def domain_for_url(url: str) -> str:
    parsed = urlparse(url or "")
    return parsed.netloc.lower().removeprefix("www.")


@dataclass
class Workspace:
    root: Path = Path(".ghost")

    @property
    def db_path(self) -> Path:
        return self.root / "footprint.db"

    @property
    def vault_path(self) -> Path:
        return self.root / "vault.enc"

    @property
    def salt_path(self) -> Path:
        return self.root / "vault.salt"

    def ensure(self) -> list[str]:
        warnings: list[str] = []
        self.root.mkdir(parents=True, exist_ok=True)
        for name in WORKSPACE_DIRS:
            (self.root / name).mkdir(parents=True, exist_ok=True)
        cwd = Path.cwd()
        if in_git_repo(cwd) and not is_git_ignored(cwd, ".ghost/"):
            warnings.append("Warning: .ghost/ is not ignored by git. Add it to .gitignore before storing sensitive evidence.")
        self.init_db()
        return warnings

    @contextmanager
    def connect(self):
        self.root.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(self.db_path)
        con.row_factory = sqlite3.Row
        try:
            yield con
            con.commit()
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def init_db(self) -> None:
        with self.connect() as con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                  version INTEGER PRIMARY KEY,
                  applied_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS records (
                  id TEXT PRIMARY KEY,
                  type TEXT NOT NULL,
                  category TEXT,
                  title TEXT,
                  source_url TEXT,
                  entity_name TEXT,
                  platform TEXT,
                  country TEXT DEFAULT 'India',
                  risk_score INTEGER DEFAULT 0,
                  risk_level TEXT DEFAULT 'low',
                  status TEXT DEFAULT 'discovered',
                  notes TEXT,
                  redacted_summary TEXT,
                  evidence_paths TEXT DEFAULT '[]',
                  created_at TEXT NOT NULL,
                  updated_at TEXT NOT NULL,
                  follow_up_at TEXT,
                  owner_action_required INTEGER DEFAULT 1,
                  next_step TEXT,
                  fingerprint TEXT UNIQUE,
                  metadata_json TEXT DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_records_type ON records(type);
                CREATE INDEX IF NOT EXISTS idx_records_category ON records(category);
                CREATE INDEX IF NOT EXISTS idx_records_risk ON records(risk_level, risk_score);
                CREATE INDEX IF NOT EXISTS idx_records_status ON records(status);
                CREATE INDEX IF NOT EXISTS idx_records_followup ON records(follow_up_at);

                CREATE TABLE IF NOT EXISTS action_log (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  created_at TEXT NOT NULL,
                  action TEXT NOT NULL,
                  record_id TEXT,
                  status TEXT,
                  summary TEXT,
                  metadata_json TEXT DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS sources (
                  id TEXT PRIMARY KEY,
                  normalized_url TEXT,
                  domain TEXT,
                  title TEXT,
                  category TEXT,
                  risk_score INTEGER DEFAULT 0,
                  risk_level TEXT DEFAULT 'low',
                  status TEXT DEFAULT 'discovered',
                  source_url TEXT,
                  snippet TEXT,
                  redacted_summary TEXT,
                  combination_risk_json TEXT DEFAULT '{}',
                  source_quality_json TEXT DEFAULT '{}',
                  created_at TEXT NOT NULL,
                  updated_at TEXT NOT NULL,
                  fingerprint TEXT UNIQUE
                );
                CREATE INDEX IF NOT EXISTS idx_sources_norm ON sources(normalized_url);
                CREATE INDEX IF NOT EXISTS idx_sources_domain ON sources(domain);
                CREATE INDEX IF NOT EXISTS idx_sources_category ON sources(category);
                CREATE INDEX IF NOT EXISTS idx_sources_status ON sources(status);
                CREATE INDEX IF NOT EXISTS idx_sources_risk ON sources(risk_level, risk_score);

                CREATE TABLE IF NOT EXISTS requests (
                  id TEXT PRIMARY KEY,
                  source_id TEXT,
                  request_type TEXT,
                  status TEXT DEFAULT 'drafted',
                  draft_path TEXT,
                  validation_json TEXT DEFAULT '{}',
                  created_at TEXT NOT NULL,
                  updated_at TEXT NOT NULL,
                  submitted_at TEXT,
                  response_at TEXT,
                  escalation_at TEXT,
                  resolved_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_requests_source ON requests(source_id);
                CREATE INDEX IF NOT EXISTS idx_requests_status ON requests(status);

                CREATE TABLE IF NOT EXISTS request_versions (
                  id TEXT PRIMARY KEY,
                  request_id TEXT NOT NULL,
                  version INTEGER NOT NULL,
                  draft_path TEXT NOT NULL,
                  validation_json TEXT DEFAULT '{}',
                  created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_request_versions_request ON request_versions(request_id, version);

                CREATE TABLE IF NOT EXISTS evidence (
                  id TEXT PRIMARY KEY,
                  source_id TEXT,
                  evidence_type TEXT,
                  path TEXT,
                  sha256 TEXT,
                  captured_at TEXT NOT NULL,
                  chain_of_custody TEXT,
                  notes TEXT,
                  metadata_json TEXT DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_source ON evidence(source_id);
                CREATE INDEX IF NOT EXISTS idx_evidence_sha ON evidence(sha256);

                CREATE TABLE IF NOT EXISTS followups (
                  id TEXT PRIMARY KEY,
                  source_id TEXT,
                  task_id TEXT,
                  due_at TEXT,
                  status TEXT DEFAULT 'open',
                  summary TEXT,
                  created_at TEXT NOT NULL,
                  completed_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_followups_due ON followups(due_at, status);

                CREATE TABLE IF NOT EXISTS documents_shared (
                  id TEXT PRIMARY KEY,
                  entity_name TEXT,
                  document_type TEXT,
                  masked_or_unmasked TEXT,
                  date_shared TEXT,
                  purpose TEXT,
                  channel TEXT,
                  retention_promised TEXT,
                  deletion_requested INTEGER DEFAULT 0,
                  deletion_confirmed INTEGER DEFAULT 0,
                  follow_up_at TEXT,
                  notes TEXT,
                  created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS breaches (
                  id TEXT PRIMARY KEY,
                  breached_email TEXT,
                  breach_name TEXT,
                  exposed_data_json TEXT DEFAULT '[]',
                  password_exposed INTEGER DEFAULT 0,
                  actions_json TEXT DEFAULT '[]',
                  status TEXT DEFAULT 'needs_review',
                  created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS accounts (
                  id TEXT PRIMARY KEY,
                  platform TEXT,
                  account_identifier TEXT,
                  domain TEXT,
                  email TEXT,
                  username TEXT,
                  recommendation TEXT,
                  status TEXT DEFAULT 'needs_review',
                  created_at TEXT NOT NULL,
                  updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_accounts_domain ON accounts(domain);
                CREATE INDEX IF NOT EXISTS idx_accounts_identifier ON accounts(account_identifier);

                CREATE TABLE IF NOT EXISTS graph_edges (
                  id TEXT PRIMARY KEY,
                  from_node TEXT,
                  to_node TEXT,
                  edge_type TEXT,
                  source_id TEXT,
                  weight INTEGER DEFAULT 1,
                  created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tasks (
                  id TEXT PRIMARY KEY,
                  source_id TEXT,
                  title TEXT NOT NULL,
                  task_type TEXT,
                  status TEXT DEFAULT 'open',
                  priority INTEGER DEFAULT 0,
                  due_at TEXT,
                  required_evidence TEXT,
                  expected_followup TEXT,
                  created_at TEXT NOT NULL,
                  completed_at TEXT,
                  fingerprint TEXT UNIQUE
                );
                CREATE INDEX IF NOT EXISTS idx_tasks_status_priority ON tasks(status, priority);
                CREATE INDEX IF NOT EXISTS idx_tasks_due ON tasks(due_at);

                CREATE TABLE IF NOT EXISTS snapshots (
                  id TEXT PRIMARY KEY,
                  period TEXT NOT NULL,
                  score INTEGER DEFAULT 0,
                  report_path TEXT,
                  data_json TEXT DEFAULT '{}',
                  created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_snapshots_period ON snapshots(period);

                CREATE TABLE IF NOT EXISTS plugin_runs (
                  id TEXT PRIMARY KEY,
                  plugin_name TEXT NOT NULL,
                  dry_run INTEGER DEFAULT 1,
                  network_access_required INTEGER DEFAULT 0,
                  pii_disclosure_json TEXT DEFAULT '{}',
                  status TEXT,
                  started_at TEXT NOT NULL,
                  finished_at TEXT,
                  audit_json TEXT DEFAULT '{}'
                );
                """
            )
            con.execute("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(?, ?)", (2, utc_now()))
            con.execute("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(?, ?)", (3, utc_now()))

    def add_record(self, record: dict[str, Any]) -> dict[str, Any]:
        now = utc_now()
        rid = record.get("id") or make_id(record.get("type", "rec"))
        fp = record.get("fingerprint") or fingerprint_record(
            record.get("source_url", ""),
            record.get("entity_name", ""),
            record.get("platform", ""),
            record.get("category", ""),
        )
        payload = {
            "id": rid,
            "type": record.get("type", "source"),
            "category": record.get("category", "unknown"),
            "title": record.get("title", ""),
            "source_url": record.get("source_url") or record.get("url", ""),
            "entity_name": record.get("entity_name", ""),
            "platform": record.get("platform", ""),
            "country": record.get("country", "India"),
            "risk_score": int(record.get("risk_score", 0)),
            "risk_level": record.get("risk_level", "low"),
            "status": record.get("status", "discovered"),
            "notes": record.get("notes", ""),
            "redacted_summary": record.get("redacted_summary", ""),
            "evidence_paths": json.dumps(record.get("evidence_paths", [])),
            "created_at": record.get("created_at", now),
            "updated_at": now,
            "follow_up_at": record.get("follow_up_at"),
            "owner_action_required": int(record.get("owner_action_required", 1)),
            "next_step": record.get("next_step", ""),
            "fingerprint": fp,
            "metadata_json": json.dumps(record.get("metadata", record.get("metadata_json", {}))),
        }
        with self.connect() as con:
            con.execute(
                """
                INSERT OR IGNORE INTO records (
                  id,type,category,title,source_url,entity_name,platform,country,risk_score,risk_level,status,notes,
                  redacted_summary,evidence_paths,created_at,updated_at,follow_up_at,owner_action_required,next_step,
                  fingerprint,metadata_json
                ) VALUES (
                  :id,:type,:category,:title,:source_url,:entity_name,:platform,:country,:risk_score,:risk_level,
                  :status,:notes,:redacted_summary,:evidence_paths,:created_at,:updated_at,:follow_up_at,
                  :owner_action_required,:next_step,:fingerprint,:metadata_json
                )
                """,
                payload,
            )
            con.execute(
                "INSERT INTO action_log(created_at, action, record_id, status, summary) VALUES(?,?,?,?,?)",
                (now, "record_add", rid, payload["status"], payload["redacted_summary"] or payload["title"]),
            )
            self._sync_typed_record(con, payload)
        return self.get_record(rid) or payload

    def _sync_typed_record(self, con: sqlite3.Connection, payload: dict[str, Any]) -> None:
        rtype = payload.get("type")
        now = payload.get("updated_at") or utc_now()
        metadata = json.loads(payload.get("metadata_json") or "{}")
        if rtype == "source":
            url = payload.get("source_url", "")
            con.execute(
                """
                INSERT OR REPLACE INTO sources(
                  id, normalized_url, domain, title, category, risk_score, risk_level, status, source_url, snippet,
                  redacted_summary, combination_risk_json, source_quality_json, created_at, updated_at, fingerprint
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    payload["id"],
                    fingerprint_record(url) if url else "",
                    domain_for_url(url),
                    payload.get("title", ""),
                    payload.get("category", ""),
                    payload.get("risk_score", 0),
                    payload.get("risk_level", "low"),
                    payload.get("status", "discovered"),
                    url,
                    metadata.get("snippet", ""),
                    payload.get("redacted_summary", ""),
                    json.dumps(metadata.get("combination_risk", {})),
                    json.dumps(metadata.get("source_quality", {})),
                    payload.get("created_at", now),
                    now,
                    payload.get("fingerprint", ""),
                ),
            )
        elif rtype == "evidence":
            con.execute(
                "INSERT OR REPLACE INTO evidence(id, source_id, evidence_type, path, sha256, captured_at, chain_of_custody, notes, metadata_json) VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    payload["id"],
                    metadata.get("source_id") or payload.get("source_url", ""),
                    metadata.get("evidence_type", payload.get("category", "")),
                    (payload.get("evidence_paths") and json.loads(payload.get("evidence_paths", "[]"))[0]) if payload.get("evidence_paths") else metadata.get("path", ""),
                    metadata.get("sha256", ""),
                    payload.get("created_at", now),
                    metadata.get("chain_of_custody", ""),
                    payload.get("notes", ""),
                    json.dumps(metadata),
                ),
            )
        elif rtype == "followup":
            con.execute(
                "INSERT OR REPLACE INTO followups(id, source_id, task_id, due_at, status, summary, created_at, completed_at) VALUES(?,?,?,?,?,?,?,?)",
                (payload["id"], metadata.get("source_id") or payload.get("entity_name", ""), metadata.get("task_id", ""), payload.get("follow_up_at"), payload.get("status", "open"), payload.get("redacted_summary", ""), payload.get("created_at", now), None),
            )
        elif rtype == "account":
            con.execute(
                "INSERT OR REPLACE INTO accounts(id, platform, account_identifier, domain, email, username, recommendation, status, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (payload["id"], payload.get("platform", ""), payload.get("entity_name", ""), domain_for_url(payload.get("source_url", "")), metadata.get("email", ""), metadata.get("username", ""), payload.get("next_step", ""), payload.get("status", ""), payload.get("created_at", now), now),
            )

    def add_records_batch(self, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [self.add_record(record) for record in records]

    def migrate(self) -> dict[str, Any]:
        self.init_db()
        with self.connect() as con:
            versions = [row[0] for row in con.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()]
        return {"database": str(self.db_path), "schema_versions": versions, "current": max(versions) if versions else 0}

    def schema_status(self) -> dict[str, Any]:
        with self.connect() as con:
            rows = con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
            versions = con.execute("SELECT version, applied_at FROM schema_migrations ORDER BY version").fetchall()
        return {"tables": [r[0] for r in rows], "migrations": [dict(v) for v in versions]}

    def update_status(self, record_id: str, status: str) -> dict[str, Any]:
        if status not in VALID_STATUSES:
            raise ValueError(f"Invalid status: {status}")
        now = utc_now()
        with self.connect() as con:
            con.execute("UPDATE records SET status=?, updated_at=? WHERE id=?", (status, now, record_id))
            con.execute(
                "INSERT INTO action_log(created_at, action, record_id, status, summary) VALUES(?,?,?,?,?)",
                (now, "status_update", record_id, status, ""),
            )
        record = self.get_record(record_id)
        if not record:
            raise KeyError(record_id)
        return record

    def get_record(self, record_id: str) -> dict[str, Any] | None:
        with self.connect() as con:
            row = con.execute("SELECT * FROM records WHERE id=?", (record_id,)).fetchone()
        return row_to_record(row) if row else None

    def list_records(self, *, critical: bool = False, record_type: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if critical:
            clauses.append("risk_level=?")
            params.append("critical")
        if record_type:
            clauses.append("type=?")
            params.append(record_type)
        query = "SELECT * FROM records"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY risk_score DESC, follow_up_at IS NULL, follow_up_at ASC, updated_at DESC"
        with self.connect() as con:
            rows = con.execute(query, params).fetchall()
        return [row_to_record(row) for row in rows]

    def log(self, action: str, record_id: str | None, status: str, summary: str, metadata: dict[str, Any] | None = None) -> None:
        with self.connect() as con:
            con.execute(
                "INSERT INTO action_log(created_at, action, record_id, status, summary, metadata_json) VALUES(?,?,?,?,?,?)",
                (utc_now(), action, record_id, status, summary, json.dumps(metadata or {})),
            )


def row_to_record(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["evidence_paths"] = json.loads(data.get("evidence_paths") or "[]")
    data["metadata"] = json.loads(data.pop("metadata_json", "{}") or "{}")
    return data


def make_id(prefix: str) -> str:
    import uuid

    return f"{prefix}_{uuid.uuid4().hex[:10]}"
