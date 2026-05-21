from __future__ import annotations

import argparse
import csv
import email
import json
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from .account_sprawl import cluster_accounts
from .advisor import checklist as advisor_checklist
from .alias_strategy import plan_aliases
from .classify import classify_and_score, classify_source
from .config import ensure_config, load_config
from .console import print_info, records_table, tasks_table
from .console import print_json as rich_json
from .content_scan import scan_file
from .documents import DOCUMENT_TYPES, batch_watermark, preview_metadata, watermark_copy
from .evidence_capture import import_evidence
from .evidence_pack import build_evidence_pack
from .export import private_encrypted_export, redacted_export
from .followups import due_followups
from .forensics.evidence import evidence_record
from .forensics.local_files import scan_directory
from .forensics.password_manager import import_password_manager_csv
from .graph import (
    bridge_identifiers,
    build_graph,
    identity_clusters,
    reappearance_chains,
    removal_recommendations,
    top_risks,
)
from .india_hardening import SIM_SWAP_UPI_CHECKLIST
from .logging_utils import log_jsonl
from .monitoring import detect_reappearances
from .ocr import scan_image
from .planner import plan as build_plan
from .playbooks import get_playbook, list_playbooks
from .plugin_runner import run_plugin
from .plugins import list_plugins
from .policy import apply_rules, ensure_policy_file
from .profile import delete_field, merge_profile
from .redact import FULL_PRIVATE, REDACTED, redact_text, redacted_json, safe_display_path
from .reports import critical_report, html_report, india_report, monthly_report, write_pdf_report
from .request_review import approve_manual, diff_versions, mark_submitted, open_request, review_request, save_version
from .request_validator import checklist as request_checklist
from .request_validator import validate_draft
from .requests_lifecycle import list_requests, save_draft, update_request_status
from .score import attack_surface
from .searches import generate_category_queries, generate_global_queries, generate_india_queries
from .snapshots import create_snapshot, diff_snapshots
from .tasks import complete_task, ensure_tasks_for_source, list_tasks, next_tasks
from .templates import account_delete_request, dpdp_request, request_draft, residence_request
from .threat_model import THREATS
from .threat_model import profile as threat_profile
from .threat_model import report as threat_report
from .trackers.aadhaar import AADHAAR_CHECKLIST
from .trackers.aadhaar import LIMIT_NOTE as AADHAAR_LIMIT_NOTE
from .trackers.bank_kyc import BANK_FRAUD_CHECKLIST, RETENTION_NOTE
from .trackers.brokers import GLOBAL_BROKERS, INDIA_BROKERS
from .trackers.residence import RESIDENCE_SOURCES
from .trackers.search_cleanup import WORKFLOW as SEARCH_CLEANUP_WORKFLOW
from .vault import Vault, VaultError, get_passphrase
from .verification import STATE_TO_STATUS, STATES, schedule_days
from .verification import checklist as verification_checklist
from .workspace import VALID_STATUSES, Workspace


def workspace_from_args(args: argparse.Namespace) -> Workspace:
    return Workspace(Path(args.workspace))


def vault_from_args(args: argparse.Namespace) -> Vault:
    return Vault(workspace_from_args(args))


def ensure_workspace(args: argparse.Namespace) -> Workspace:
    ws = workspace_from_args(args)
    warnings = ws.ensure()
    for warning in warnings:
        print(warning, file=sys.stderr)
    return ws


def load_vault(args: argparse.Namespace) -> tuple[Vault, str, dict[str, Any]]:
    vault = vault_from_args(args)
    passphrase = get_passphrase()
    return vault, passphrase, vault.load(passphrase)


def print_safe(payload: Any, *, mode: str = REDACTED) -> None:
    if isinstance(payload, str):
        print_info("Footprint", redact_text(payload, mode=mode))
    else:
        if mode != FULL_PRIVATE:
            rich_json(payload)
        else:
            print(json.dumps(payload, indent=2, sort_keys=True, default=str))


def cmd_init(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    ensure_config(ws.root)
    ensure_policy_file(ws.root)
    passphrase = get_passphrase(confirm=True)
    Vault(ws).init(passphrase, india_first=args.india_first)
    print_info("Initialized", f"Workspace: {safe_display_path(ws.root)}\nEncrypted vault: vault.enc\nTyped SQLite schema: footprint.db\nConfig: config.yaml\nPolicy rules: policy_rules.yaml")


def cmd_vault_status(args: argparse.Namespace) -> None:
    ensure_workspace(args)
    print_safe(vault_from_args(args).status())


def cmd_vault_change_password(args: argparse.Namespace) -> None:
    vault = vault_from_args(args)
    old = get_passphrase()
    new = get_passphrase(confirm=True)
    vault.change_password(old, new)
    print("Vault password changed.")


def cmd_vault_backup(args: argparse.Namespace) -> None:
    vault = vault_from_args(args)
    path = private_encrypted_export(vault, args.output)
    print(f"Encrypted vault backup written to {safe_display_path(path)}")


def profile_updates(args: argparse.Namespace) -> dict[str, Any]:
    return {
        "legal_name": args.legal_name or args.name,
        "previous_names": args.previous_name or [],
        "nicknames": args.nickname or [],
        "date_of_birth": args.date_of_birth,
        "gender": args.gender,
        "city": args.city,
        "state": args.state,
        "country": args.country,
        "mobile_numbers": args.mobile or [],
        "email_addresses": args.email or [],
        "current_address": args.current_address,
        "previous_addresses": args.previous_address or [],
        "alternate_contact_numbers": args.alternate_contact or [],
        "aadhaar_last4": args.aadhaar_last4,
        "aadhaar_full": args.aadhaar_full,
        "pan_last4_or_masked": args.pan_last4_or_masked or args.pan_last4,
        "pan_full": args.pan_full,
        "passport_ref": args.passport_ref,
        "voter_id_ref": args.voter_id_ref,
        "driving_licence_ref": args.driving_licence_ref,
        "banks_used": args.bank or [],
        "bank_account_last4": args.account_last4 or [],
        "ifsc": args.ifsc,
        "upi_ids": args.upi or [],
        "wallet_apps": args.wallet_app or [],
        "bnpl_apps": args.bnpl_app or [],
        "loan_apps": args.loan_app or [],
        "trading_demat_apps": args.trading_app or [],
        "mutual_fund_platforms": args.mutual_fund_platform or [],
        "insurance_providers": args.insurance_provider or [],
        "ckyc_kra_notes": args.ckyc_kra_notes,
        "usernames": args.username or [],
        "social_handles": args.social_handle or [],
        "social_profile_urls": args.social_profile_url or [],
        "job_portals": args.job_portal or [],
        "old_email_addresses": args.old_email or [],
        "domains_owned": args.domain or [],
        "code_usernames": args.code_username or [],
        "public_cloud_accounts": args.cloud_account or [],
        "old_websites_blogs_forums": args.old_site or [],
        "company_director_references": args.company_director_ref or [],
        "gst_references": args.gst_ref or [],
        "mca_references": args.mca_ref or [],
        "professional_listings": args.professional_listing or [],
        "property_rental_portals": args.property_portal or [],
    }


def guard_full_private_fields(updates: dict[str, Any], allow: bool) -> None:
    if allow:
        return
    blocked = [key for key in ("aadhaar_full", "pan_full", "ifsc") if updates.get(key)]
    if blocked:
        raise SystemExit(f"Refusing to store full private identifiers without --allow-full-private: {', '.join(blocked)}")


def cmd_profile_add(args: argparse.Namespace) -> None:
    vault, passphrase, data = load_vault(args)
    updates = profile_updates(args)
    guard_full_private_fields(updates, args.allow_full_private)
    data["profile"] = merge_profile(data.get("profile", {}), updates, allow_full_private=args.allow_full_private)
    vault.save(data, passphrase)
    print("Profile updated in encrypted vault. Normal output remains redacted.")


def cmd_profile_show(args: argparse.Namespace) -> None:
    _, _, data = load_vault(args)
    if args.full_private:
        print_safe(data.get("profile", {}), mode=FULL_PRIVATE)
    else:
        print_safe(data.get("profile", {}))


def cmd_profile_delete_field(args: argparse.Namespace) -> None:
    vault, passphrase, data = load_vault(args)
    data["profile"] = delete_field(data.get("profile", {}), args.field)
    vault.save(data, passphrase)
    print(f"Deleted field from encrypted profile: {args.field}")


def cmd_profile_export(args: argparse.Namespace) -> None:
    vault, _, data = load_vault(args)
    if args.encrypted:
        path = private_encrypted_export(vault, args.output)
        print(f"Encrypted profile/vault export written to {safe_display_path(path)}")
        return
    text = redacted_export({"profile": data.get("profile", {})}, args.output)
    if not args.output:
        print(text)
    else:
        print(f"Redacted profile export written to {safe_display_path(args.output)}")


def cmd_searches_generate(args: argparse.Namespace) -> None:
    _, _, data = load_vault(args)
    profile = data.get("profile", {})
    if args.global_scope:
        queries = generate_global_queries(profile)
    elif args.category:
        queries = generate_category_queries(profile, args.category)
    else:
        queries = generate_india_queries(profile)
    if args.export:
        Path(args.export).write_text("\n".join(row["query"] for row in queries), encoding="utf-8")
        print(f"Wrote {len(queries)} manual queries to {safe_display_path(args.export)}. Treat this file as sensitive.")
    else:
        print_safe(queries)
        print("Manual-review queries only. No search engine scraping or network calls were performed.")


def read_results_file(path: str) -> list[dict[str, Any]]:
    file_path = Path(path)
    if file_path.suffix.lower() == ".json":
        payload = json.loads(file_path.read_text(encoding="utf-8"))
        return payload.get("results", payload) if isinstance(payload, dict) else payload
    with file_path.open(newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def normalize_source(item: dict[str, Any]) -> dict[str, Any]:
    original_note = item.get("notes") or item.get("note") or item.get("snippet") or ""
    raw = {
        "type": "source",
        "title": item.get("title", ""),
        "source_url": item.get("source_url") or item.get("url") or item.get("link") or "",
        "platform": item.get("platform", ""),
        "country": item.get("country", "India"),
        "notes": redact_text(original_note),
        "redacted_summary": redact_text(item.get("redacted_summary") or item.get("snippet") or item.get("title") or ""),
        "status": item.get("status", "discovered"),
        "metadata": {"snippet": item.get("snippet", "")},
    }
    scored = classify_and_score({**raw, "url": raw["source_url"], "snippet": item.get("snippet", "") or original_note, "notes": original_note})
    raw["category"] = scored["category"]
    raw["metadata"]["categories"] = scored["categories"]
    raw["metadata"]["reasons"] = scored["reasons"]
    raw["metadata"]["dimensions"] = scored["dimensions"]
    raw["metadata"]["combination_risk"] = scored.get("combination_risk")
    raw["metadata"]["source_quality"] = scored.get("source_quality")
    raw["risk_score"] = scored["risk_score"]
    raw["risk_level"] = scored["risk_level"]
    raw["next_step"] = next_step_for(raw["risk_level"], raw["category"])
    return raw


def next_step_for(risk_level: str, category: str) -> str:
    if risk_level == "critical":
        return "Preserve evidence, draft removal/redaction request, and schedule follow-up."
    if category in {"court_or_public_record", "gst_mca_business_record"}:
        return "Review legal/public-record retention limits before requesting correction or redaction."
    return "Review manually and decide whether to remove, redact, suppress, or monitor."


def cmd_searches_import_results(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    rows = read_results_file(args.file)
    normalized = [normalize_source(row) for row in rows]
    added = ws.add_records_batch(normalized)
    for source in added:
        ensure_tasks_for_source(ws, source)
        apply_rules(ws, source)
    log_jsonl(ws.root, "search_results_imported", count=len(added), file=args.file)
    print_info("Import Complete", f"Imported {len(added)} result rows, batch-classified risk, and generated task candidates.")


def cmd_searches_import_pasted(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print("Paste one URL or 'title | url | snippet' per line, then end input with Ctrl+Z/Ctrl+D.", file=sys.stderr)
    rows = []
    for line in sys.stdin:
        parts = [p.strip() for p in line.strip().split("|")]
        if not parts or not parts[0]:
            continue
        if len(parts) == 1:
            rows.append({"url": parts[0]})
        else:
            rows.append({"title": parts[0], "url": parts[1], "snippet": parts[2] if len(parts) > 2 else ""})
    for row in rows:
        ws.add_record(normalize_source(row))
    print(f"Imported {len(rows)} pasted results.")


def cmd_searches_export(args: argparse.Namespace) -> None:
    _, _, data = load_vault(args)
    queries = generate_india_queries(data.get("profile", {}))
    Path(args.file).write_text("\n".join(row["query"] for row in queries), encoding="utf-8")
    print(f"Wrote {len(queries)} India-first manual queries to {safe_display_path(args.file)}. Treat this file as sensitive.")


def cmd_sources_add(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = normalize_source({"url": args.url, "note": args.note or "", "title": args.title or ""})
    added = ws.add_record(record)
    ensure_tasks_for_source(ws, added)
    apply_rules(ws, added)
    print_safe(added)


def get_record_or_exit(ws: Workspace, record_id: str) -> dict[str, Any]:
    record = ws.get_record(record_id)
    if not record:
        raise SystemExit(f"Record not found: {record_id}")
    return record


def cmd_sources_list(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    records = ws.list_records(critical=args.critical, record_type="source")
    records_table(records, title="Sources")


def cmd_sources_classify(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = get_record_or_exit(ws, args.source_id)
    cats = classify_source(record.get("source_url", ""), record.get("title", ""), record.get("redacted_summary", ""), record.get("notes", ""))
    record["metadata"]["categories"] = cats
    print_safe({"id": args.source_id, "categories": cats})


def cmd_sources_risk_score(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = normalize_source(get_record_or_exit(ws, args.source_id))
    print_safe({"id": args.source_id, "risk_score": record["risk_score"], "risk_level": record["risk_level"], "next_step": record["next_step"]})


def cmd_sources_update_status(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(ws.update_status(args.source_id, args.status))


def cmd_aadhaar_checklist(args: argparse.Namespace) -> None:
    print("Aadhaar containment checklist")
    for item in AADHAAR_CHECKLIST:
        print(f"- {item}")
    print(f"\n{AADHAAR_LIMIT_NOTE}")


def cmd_aadhaar_entity_add(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = {
        "type": "aadhaar_entity",
        "category": "aadhaar_exposure",
        "entity_name": args.entity,
        "title": args.entity,
        "status": "needs_review",
        "notes": redact_text(args.note or ""),
        "redacted_summary": f"Entity holding Aadhaar copy: {redact_text(args.entity)}; truly needs Aadhaar: {args.needs_aadhaar}",
        "risk_score": 40 if args.unmasked else 15,
        "risk_level": "high" if args.unmasked else "medium",
        "next_step": "Request deletion/replacement of unmasked Aadhaar copy where lawful and accepted.",
    }
    print_safe(ws.add_record(record))


def cmd_aadhaar_incident_add(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = {
        "type": "aadhaar_incident",
        "category": "aadhaar_exposure",
        "title": "Aadhaar suspicious authentication/use",
        "status": "confirmed_exposure",
        "notes": redact_text(args.description),
        "redacted_summary": redact_text(args.description),
        "risk_score": 80,
        "risk_level": "critical",
        "next_step": "Preserve authentication record and track UIDAI complaint number.",
        "metadata": {"complaint_number": redact_text(args.complaint_number or "")},
    }
    print_safe(ws.add_record(record))


def cmd_aadhaar_request_private_entity_deletion(args: argparse.Namespace) -> None:
    _, _, data = load_vault(args)
    source = {"entity_name": args.entity, "category": "aadhaar_exposure"}
    print_safe(request_draft(data.get("profile", {}), source, "aadhaar_copy_deletion_from_private_entity"))


def cmd_aadhaar_report(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    records = [r for r in ws.list_records() if r.get("category") == "aadhaar_exposure"]
    print_safe(records)


def cmd_pan_checklist(args: argparse.Namespace) -> None:
    for item in [
        "Track where PAN was submitted.",
        "Track public PAN exposure.",
        "Remove PAN from resumes/PDFs/websites.",
        "Request redaction from private platforms.",
        "Track financial entities that legally retain PAN.",
        "Avoid sharing PAN except where required.",
        "Monitor credit/loan/fintech account misuse manually.",
        "Track suspicious GST/MCA/business references if relevant.",
    ]:
        print(f"- {item}")


def cmd_residence_scan_plan(args: argparse.Namespace) -> None:
    for item in RESIDENCE_SOURCES:
        print(f"- {item}")


def cmd_residence_add_source(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(ws.add_record(normalize_source({"url": args.url, "note": args.note or "residential address exposure", "title": args.title or ""})))


def cmd_residence_request(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    _, _, data = load_vault(args)
    source = get_record_or_exit(ws, args.source_id)
    ws.update_status(args.source_id, "request_drafted")
    draft = residence_request(data.get("profile", {}), source)
    saved = save_draft(ws, args.source_id, "residence_address_redaction", draft)
    print_safe({"draft": draft, "saved": saved})


def cmd_residence_report(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe([r for r in ws.list_records() if r.get("category") == "residence_exposure"])


def cmd_bank_exposure_add(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = {
        "type": "bank_kyc",
        "category": "bank_or_upi_exposure",
        "entity_name": args.institution or "",
        "platform": args.kind,
        "title": f"Bank/KYC exposure: {args.kind}",
        "status": "confirmed_exposure",
        "notes": redact_text(args.description or ""),
        "redacted_summary": redact_text(f"{args.kind} exposure at {args.institution or 'unknown institution'} {args.upi_id or ''}"),
        "risk_score": 85 if args.kind in {"bank-account", "ifsc", "statement", "passbook", "cheque", "ckyc", "kra"} else 65,
        "risk_level": "critical" if args.kind in {"bank-account", "ifsc", "statement", "passbook", "cheque", "ckyc", "kra"} else "high",
        "next_step": "Request suppression/redaction where lawful; preserve evidence and track complaint IDs.",
    }
    print_safe(ws.add_record(record))


def cmd_bank_fraud_checklist(args: argparse.Namespace) -> None:
    for item in BANK_FRAUD_CHECKLIST:
        print(f"- {item}")
    print(f"\n{RETENTION_NOTE}")


def cmd_bank_request_redaction(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    _, _, data = load_vault(args)
    source = get_record_or_exit(ws, args.source_id)
    ws.update_status(args.source_id, "request_drafted")
    draft = request_draft(data.get("profile", {}), source, "bank_kyc_data_minimization")
    saved = save_draft(ws, args.source_id, "bank_kyc_data_minimization", draft)
    print_safe({"draft": draft, "saved": saved})


def cmd_bank_report(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe([r for r in ws.list_records() if r.get("category") in {"bank_or_upi_exposure", "kyc_document_exposure"}])


def cmd_dpdp_draft(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    _, _, data = load_vault(args)
    source = get_record_or_exit(ws, args.source_id)
    ws.update_status(args.source_id, "request_drafted")
    draft = dpdp_request(data.get("profile", {}), source, args.type)
    saved = save_draft(ws, args.source_id, args.type, draft)
    print_safe({"draft": draft, "saved": saved})


def cmd_accounts_add(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = {
        "type": "account",
        "category": "old_account",
        "platform": args.platform,
        "entity_name": args.account_identifier or args.platform,
        "title": args.platform,
        "status": "needs_review",
        "notes": redact_text(args.notes or ""),
        "redacted_summary": redact_text(f"{args.platform} account {args.account_identifier or ''}"),
        "risk_score": 35,
        "risk_level": "medium",
        "next_step": "Review account; delete, anonymize, or minimize if unused.",
    }
    print_safe(ws.add_record(record))


def cmd_accounts_import_password_manager(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    accounts = import_password_manager_csv(args.csv)
    for account in accounts:
        ws.add_record(
            {
                "type": "account",
                "category": "old_account",
                "platform": account["platform"],
                "entity_name": account["account_identifier"],
                "source_url": account["url"],
                "redacted_summary": redact_text(f"{account['platform']} {account['account_identifier']}"),
                "risk_score": 30,
                "risk_level": "medium",
                "status": "needs_review",
                "next_step": "Review for deletion/anonymization. Password fields were discarded.",
            }
        )
    print(f"Imported {len(accounts)} account records. Password fields were not stored.")


def cmd_accounts_draft_delete(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    _, _, data = load_vault(args)
    account = get_record_or_exit(ws, args.account_id)
    ws.update_status(args.account_id, "request_drafted")
    print_safe(account_delete_request(data.get("profile", {}), account))


def cmd_brokers_list(args: argparse.Namespace) -> None:
    print_safe(GLOBAL_BROKERS if args.global_list else INDIA_BROKERS)
    print("This list is not exhaustive. Manual verification is required.")


def cmd_brokers_add(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = {
        "type": "broker",
        "category": "indian_local_directory" if args.country.lower() == "india" else "global_data_broker",
        "title": args.name,
        "entity_name": args.name,
        "source_url": args.website or "",
        "country": args.country,
        "status": "needs_review",
        "redacted_summary": redact_text(args.notes or args.name),
        "risk_score": 55 if args.country.lower() == "india" else 45,
        "risk_level": "high" if args.country.lower() == "india" else "medium",
        "metadata": {"opt_out_url": args.opt_out_url, "captcha_expected": args.captcha_expected},
        "next_step": "Review broker process and prepare opt-out/removal draft.",
    }
    print_safe(ws.add_record(record))


def cmd_search_cleanup_add(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = normalize_source({"url": args.url, "note": "search engine cleanup candidate", "title": "Search cleanup"})
    record["type"] = "search_cleanup"
    record["category"] = "search_engine_result"
    record["metadata"]["engine"] = args.engine
    record["next_step"] = "Confirm source removed/changed, then prepare outdated content/deindex request."
    print_safe(ws.add_record(record))


def cmd_search_cleanup_draft(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    _, _, data = load_vault(args)
    source = get_record_or_exit(ws, args.source_id)
    print_safe(request_draft(data.get("profile", {}), source, "search_engine_deindex_after_source_removal"))
    print("\nWorkflow:")
    for step in SEARCH_CLEANUP_WORKFLOW:
        print(f"- {step}")


def cmd_breaches_add(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    exposed = args.exposed_data or []
    score = 90 if any(x.lower() in {"password", "financial", "identity"} for x in exposed) else 65
    record = {
        "type": "breach",
        "category": "breach_or_leak",
        "title": args.name,
        "entity_name": args.email,
        "status": "confirmed_exposure",
        "redacted_summary": redact_text(f"{args.email} in {args.name}: {', '.join(exposed)}"),
        "risk_score": score,
        "risk_level": "critical" if score >= 80 else "high",
        "metadata": {"exposed_data_types": exposed, "password_exposed": "password" in [x.lower() for x in exposed]},
        "next_step": "Change password, enable 2FA, replace alias, and delete unused account if applicable.",
    }
    print_safe(ws.add_record(record))


def cmd_breaches_plan(args: argparse.Namespace) -> None:
    from .osint.breaches import breach_plan

    for item in breach_plan():
        print(f"- {item}")


def cmd_breaches_report(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(ws.list_records(record_type="breach"))


def cmd_evidence_add(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    path = Path(args.path)
    if not path.exists():
        raise SystemExit(f"Evidence file not found: {safe_display_path(path)}")
    record_data = evidence_record(path, source_url=args.url or "", category=args.category or "", notes=redact_text(args.notes or ""))
    record = {
        "type": "evidence",
        "category": args.category or "unknown",
        "source_url": args.url or "",
        "title": path.name,
        "evidence_paths": [str(path)],
        "status": "discovered",
        "redacted_summary": redact_text(args.summary or path.name),
        "risk_score": int(args.risk_score or 0),
        "risk_level": args.risk_level or "low",
        "metadata": record_data,
        "next_step": "Use as local evidence for a reviewable request draft.",
    }
    print_safe(ws.add_record(record))


def cmd_evidence_list(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(ws.list_records(record_type="evidence"))


def cmd_evidence_export(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    data = {"evidence": ws.list_records(record_type="evidence")}
    if args.private_encrypted:
        path = vault_from_args(args).backup_encrypted(args.output)
        print(f"Private encrypted export written to {safe_display_path(path)}")
        return
    text = redacted_export(data, args.output)
    print(text if not args.output else f"Redacted evidence export written to {safe_display_path(args.output)}")


def cmd_monitor_run(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    from .trackers.followups import due

    records = ws.list_records()
    queue = sorted(records, key=lambda r: (-int(r.get("risk_score", 0)), r.get("follow_up_at") or "9999"))
    print_safe({"due_followups": due(records), "prioritized_task_queue": queue[:25]})


def cmd_report_monthly(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    _, _, data = load_vault(args)
    print(monthly_report({"profile": data.get("profile", {}), "records": ws.list_records()}, redacted=True))


def cmd_report_critical(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print(critical_report(ws.list_records(critical=True)))


def cmd_report_india(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print(india_report(ws.list_records()))


def cmd_export(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    vault, _, data = load_vault(args)
    if args.private_encrypted:
        path = private_encrypted_export(vault, args.output)
        print(f"Private encrypted export written to {safe_display_path(path)}")
        return
    payload = {"vault": data, "records": ws.list_records()}
    text = redacted_export(payload, args.output)
    print(text if not args.output else f"Redacted export written to {safe_display_path(args.output)}")


def cmd_threat_model_setup(args: argparse.Namespace) -> None:
    vault, passphrase, data = load_vault(args)
    selected = args.threat or ["general privacy"]
    data["threat_model"] = threat_profile(selected)
    vault.save(data, passphrase)
    print_safe(data["threat_model"])


def cmd_threat_model_show(args: argparse.Namespace) -> None:
    _, _, data = load_vault(args)
    print_safe(data.get("threat_model", threat_profile(["general privacy"])))


def cmd_report_threat_model(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    _, _, data = load_vault(args)
    threats = data.get("threat_model", {}).get("threats", ["general privacy"])
    print(redact_text(threat_report(ws.list_records(), threats)))


def graph_for_workspace(args: argparse.Namespace) -> dict[str, Any]:
    ws = ensure_workspace(args)
    profile: dict[str, Any] = {}
    vault = vault_from_args(args)
    if vault.exists():
        _, _, data = load_vault(args)
        profile = data.get("profile", {})
    return build_graph(profile, ws.list_records())


def cmd_graph_build(args: argparse.Namespace) -> None:
    graph = graph_for_workspace(args)
    path = workspace_from_args(args).root / "exports" / "lineage-graph.redacted.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(redacted_json(graph), encoding="utf-8")
    print(f"Built redacted graph with {len(graph['nodes'])} nodes and {len(graph['edges'])} edges at {safe_display_path(path)}")


def cmd_graph_show(args: argparse.Namespace) -> None:
    print_safe(graph_for_workspace(args))


def cmd_graph_export(args: argparse.Namespace) -> None:
    graph = graph_for_workspace(args)
    output = args.output or str(workspace_from_args(args).root / "exports" / "lineage-graph.redacted.json")
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    Path(output).write_text(redacted_json(graph), encoding="utf-8")
    print(f"Graph exported to {safe_display_path(output)}")


def cmd_graph_top_risks(args: argparse.Namespace) -> None:
    print_safe(top_risks(graph_for_workspace(args)))


def cmd_graph_bridge_identifiers(args: argparse.Namespace) -> None:
    print_safe(bridge_identifiers(graph_for_workspace(args)))


def cmd_graph_recommend_removals(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(removal_recommendations(graph_for_workspace(args), ws.list_records(), limit=5))


def cmd_graph_clusters(args: argparse.Namespace) -> None:
    print_safe(identity_clusters(graph_for_workspace(args)))


def cmd_graph_reappearance_chains(args: argparse.Namespace) -> None:
    print_safe(reappearance_chains(ensure_workspace(args).list_records()))


def cmd_playbooks_list(args: argparse.Namespace) -> None:
    print_safe(list_playbooks())


def cmd_playbooks_show(args: argparse.Namespace) -> None:
    print_safe(get_playbook(args.playbook_id))


def cmd_playbooks_run(args: argparse.Namespace) -> None:
    pb = get_playbook(args.playbook_id)
    if not args.dry_run:
        print("Playbooks are review-only in this build. Re-run with --dry-run to preview steps.")
        return
    print_safe(pb)


def cmd_playbooks_assign(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = get_record_or_exit(ws, args.source_id)
    pb = get_playbook(args.playbook_id)
    meta = record.get("metadata", {})
    meta["playbook_id"] = pb["id"]
    ws.add_record({
        "id": f"playbook_{args.source_id}_{args.playbook_id}",
        "type": "playbook_assignment",
        "category": record.get("category"),
        "title": f"Playbook assigned: {pb['title']}",
        "entity_name": args.source_id,
        "status": "needs_review",
        "redacted_summary": f"{pb['id']} assigned to {args.source_id}",
        "metadata": {"source_id": args.source_id, "playbook": pb},
        "risk_score": record.get("risk_score", 0),
        "risk_level": record.get("risk_level", "low"),
        "next_step": "Follow playbook discovery/evidence/request/verification steps.",
    })
    print_safe({"assigned": pb["id"], "source_id": args.source_id})


def cmd_verify(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = get_record_or_exit(ws, args.source_id)
    print_safe({"source": record, "checklist": verification_checklist(record)})


def cmd_verify_checklist(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    for item in verification_checklist(get_record_or_exit(ws, args.source_id)):
        print(f"- {redact_text(item)}")


def cmd_verify_mark(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    state = args.state
    if state not in STATES and state not in {s.replace(" ", "-") for s in STATES}:
        raise SystemExit(f"Unknown verification state: {state}")
    normalized = state.replace("-", " ")
    status = STATE_TO_STATUS.get(normalized, "verification_pending")
    record = ws.update_status(args.source_id, status)
    record["metadata"]["verification_state"] = normalized
    ws.log("verification_mark", args.source_id, status, normalized)
    print_safe({"id": args.source_id, "verification_state": normalized, "status": status})


def cmd_verify_schedule(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = get_record_or_exit(ws, args.source_id)
    follow_up_at = schedule_days(record, args.days)
    ws.add_record({
        "type": "followup",
        "category": record.get("category"),
        "title": f"Verify {args.source_id}",
        "entity_name": args.source_id,
        "status": "needs_follow_up",
        "follow_up_at": follow_up_at,
        "redacted_summary": f"Verification recheck for {args.source_id}",
        "risk_score": record.get("risk_score", 0),
        "risk_level": record.get("risk_level", "low"),
        "metadata": {"source_id": args.source_id, "due_at": follow_up_at},
    })
    print_safe({"source_id": args.source_id, "follow_up_at": follow_up_at})


def cmd_verify_due(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(due_followups(ws.list_records()))


def cmd_followups_list(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(ws.list_records(record_type="followup"))


def cmd_followups_due(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(due_followups(ws.list_records()))


def cmd_followups_complete(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(ws.update_status(args.id, "removed"))


def cmd_followups_snooze(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = get_record_or_exit(ws, args.id)
    due_at = (date.today() + timedelta(days=args.days)).isoformat()
    ws.add_record({**record, "id": f"{record['id']}_snoozed_{args.days}", "type": "followup", "follow_up_at": due_at, "status": "needs_follow_up", "fingerprint": f"{record['id']}|snooze|{due_at}"})
    print_safe({"id": args.id, "snoozed_until": due_at})


def cmd_advisor(args: argparse.Namespace) -> None:
    kind = "document-sharing" if getattr(args, "advisor_command", "") == "document-sharing" else "india"
    for item in advisor_checklist(kind):
        print(f"- {item}")


def cmd_documents_sharing_checklist(args: argparse.Namespace) -> None:
    for item in advisor_checklist("document-sharing"):
        print(f"- {item}")


def cmd_documents_watermark(args: argparse.Namespace) -> None:
    path = watermark_copy(args.input, args.output, args.purpose)
    created_record = None
    if args.entity_name and args.document_type:
        ws = ensure_workspace(args)
        created_record = ws.add_record(
            {
                "type": "document_shared",
                "category": "kyc_document_exposure",
                "entity_name": args.entity_name,
                "title": f"{args.document_type} prepared for {args.entity_name}",
                "status": "needs_review",
                "redacted_summary": redact_text(f"{args.document_type} watermarked for {args.entity_name}: {args.purpose}"),
                "metadata": {"document_type": args.document_type, "purpose": args.purpose, "watermarked_copy": str(path)},
                "risk_score": 35,
                "risk_level": "medium",
                "next_step": "Share only through appropriate channel, then request deletion after verification where appropriate.",
            }
        )
    print(f"Created local copy at {safe_display_path(path)}. Originals were not overwritten; binary files may require manual visible watermarking.")
    if created_record:
        print_safe({"document_shared_record": created_record})


def cmd_documents_watermark_preview(args: argparse.Namespace) -> None:
    print_safe(preview_metadata(args.input, args.purpose))


def cmd_documents_watermark_batch(args: argparse.Namespace) -> None:
    paths = batch_watermark(args.input, args.output_dir, args.purpose)
    print_safe({"watermarked": [str(path) for path in paths]})


def cmd_documents_shared_add(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = {
        "type": "document_shared",
        "category": "kyc_document_exposure",
        "entity_name": args.entity_name,
        "title": f"{args.document_type} shared with {args.entity_name}",
        "status": "needs_review",
        "follow_up_at": args.follow_up_at,
        "redacted_summary": redact_text(f"{args.document_type} {args.masked_or_unmasked} shared with {args.entity_name} for {args.purpose}"),
        "metadata": {
            "document_type": args.document_type,
            "masked_or_unmasked": args.masked_or_unmasked,
            "date_shared": args.date_shared,
            "purpose": args.purpose,
            "channel": args.channel,
            "retention_promised": args.retention_promised,
            "deletion_requested": False,
            "deletion_confirmed": False,
        },
        "risk_score": 70 if args.masked_or_unmasked == "unmasked" else 40,
        "risk_level": "high" if args.masked_or_unmasked == "unmasked" else "medium",
        "next_step": "Request deletion after verification where appropriate.",
    }
    print_safe(ws.add_record(record))


def cmd_documents_shared_list(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(ws.list_records(record_type="document_shared"))


def cmd_documents_request_deletion(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    _, _, data = load_vault(args)
    record = get_record_or_exit(ws, args.record_id)
    ws.update_status(args.record_id, "request_drafted")
    print_safe(request_draft(data.get("profile", {}), record, "public_pdf_redaction"))


def cmd_documents_report(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(ws.list_records(record_type="document_shared"))


def cmd_score(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(attack_surface(ws.list_records()))


def cmd_score_explain(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    result = attack_surface(ws.list_records())
    print_safe({"score": result["score"], "top_reasons": result["top_reasons"], "fastest_ways_to_reduce": result["fastest_ways_to_reduce"]})


def cmd_score_trend(args: argparse.Namespace) -> None:
    print_safe({"trend": "No historical snapshots yet. Run score report periodically to compare exported reports."})


def cmd_score_report(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    result = attack_surface(ws.list_records())
    lines = ["Attack Surface Score Report", f"Current score: {result['score']}", "", "Top reasons:"]
    lines.extend(f"- {r}" for r in result["top_reasons"])
    lines.append("")
    lines.append("Fastest ways to reduce score:")
    lines.extend(f"- {x['id']}: {x['next_step']}" for x in result["fastest_ways_to_reduce"])
    print(redact_text("\n".join(lines)))


def cmd_monitor_compare(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    imported = [normalize_source(row) for row in read_results_file(args.import_file)]
    print_safe(detect_reappearances(ws.list_records(), imported))


def cmd_monitor_reappearances(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe([r for r in ws.list_records() if r.get("status") in {"reappeared", "duplicate", "likely_duplicate", "reposted", "cached_copy", "mirror"}])


def cmd_monitor_mark_duplicate(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = get_record_or_exit(ws, args.source_id)
    dup = get_record_or_exit(ws, args.duplicate_id)
    ws.update_status(args.duplicate_id, "false_positive")
    ws.log("duplicate_mark", args.source_id, "duplicate", f"{args.duplicate_id} duplicates {args.source_id}")
    print_safe({"source_id": record["id"], "duplicate_id": dup["id"], "status": "duplicate"})


def cmd_request_validate(args: argparse.Namespace) -> None:
    text = Path(args.draft_id).read_text(encoding="utf-8") if Path(args.draft_id).exists() else args.draft_id
    print_safe(validate_draft(text, allow_full_private=args.allow_full_private))


def cmd_request_improve(args: argparse.Namespace) -> None:
    text = Path(args.draft_id).read_text(encoding="utf-8") if Path(args.draft_id).exists() else args.draft_id
    result = validate_draft(text)
    suggestions = ["Add: Review before sending.", "Add exact URL/source/account identifier.", "State requested action plainly.", "Ask for confirmation.", "Acknowledge retention limits for regulated entities."]
    print_safe({"validation": result, "suggestions": suggestions})


def cmd_request_checklist(args: argparse.Namespace) -> None:
    for item in request_checklist():
        print(f"- {item}")


def cmd_request_open(args: argparse.Namespace) -> None:
    print_safe(open_request(ensure_workspace(args), args.request_id))


def cmd_request_review(args: argparse.Namespace) -> None:
    print_safe(review_request(ensure_workspace(args), args.request_id))


def cmd_request_approve_manual(args: argparse.Namespace) -> None:
    print_safe(approve_manual(ensure_workspace(args), args.request_id))


def cmd_request_mark_submitted(args: argparse.Namespace) -> None:
    print_safe(mark_submitted(ensure_workspace(args), args.request_id))


def cmd_request_save_version(args: argparse.Namespace) -> None:
    print_safe(save_version(ensure_workspace(args), args.request_id, Path(args.file).read_text(encoding="utf-8")))


def cmd_request_diff(args: argparse.Namespace) -> None:
    print(diff_versions(ensure_workspace(args), args.request_id, args.old, args.new))


def cmd_grievance_add(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = {
        "type": "grievance",
        "category": args.category,
        "entity_name": args.entity,
        "title": f"Grievance: {args.entity}",
        "status": "needs_follow_up",
        "follow_up_at": args.response_deadline,
        "redacted_summary": redact_text(args.notes or args.entity),
        "metadata": {
            "grievance_contact": args.contact,
            "original_request_date": args.original_request_date,
            "response_deadline": args.response_deadline,
            "complaint_reference": args.reference,
        },
        "risk_score": 50,
        "risk_level": "medium",
        "next_step": "Track response and draft follow-up if unresolved.",
    }
    print_safe(ws.add_record(record))


def cmd_grievance_list(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(ws.list_records(record_type="grievance"))


def cmd_grievance_draft_followup(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    _, _, data = load_vault(args)
    record = get_record_or_exit(ws, args.grievance_id)
    print_safe(request_draft(data.get("profile", {}), record, "follow_up"))


def cmd_grievance_mark_resolved(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    print_safe(ws.update_status(args.grievance_id, "removed"))


def cmd_inbox_import_email(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    text = Path(args.file).read_text(encoding="utf-8", errors="replace")
    msg = email.message_from_string(text)
    record = ws.add_record({
        "type": "inbox_email",
        "category": "confirmation",
        "title": msg.get("Subject", Path(args.file).name),
        "entity_name": msg.get("From", ""),
        "status": "needs_review",
        "redacted_summary": redact_text(f"{msg.get('Date', '')} {msg.get('From', '')} {msg.get('Subject', '')}"),
        "metadata": {"date": msg.get("Date", ""), "sender": msg.get("From", ""), "subject": msg.get("Subject", ""), "path": args.file},
    })
    print_safe(record)


def cmd_inbox_link(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    ws.log("inbox_link", args.source_id, "linked", f"Email {args.email_id} linked to {args.source_id}", {"email_id": args.email_id})
    print_safe({"email_id": args.email_id, "source_id": args.source_id, "linked": True})


def cmd_browser_import_history(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    rows = read_results_file(args.file)
    count = 0
    for row in rows:
        url = row.get("url") or row.get("URL") or row.get("Website") or ""
        title = row.get("title") or row.get("Title") or ""
        if any(term in f"{url} {title}".lower() for term in ("privacy", "account", "naukri", "bank", "drive.google", "broker", "optout", "settings")):
            ws.add_record(normalize_source({"url": url, "title": title, "note": "browser history candidate"}))
            count += 1
    print(f"Imported {count} local browser history candidates.")


def cmd_browser_candidates(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    kind = "account" if args.browser_command == "account-candidates" else "source"
    print_safe([r for r in ws.list_records() if "browser history candidate" in (r.get("notes") or "") and (kind == "source" or "account" in (r.get("title") or "").lower())])


def cmd_plan(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    window = args.command if args.command in {"urgent", "today", "week", "month"} else args.plan_command
    print_safe(build_plan(ws.list_records(), window))


def cmd_import_search_results(args: argparse.Namespace) -> None:
    cmd_searches_import_results(args)


def cmd_export_report(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    records = ws.list_records()
    if args.format == "html":
        report = html_report(records)
        if args.output:
            output = Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(report, encoding="utf-8")
            print_safe({"html_report": str(output)})
        else:
            print(report)
    elif args.format == "pdf":
        output = args.output or str(ws.root / "reports" / "report.redacted.pdf")
        print_safe({"pdf_report": str(write_pdf_report(records, output))})
    else:
        report = monthly_report({"records": records}, redacted=True)
        if args.output:
            output = Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(report, encoding="utf-8")
            print_safe({"markdown_report": str(output)})
        else:
            print(report)


def cmd_export_calendar(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    events = [r for r in ws.list_records() if r.get("follow_up_at")]
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//footprint//privacy followups//EN"]
    for r in events:
        day = r["follow_up_at"].replace("-", "")
        lines.extend(["BEGIN:VEVENT", f"UID:{r['id']}@footprint", f"DTSTART;VALUE=DATE:{day}", f"SUMMARY:Footprint follow-up {r['id']}", "END:VEVENT"])
    lines.append("END:VCALENDAR")
    print("\n".join(lines))


def cmd_export_private(args: argparse.Namespace) -> None:
    path = private_encrypted_export(vault_from_args(args), args.output)
    print(f"Private encrypted export written to {safe_display_path(path)}")


def cmd_plugins_list(args: argparse.Namespace) -> None:
    print_safe(list_plugins())


def cmd_plugins_enable_disable(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    ws.log(f"plugin_{args.plugin_command}", args.plugin, "manual", "Plugin state changes are recorded only; plugins remain disabled by default unless future integration code is added.")
    print_safe({"plugin": args.plugin, "requested_action": args.plugin_command, "enabled_by_default": False})


def cmd_plugins_run(args: argparse.Namespace) -> None:
    print_safe(run_plugin(ensure_workspace(args), args.plugin, dry_run=args.dry_run, approve_network=args.approve_network, timeout=args.timeout))


def cmd_db_migrate(args: argparse.Namespace) -> None:
    print_safe(ensure_workspace(args).migrate())


def cmd_db_status(args: argparse.Namespace) -> None:
    print_safe(ensure_workspace(args).schema_status())


def cmd_tasks_list(args: argparse.Namespace) -> None:
    tasks_table(list_tasks(ensure_workspace(args), status=args.status), title="Privacy Operations Tasks")


def cmd_tasks_next(args: argparse.Namespace) -> None:
    tasks_table(next_tasks(ensure_workspace(args), limit=args.limit), title="Next Best Actions")


def cmd_tasks_complete(args: argparse.Namespace) -> None:
    print_safe(complete_task(ensure_workspace(args), args.task_id))


def cmd_evidence_import(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    record = import_evidence(ws, args.file, args.evidence_type, source_id=args.source_id or "", chain=args.chain or "", notes=redact_text(args.notes or ""))
    log_jsonl(ws.root, "evidence_imported", evidence_id=record["id"], source_id=args.source_id, evidence_type=args.evidence_type)
    print_safe(record)


def cmd_evidence_pack(args: argparse.Namespace) -> None:
    print_safe(build_evidence_pack(ensure_workspace(args), args.source_id, args.output_dir))


def cmd_policy_show(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    path = ensure_policy_file(ws.root)
    print_info("Policy Rules", path.read_text(encoding="utf-8"))


def cmd_policy_apply(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    sources = [get_record_or_exit(ws, args.source_id)] if args.source_id else ws.list_records(record_type="source")
    print_safe({source["id"]: apply_rules(ws, source) for source in sources})


def cmd_dashboard(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    records = ws.list_records()
    score = attack_surface(records)
    print_info("Local Terminal Dashboard", f"Attack surface score: {score['score']}\nOpen records: {len(records)}\nCritical records: {len([r for r in records if r.get('risk_level') == 'critical'])}")
    records_table(records[:15], title="Critical Queue / Recent Records")
    tasks_table(next_tasks(ws, limit=10), title="Next Tasks")
    print_safe({"top_reasons": score["top_reasons"], "fastest_ways_to_reduce": score["fastest_ways_to_reduce"][:5]})


def cmd_diff(args: argparse.Namespace) -> None:
    print_safe(diff_snapshots(ensure_workspace(args), args.from_period, args.to_period))


def cmd_snapshot(args: argparse.Namespace) -> None:
    print_safe(create_snapshot(ensure_workspace(args), args.period))


def cmd_local_scan(args: argparse.Namespace) -> None:
    print_safe({"path": args.path, "findings": scan_directory(args.path)})


def cmd_local_scan_file(args: argparse.Namespace) -> None:
    print_safe(scan_file(args.file))


def cmd_ocr_scan(args: argparse.Namespace) -> None:
    print_safe(scan_image(args.image))


def cmd_requests_list(args: argparse.Namespace) -> None:
    print_safe(list_requests(ensure_workspace(args)))


def cmd_requests_save(args: argparse.Namespace) -> None:
    ws = ensure_workspace(args)
    text = Path(args.file).read_text(encoding="utf-8")
    print_safe(save_draft(ws, args.source_id, args.type, text))


def cmd_requests_mark(args: argparse.Namespace) -> None:
    print_safe(update_request_status(ensure_workspace(args), args.request_id, args.status))


def cmd_accounts_sprawl(args: argparse.Namespace) -> None:
    print_safe(cluster_accounts(ensure_workspace(args).list_records(record_type="account")))


def cmd_alias_plan(args: argparse.Namespace) -> None:
    _, _, data = load_vault(args)
    print_safe(plan_aliases(data.get("profile", {}).get("email_addresses", [])))


def cmd_india_sim_upi(args: argparse.Namespace) -> None:
    for item in SIM_SWAP_UPI_CHECKLIST:
        print(f"- {item}")


def cmd_config_show(args: argparse.Namespace) -> None:
    print_safe(load_config(ensure_workspace(args).root))


def cmd_tui(args: argparse.Namespace) -> None:
    from .tui import run

    run(args.workspace)


def add_profile_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name")
    parser.add_argument("--legal-name")
    parser.add_argument("--previous-name", action="append")
    parser.add_argument("--nickname", action="append")
    parser.add_argument("--date-of-birth")
    parser.add_argument("--gender")
    parser.add_argument("--city")
    parser.add_argument("--state")
    parser.add_argument("--country", default="India")
    parser.add_argument("--mobile", action="append")
    parser.add_argument("--email", action="append")
    parser.add_argument("--current-address")
    parser.add_argument("--previous-address", action="append")
    parser.add_argument("--alternate-contact", action="append")
    parser.add_argument("--aadhaar-last4")
    parser.add_argument("--aadhaar-full")
    parser.add_argument("--pan-last4")
    parser.add_argument("--pan-last4-or-masked")
    parser.add_argument("--pan-full")
    parser.add_argument("--passport-ref")
    parser.add_argument("--voter-id-ref")
    parser.add_argument("--driving-licence-ref")
    parser.add_argument("--bank", action="append")
    parser.add_argument("--account-last4", action="append")
    parser.add_argument("--ifsc")
    parser.add_argument("--upi", action="append")
    parser.add_argument("--wallet-app", action="append")
    parser.add_argument("--bnpl-app", action="append")
    parser.add_argument("--loan-app", action="append")
    parser.add_argument("--trading-app", action="append")
    parser.add_argument("--mutual-fund-platform", action="append")
    parser.add_argument("--insurance-provider", action="append")
    parser.add_argument("--ckyc-kra-notes")
    parser.add_argument("--username", action="append")
    parser.add_argument("--social-handle", action="append")
    parser.add_argument("--social-profile-url", action="append")
    parser.add_argument("--job-portal", action="append")
    parser.add_argument("--old-email", action="append")
    parser.add_argument("--domain", action="append")
    parser.add_argument("--code-username", action="append")
    parser.add_argument("--cloud-account", action="append")
    parser.add_argument("--old-site", action="append")
    parser.add_argument("--company-director-ref", action="append")
    parser.add_argument("--gst-ref", action="append")
    parser.add_argument("--mca-ref", action="append")
    parser.add_argument("--professional-listing", action="append")
    parser.add_argument("--property-portal", action="append")
    parser.add_argument("--allow-full-private", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="footprint")
    parser.add_argument("--workspace", "--vault", default=".ghost", help="Local .ghost workspace path")
    parser.add_argument("--dry-run", action="store_true", help="Reserved for workflows; no command auto-submits requests.")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init")
    init.add_argument("--india-first", action="store_true", required=True)
    init.set_defaults(func=cmd_init)

    vault = sub.add_parser("vault")
    vault_sub = vault.add_subparsers(dest="vault_command", required=True)
    vault_sub.add_parser("status").set_defaults(func=cmd_vault_status)
    vault_sub.add_parser("change-password").set_defaults(func=cmd_vault_change_password)
    backup = vault_sub.add_parser("backup")
    backup.add_argument("--encrypted", action="store_true", required=True)
    backup.add_argument("--output")
    backup.set_defaults(func=cmd_vault_backup)

    db = sub.add_parser("db")
    db_sub = db.add_subparsers(dest="db_command", required=True)
    db_sub.add_parser("migrate").set_defaults(func=cmd_db_migrate)
    db_sub.add_parser("status").set_defaults(func=cmd_db_status)

    config_parser = sub.add_parser("config")
    config_sub = config_parser.add_subparsers(dest="config_command", required=True)
    config_sub.add_parser("show").set_defaults(func=cmd_config_show)

    profile = sub.add_parser("profile")
    profile_sub = profile.add_subparsers(dest="profile_command", required=True)
    profile_add = profile_sub.add_parser("add")
    add_profile_args(profile_add)
    profile_add.set_defaults(func=cmd_profile_add)
    profile_update = profile_sub.add_parser("update")
    add_profile_args(profile_update)
    profile_update.set_defaults(func=cmd_profile_add)
    profile_show = profile_sub.add_parser("show")
    group = profile_show.add_mutually_exclusive_group(required=True)
    group.add_argument("--redacted", action="store_true")
    group.add_argument("--full-private", action="store_true")
    profile_show.set_defaults(func=cmd_profile_show)
    delete_field_parser = profile_sub.add_parser("delete-field")
    delete_field_parser.add_argument("field")
    delete_field_parser.set_defaults(func=cmd_profile_delete_field)
    profile_export = profile_sub.add_parser("export")
    export_group = profile_export.add_mutually_exclusive_group(required=True)
    export_group.add_argument("--redacted", action="store_true")
    export_group.add_argument("--encrypted", action="store_true")
    profile_export.add_argument("--output")
    profile_export.set_defaults(func=cmd_profile_export)

    searches = sub.add_parser("searches")
    searches_sub = searches.add_subparsers(dest="searches_command", required=True)
    gen = searches_sub.add_parser("generate")
    scope = gen.add_mutually_exclusive_group(required=True)
    scope.add_argument("--india", action="store_true")
    scope.add_argument("--global", dest="global_scope", action="store_true")
    scope.add_argument("--category")
    gen.add_argument("--export")
    gen.set_defaults(func=cmd_searches_generate)
    imp = searches_sub.add_parser("import-results")
    imp.add_argument("file")
    imp.set_defaults(func=cmd_searches_import_results)
    searches_sub.add_parser("import-pasted").set_defaults(func=cmd_searches_import_pasted)
    search_export = searches_sub.add_parser("export")
    search_export.add_argument("file")
    search_export.set_defaults(func=cmd_searches_export)

    sources = sub.add_parser("sources")
    sources_sub = sources.add_subparsers(dest="sources_command", required=True)
    src_add = sources_sub.add_parser("add")
    src_add.add_argument("--url", required=True)
    src_add.add_argument("--note")
    src_add.add_argument("--title")
    src_add.set_defaults(func=cmd_sources_add)
    src_list = sources_sub.add_parser("list")
    src_list.add_argument("--critical", action="store_true")
    src_list.set_defaults(func=cmd_sources_list)
    src_classify = sources_sub.add_parser("classify")
    src_classify.add_argument("source_id")
    src_classify.set_defaults(func=cmd_sources_classify)
    src_risk = sources_sub.add_parser("risk-score")
    src_risk.add_argument("source_id")
    src_risk.set_defaults(func=cmd_sources_risk_score)
    src_status = sources_sub.add_parser("update-status")
    src_status.add_argument("source_id")
    src_status.add_argument("status", choices=sorted(VALID_STATUSES))
    src_status.set_defaults(func=cmd_sources_update_status)

    aadhaar = sub.add_parser("aadhaar")
    aadhaar_sub = aadhaar.add_subparsers(dest="aadhaar_command", required=True)
    aadhaar_sub.add_parser("checklist").set_defaults(func=cmd_aadhaar_checklist)
    entity = aadhaar_sub.add_parser("entity-add")
    entity.add_argument("--entity", required=True)
    entity.add_argument("--needs-aadhaar", choices=["yes", "no", "unclear"], default="unclear")
    entity.add_argument("--unmasked", action="store_true")
    entity.add_argument("--note")
    entity.set_defaults(func=cmd_aadhaar_entity_add)
    incident = aadhaar_sub.add_parser("incident-add")
    incident.add_argument("--description", required=True)
    incident.add_argument("--complaint-number")
    incident.set_defaults(func=cmd_aadhaar_incident_add)
    req = aadhaar_sub.add_parser("request-private-entity-deletion")
    req.add_argument("--entity", required=True)
    req.set_defaults(func=cmd_aadhaar_request_private_entity_deletion)
    aadhaar_report = aadhaar_sub.add_parser("report")
    aadhaar_report.add_argument("--redacted", action="store_true", required=True)
    aadhaar_report.set_defaults(func=cmd_aadhaar_report)

    pan = sub.add_parser("pan")
    pan_sub = pan.add_subparsers(dest="pan_command", required=True)
    pan_sub.add_parser("checklist").set_defaults(func=cmd_pan_checklist)

    residence = sub.add_parser("residence")
    residence_sub = residence.add_subparsers(dest="residence_command", required=True)
    residence_sub.add_parser("scan-plan").set_defaults(func=cmd_residence_scan_plan)
    res_add = residence_sub.add_parser("add-source")
    res_add.add_argument("--url", required=True)
    res_add.add_argument("--title")
    res_add.add_argument("--note")
    res_add.set_defaults(func=cmd_residence_add_source)
    res_req = residence_sub.add_parser("request")
    res_req.add_argument("source_id")
    res_req.set_defaults(func=cmd_residence_request)
    res_report = residence_sub.add_parser("report")
    res_report.add_argument("--redacted", action="store_true", required=True)
    res_report.set_defaults(func=cmd_residence_report)

    bank = sub.add_parser("bank")
    bank_sub = bank.add_subparsers(dest="bank_command", required=True)
    bank_exp = bank_sub.add_parser("exposure-add")
    bank_exp.add_argument("--kind", required=True)
    bank_exp.add_argument("--institution")
    bank_exp.add_argument("--upi-id")
    bank_exp.add_argument("--description")
    bank_exp.set_defaults(func=cmd_bank_exposure_add)
    bank_sub.add_parser("fraud-checklist").set_defaults(func=cmd_bank_fraud_checklist)
    bank_req = bank_sub.add_parser("request-redaction")
    bank_req.add_argument("source_id")
    bank_req.set_defaults(func=cmd_bank_request_redaction)
    bank_report = bank_sub.add_parser("report")
    bank_report.add_argument("--redacted", action="store_true", required=True)
    bank_report.set_defaults(func=cmd_bank_report)

    dpdp = sub.add_parser("dpdp")
    dpdp_sub = dpdp.add_subparsers(dest="dpdp_command", required=True)
    draft = dpdp_sub.add_parser("draft")
    draft.add_argument("source_id")
    draft.add_argument("--type", required=True)
    draft.set_defaults(func=cmd_dpdp_draft)

    accounts = sub.add_parser("accounts")
    accounts_sub = accounts.add_subparsers(dest="accounts_command", required=True)
    acct_add = accounts_sub.add_parser("add")
    acct_add.add_argument("--platform", required=True)
    acct_add.add_argument("--account-identifier")
    acct_add.add_argument("--notes")
    acct_add.set_defaults(func=cmd_accounts_add)
    acct_imp = accounts_sub.add_parser("import-password-manager")
    acct_imp.add_argument("csv")
    acct_imp.set_defaults(func=cmd_accounts_import_password_manager)
    acct_del = accounts_sub.add_parser("draft-delete")
    acct_del.add_argument("account_id")
    acct_del.set_defaults(func=cmd_accounts_draft_delete)
    accounts_sub.add_parser("sprawl").set_defaults(func=cmd_accounts_sprawl)

    tasks = sub.add_parser("tasks")
    tasks_sub = tasks.add_subparsers(dest="tasks_command", required=True)
    task_list = tasks_sub.add_parser("list")
    task_list.add_argument("--status")
    task_list.set_defaults(func=cmd_tasks_list)
    task_next = tasks_sub.add_parser("next")
    task_next.add_argument("--limit", type=int, default=10)
    task_next.set_defaults(func=cmd_tasks_next)
    task_complete = tasks_sub.add_parser("complete")
    task_complete.add_argument("task_id")
    task_complete.set_defaults(func=cmd_tasks_complete)

    brokers = sub.add_parser("brokers")
    brokers_sub = brokers.add_subparsers(dest="brokers_command", required=True)
    br_list = brokers_sub.add_parser("list")
    br_scope = br_list.add_mutually_exclusive_group(required=True)
    br_scope.add_argument("--india", action="store_true")
    br_scope.add_argument("--global", dest="global_list", action="store_true")
    br_list.set_defaults(func=cmd_brokers_list)
    br_add = brokers_sub.add_parser("add")
    br_add.add_argument("--name", required=True)
    br_add.add_argument("--country", default="India")
    br_add.add_argument("--website")
    br_add.add_argument("--opt-out-url")
    br_add.add_argument("--captcha-expected", action="store_true")
    br_add.add_argument("--notes")
    br_add.set_defaults(func=cmd_brokers_add)

    cleanup = sub.add_parser("search-cleanup")
    cleanup_sub = cleanup.add_subparsers(dest="cleanup_command", required=True)
    cleanup_add = cleanup_sub.add_parser("add")
    cleanup_add.add_argument("url")
    cleanup_add.add_argument("--engine", default="Google")
    cleanup_add.set_defaults(func=cmd_search_cleanup_add)
    cleanup_draft = cleanup_sub.add_parser("draft")
    cleanup_draft.add_argument("source_id")
    cleanup_draft.set_defaults(func=cmd_search_cleanup_draft)

    breaches = sub.add_parser("breaches")
    breaches_sub = breaches.add_subparsers(dest="breaches_command", required=True)
    breach_add = breaches_sub.add_parser("add")
    breach_add.add_argument("--email", required=True)
    breach_add.add_argument("--name", required=True)
    breach_add.add_argument("--exposed-data", action="append")
    breach_add.set_defaults(func=cmd_breaches_add)
    check_email = breaches_sub.add_parser("check-email")
    check_email.add_argument("--manual", action="store_true", required=True)
    check_email.set_defaults(func=cmd_breaches_plan)
    breaches_sub.add_parser("plan").set_defaults(func=cmd_breaches_plan)
    breach_report = breaches_sub.add_parser("report")
    breach_report.add_argument("--redacted", action="store_true", required=True)
    breach_report.set_defaults(func=cmd_breaches_report)

    evidence = sub.add_parser("evidence")
    evidence_sub = evidence.add_subparsers(dest="evidence_command", required=True)
    ev_add = evidence_sub.add_parser("add")
    ev_add.add_argument("path")
    ev_add.add_argument("--url")
    ev_add.add_argument("--category")
    ev_add.add_argument("--notes")
    ev_add.add_argument("--summary")
    ev_add.add_argument("--risk-score")
    ev_add.add_argument("--risk-level")
    ev_add.set_defaults(func=cmd_evidence_add)
    ev_import = evidence_sub.add_parser("import")
    ev_import.add_argument("evidence_type", choices=["screenshot", "html", "pdf", "file"])
    ev_import.add_argument("file")
    ev_import.add_argument("--source-id")
    ev_import.add_argument("--chain")
    ev_import.add_argument("--notes")
    ev_import.set_defaults(func=cmd_evidence_import)
    ev_pack = evidence_sub.add_parser("pack")
    ev_pack.add_argument("source_id")
    ev_pack.add_argument("--output-dir")
    ev_pack.set_defaults(func=cmd_evidence_pack)
    ev_list = evidence_sub.add_parser("list")
    ev_list.add_argument("--redacted", action="store_true", required=True)
    ev_list.set_defaults(func=cmd_evidence_list)
    ev_export = evidence_sub.add_parser("export")
    ev_group = ev_export.add_mutually_exclusive_group(required=True)
    ev_group.add_argument("--redacted", action="store_true")
    ev_group.add_argument("--private-encrypted", action="store_true")
    ev_export.add_argument("--output")
    ev_export.set_defaults(func=cmd_evidence_export)

    threat = sub.add_parser("threat-model")
    threat_sub = threat.add_subparsers(dest="threat_command", required=True)
    threat_setup = threat_sub.add_parser("setup")
    threat_setup.add_argument("--threat", action="append", choices=THREATS)
    threat_setup.set_defaults(func=cmd_threat_model_setup)
    threat_sub.add_parser("show").set_defaults(func=cmd_threat_model_show)
    threat_update = threat_sub.add_parser("update")
    threat_update.add_argument("--threat", action="append", choices=THREATS)
    threat_update.set_defaults(func=cmd_threat_model_setup)

    graph = sub.add_parser("graph")
    graph_sub = graph.add_subparsers(dest="graph_command", required=True)
    graph_sub.add_parser("build").set_defaults(func=cmd_graph_build)
    graph_show = graph_sub.add_parser("show")
    graph_show.add_argument("--redacted", action="store_true", required=True)
    graph_show.set_defaults(func=cmd_graph_show)
    graph_export = graph_sub.add_parser("export")
    graph_export.add_argument("--redacted", action="store_true", required=True)
    graph_export.add_argument("--output")
    graph_export.set_defaults(func=cmd_graph_export)
    graph_sub.add_parser("top-risks").set_defaults(func=cmd_graph_top_risks)
    graph_sub.add_parser("bridge-identifiers").set_defaults(func=cmd_graph_bridge_identifiers)
    graph_sub.add_parser("recommend-removals").set_defaults(func=cmd_graph_recommend_removals)
    graph_sub.add_parser("clusters").set_defaults(func=cmd_graph_clusters)
    graph_sub.add_parser("reappearance-chains").set_defaults(func=cmd_graph_reappearance_chains)

    playbooks = sub.add_parser("playbooks")
    pb_sub = playbooks.add_subparsers(dest="playbook_command", required=True)
    pb_sub.add_parser("list").set_defaults(func=cmd_playbooks_list)
    pb_show = pb_sub.add_parser("show")
    pb_show.add_argument("playbook_id")
    pb_show.set_defaults(func=cmd_playbooks_show)
    pb_run = pb_sub.add_parser("run")
    pb_run.add_argument("playbook_id")
    pb_run.add_argument("--dry-run", action="store_true", required=True)
    pb_run.set_defaults(func=cmd_playbooks_run)
    pb_assign = pb_sub.add_parser("assign")
    pb_assign.add_argument("source_id")
    pb_assign.add_argument("playbook_id")
    pb_assign.set_defaults(func=cmd_playbooks_assign)

    verify = sub.add_parser("verify")
    verify_sub = verify.add_subparsers(dest="verify_command", required=True)
    verify_source = verify_sub.add_parser("source")
    verify_source.add_argument("source_id")
    verify_source.set_defaults(func=cmd_verify)
    verify_check = verify_sub.add_parser("checklist")
    verify_check.add_argument("source_id")
    verify_check.set_defaults(func=cmd_verify_checklist)
    verify_mark = verify_sub.add_parser("mark")
    verify_mark.add_argument("source_id")
    verify_mark.add_argument("state")
    verify_mark.set_defaults(func=cmd_verify_mark)
    verify_schedule = verify_sub.add_parser("schedule")
    verify_schedule.add_argument("source_id")
    verify_schedule.add_argument("--days", type=int, required=True)
    verify_schedule.set_defaults(func=cmd_verify_schedule)
    verify_sub.add_parser("due").set_defaults(func=cmd_verify_due)

    followups = sub.add_parser("followups")
    fu_sub = followups.add_subparsers(dest="followup_command", required=True)
    fu_sub.add_parser("list").set_defaults(func=cmd_followups_list)
    fu_sub.add_parser("due").set_defaults(func=cmd_followups_due)
    fu_done = fu_sub.add_parser("complete")
    fu_done.add_argument("id")
    fu_done.set_defaults(func=cmd_followups_complete)
    fu_snooze = fu_sub.add_parser("snooze")
    fu_snooze.add_argument("id")
    fu_snooze.add_argument("--days", type=int, required=True)
    fu_snooze.set_defaults(func=cmd_followups_snooze)

    advisor = sub.add_parser("advisor")
    advisor_sub = advisor.add_subparsers(dest="advisor_command", required=True)
    advisor_sub.add_parser("checklist").set_defaults(func=cmd_advisor)
    advisor_sub.add_parser("india").set_defaults(func=cmd_advisor)
    advisor_sub.add_parser("future-proof").set_defaults(func=cmd_advisor)
    advisor_sub.add_parser("document-sharing").set_defaults(func=cmd_advisor)

    documents = sub.add_parser("documents")
    doc_sub = documents.add_subparsers(dest="documents_command", required=True)
    doc_sub.add_parser("sharing-checklist").set_defaults(func=cmd_documents_sharing_checklist)
    doc_wm = doc_sub.add_parser("watermark")
    doc_wm.add_argument("--input", required=True)
    doc_wm.add_argument("--output", required=True)
    doc_wm.add_argument("--purpose", required=True)
    doc_wm.add_argument("--entity-name")
    doc_wm.add_argument("--document-type", choices=DOCUMENT_TYPES)
    doc_wm.set_defaults(func=cmd_documents_watermark)
    doc_wm_preview = doc_sub.add_parser("watermark-preview")
    doc_wm_preview.add_argument("--input", required=True)
    doc_wm_preview.add_argument("--purpose", required=True)
    doc_wm_preview.set_defaults(func=cmd_documents_watermark_preview)
    doc_wm_batch = doc_sub.add_parser("watermark-batch")
    doc_wm_batch.add_argument("--input", action="append", required=True)
    doc_wm_batch.add_argument("--output-dir", required=True)
    doc_wm_batch.add_argument("--purpose", required=True)
    doc_wm_batch.set_defaults(func=cmd_documents_watermark_batch)
    doc_received = doc_sub.add_parser("received-by")
    doc_received_sub = doc_received.add_subparsers(dest="received_command", required=True)
    doc_received_add = doc_received_sub.add_parser("add")
    doc_received_add.add_argument("--entity-name", required=True)
    doc_received_add.add_argument("--document-type", choices=DOCUMENT_TYPES, required=True)
    doc_received_add.add_argument("--masked-or-unmasked", choices=["masked", "unmasked", "unknown"], default="unknown")
    doc_received_add.add_argument("--date-shared")
    doc_received_add.add_argument("--purpose", required=True)
    doc_received_add.add_argument("--channel")
    doc_received_add.add_argument("--retention-promised")
    doc_received_add.add_argument("--follow-up-at")
    doc_received_add.set_defaults(func=cmd_documents_shared_add)
    doc_shared = doc_sub.add_parser("shared-add")
    doc_shared.add_argument("--entity-name", required=True)
    doc_shared.add_argument("--document-type", choices=DOCUMENT_TYPES, required=True)
    doc_shared.add_argument("--masked-or-unmasked", choices=["masked", "unmasked", "unknown"], default="unknown")
    doc_shared.add_argument("--date-shared")
    doc_shared.add_argument("--purpose", required=True)
    doc_shared.add_argument("--channel")
    doc_shared.add_argument("--retention-promised")
    doc_shared.add_argument("--follow-up-at")
    doc_shared.set_defaults(func=cmd_documents_shared_add)
    doc_list = doc_sub.add_parser("shared-list")
    doc_list.add_argument("--redacted", action="store_true", required=True)
    doc_list.set_defaults(func=cmd_documents_shared_list)
    doc_del = doc_sub.add_parser("request-deletion")
    doc_del.add_argument("record_id")
    doc_del.set_defaults(func=cmd_documents_request_deletion)
    doc_report = doc_sub.add_parser("report")
    doc_report.add_argument("--redacted", action="store_true", required=True)
    doc_report.set_defaults(func=cmd_documents_report)

    score = sub.add_parser("score")
    score_sub = score.add_subparsers(dest="score_command")
    score.set_defaults(func=cmd_score)
    score_sub.add_parser("explain").set_defaults(func=cmd_score_explain)
    score_sub.add_parser("trend").set_defaults(func=cmd_score_trend)
    score_report = score_sub.add_parser("report")
    score_report.add_argument("--redacted", action="store_true", required=True)
    score_report.set_defaults(func=cmd_score_report)

    request = sub.add_parser("request")
    request_sub = request.add_subparsers(dest="request_command", required=True)
    req_validate = request_sub.add_parser("validate")
    req_validate.add_argument("draft_id")
    req_validate.add_argument("--allow-full-private", action="store_true")
    req_validate.set_defaults(func=cmd_request_validate)
    req_improve = request_sub.add_parser("improve")
    req_improve.add_argument("draft_id")
    req_improve.set_defaults(func=cmd_request_improve)
    req_check = request_sub.add_parser("checklist")
    req_check.add_argument("draft_id", nargs="?")
    req_check.set_defaults(func=cmd_request_checklist)
    request_sub.add_parser("list").set_defaults(func=cmd_requests_list)
    req_save = request_sub.add_parser("save-draft")
    req_save.add_argument("file")
    req_save.add_argument("--source-id", required=True)
    req_save.add_argument("--type", required=True)
    req_save.set_defaults(func=cmd_requests_save)
    req_mark = request_sub.add_parser("mark")
    req_mark.add_argument("request_id")
    req_mark.add_argument("status", choices=["user_reviewed", "submitted_manually", "response_received", "escalated", "resolved"])
    req_mark.set_defaults(func=cmd_requests_mark)
    req_open = request_sub.add_parser("open")
    req_open.add_argument("request_id")
    req_open.set_defaults(func=cmd_request_open)
    req_review = request_sub.add_parser("review")
    req_review.add_argument("request_id")
    req_review.set_defaults(func=cmd_request_review)
    req_approve = request_sub.add_parser("approve-manual")
    req_approve.add_argument("request_id")
    req_approve.set_defaults(func=cmd_request_approve_manual)
    req_submitted = request_sub.add_parser("mark-submitted")
    req_submitted.add_argument("request_id")
    req_submitted.set_defaults(func=cmd_request_mark_submitted)
    req_version = request_sub.add_parser("save-version")
    req_version.add_argument("request_id")
    req_version.add_argument("file")
    req_version.set_defaults(func=cmd_request_save_version)
    req_diff = request_sub.add_parser("diff")
    req_diff.add_argument("request_id")
    req_diff.add_argument("--old", type=int)
    req_diff.add_argument("--new", type=int)
    req_diff.set_defaults(func=cmd_request_diff)

    grievance = sub.add_parser("grievance")
    grievance_sub = grievance.add_subparsers(dest="grievance_command", required=True)
    gr_add = grievance_sub.add_parser("add")
    gr_add.add_argument("--entity", required=True)
    gr_add.add_argument("--category", default="data fiduciary grievance")
    gr_add.add_argument("--contact")
    gr_add.add_argument("--original-request-date")
    gr_add.add_argument("--response-deadline")
    gr_add.add_argument("--reference")
    gr_add.add_argument("--notes")
    gr_add.set_defaults(func=cmd_grievance_add)
    grievance_sub.add_parser("list").set_defaults(func=cmd_grievance_list)
    gr_follow = grievance_sub.add_parser("draft-followup")
    gr_follow.add_argument("grievance_id")
    gr_follow.set_defaults(func=cmd_grievance_draft_followup)
    gr_resolved = grievance_sub.add_parser("mark-resolved")
    gr_resolved.add_argument("grievance_id")
    gr_resolved.set_defaults(func=cmd_grievance_mark_resolved)

    inbox = sub.add_parser("inbox")
    inbox_sub = inbox.add_subparsers(dest="inbox_command", required=True)
    inbox_import = inbox_sub.add_parser("import-email")
    inbox_import.add_argument("file")
    inbox_import.set_defaults(func=cmd_inbox_import_email)
    inbox_link = inbox_sub.add_parser("link")
    inbox_link.add_argument("email_id")
    inbox_link.add_argument("source_id")
    inbox_link.set_defaults(func=cmd_inbox_link)

    browser = sub.add_parser("browser")
    browser_sub = browser.add_subparsers(dest="browser_command", required=True)
    browser_import = browser_sub.add_parser("import-history")
    browser_import.add_argument("file")
    browser_import.set_defaults(func=cmd_browser_import_history)
    browser_sub.add_parser("account-candidates").set_defaults(func=cmd_browser_candidates)
    browser_sub.add_parser("source-candidates").set_defaults(func=cmd_browser_candidates)

    plan_parser = sub.add_parser("plan")
    plan_sub = plan_parser.add_subparsers(dest="plan_command", required=True)
    plan_sub.add_parser("urgent").set_defaults(func=cmd_plan)
    plan_sub.add_parser("today").set_defaults(func=cmd_plan)
    plan_sub.add_parser("week").set_defaults(func=cmd_plan)
    plan_sub.add_parser("month").set_defaults(func=cmd_plan)

    import_parser = sub.add_parser("import")
    import_sub = import_parser.add_subparsers(dest="import_command", required=True)
    import_search = import_sub.add_parser("search-results")
    import_search.add_argument("file")
    import_search.set_defaults(func=cmd_import_search_results)

    plugins = sub.add_parser("plugins")
    plugins_sub = plugins.add_subparsers(dest="plugin_command", required=True)
    plugins_sub.add_parser("list").set_defaults(func=cmd_plugins_list)
    pl_enable = plugins_sub.add_parser("enable")
    pl_enable.add_argument("plugin")
    pl_enable.set_defaults(func=cmd_plugins_enable_disable)
    pl_disable = plugins_sub.add_parser("disable")
    pl_disable.add_argument("plugin")
    pl_disable.set_defaults(func=cmd_plugins_enable_disable)
    pl_run = plugins_sub.add_parser("run")
    pl_run.add_argument("plugin")
    pl_run.add_argument("--dry-run", action="store_true", required=True)
    pl_run.add_argument("--approve-network", action="store_true")
    pl_run.add_argument("--timeout", type=int, default=30)
    pl_run.set_defaults(func=cmd_plugins_run)

    policy = sub.add_parser("policy")
    policy_sub = policy.add_subparsers(dest="policy_command", required=True)
    policy_sub.add_parser("show").set_defaults(func=cmd_policy_show)
    policy_apply = policy_sub.add_parser("apply")
    policy_apply.add_argument("--source-id")
    policy_apply.set_defaults(func=cmd_policy_apply)

    sub.add_parser("dashboard").set_defaults(func=cmd_dashboard)

    snapshot = sub.add_parser("snapshot")
    snapshot_sub = snapshot.add_subparsers(dest="snapshot_command", required=True)
    snapshot_create = snapshot_sub.add_parser("create")
    snapshot_create.add_argument("--period", required=True)
    snapshot_create.set_defaults(func=cmd_snapshot)

    diff = sub.add_parser("diff")
    diff.add_argument("--from", dest="from_period", required=True)
    diff.add_argument("--to", dest="to_period", required=True)
    diff.set_defaults(func=cmd_diff)

    local = sub.add_parser("local")
    local_sub = local.add_subparsers(dest="local_command", required=True)
    local_scan = local_sub.add_parser("scan")
    local_scan.add_argument("path")
    local_scan.set_defaults(func=cmd_local_scan)
    local_scan_file = local_sub.add_parser("scan-file")
    local_scan_file.add_argument("file")
    local_scan_file.set_defaults(func=cmd_local_scan_file)

    ocr = sub.add_parser("ocr")
    ocr_sub = ocr.add_subparsers(dest="ocr_command", required=True)
    ocr_scan = ocr_sub.add_parser("scan-image")
    ocr_scan.add_argument("image")
    ocr_scan.set_defaults(func=cmd_ocr_scan)

    alias = sub.add_parser("alias")
    alias_sub = alias.add_subparsers(dest="alias_command", required=True)
    alias_sub.add_parser("plan").set_defaults(func=cmd_alias_plan)

    india_hardening = sub.add_parser("india-hardening")
    india_hardening_sub = india_hardening.add_subparsers(dest="india_hardening_command", required=True)
    india_hardening_sub.add_parser("sim-upi-checklist").set_defaults(func=cmd_india_sim_upi)

    sub.add_parser("tui").set_defaults(func=cmd_tui)

    monitor = sub.add_parser("monitor")
    monitor_sub = monitor.add_subparsers(dest="monitor_command", required=True)
    monitor_sub.add_parser("run").set_defaults(func=cmd_monitor_run)
    mon_compare = monitor_sub.add_parser("compare")
    mon_compare.add_argument("import_file")
    mon_compare.set_defaults(func=cmd_monitor_compare)
    monitor_sub.add_parser("reappearances").set_defaults(func=cmd_monitor_reappearances)
    mon_dup = monitor_sub.add_parser("mark-duplicate")
    mon_dup.add_argument("source_id")
    mon_dup.add_argument("duplicate_id")
    mon_dup.set_defaults(func=cmd_monitor_mark_duplicate)

    report = sub.add_parser("report")
    report_sub = report.add_subparsers(dest="report_command", required=True)
    monthly = report_sub.add_parser("monthly")
    monthly.add_argument("--redacted", action="store_true", required=True)
    monthly.set_defaults(func=cmd_report_monthly)
    critical = report_sub.add_parser("critical")
    critical.add_argument("--redacted", action="store_true", required=True)
    critical.set_defaults(func=cmd_report_critical)
    india = report_sub.add_parser("india")
    india.add_argument("--redacted", action="store_true", required=True)
    india.set_defaults(func=cmd_report_india)
    threat_report_parser = report_sub.add_parser("threat-model")
    threat_report_parser.add_argument("--redacted", action="store_true", required=True)
    threat_report_parser.set_defaults(func=cmd_report_threat_model)

    export = sub.add_parser("export")
    export_sub = export.add_subparsers(dest="export_command")
    export_group = export.add_mutually_exclusive_group(required=False)
    export_group.add_argument("--redacted", action="store_true")
    export_group.add_argument("--private-encrypted", action="store_true")
    export.add_argument("--output")
    export.set_defaults(func=cmd_export)
    exp_report = export_sub.add_parser("report")
    exp_report.add_argument("--format", choices=["markdown", "html", "pdf"], default="markdown")
    exp_report.add_argument("--output")
    exp_report.set_defaults(func=cmd_export_report)
    exp_cal = export_sub.add_parser("calendar")
    exp_cal.add_argument("--format", choices=["ics"], default="ics")
    exp_cal.set_defaults(func=cmd_export_calendar)
    exp_private = export_sub.add_parser("private")
    exp_private.add_argument("--encrypted", action="store_true", required=True)
    exp_private.add_argument("--output")
    exp_private.set_defaults(func=cmd_export_private)
    return parser


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if "verify" in argv:
        idx = argv.index("verify")
        if len(argv) > idx + 1 and argv[idx + 1] not in {"source", "checklist", "mark", "schedule", "due", "-h", "--help"}:
            argv = [*argv[: idx + 1], "source", *argv[idx + 1 :]]
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
        return 0
    except (VaultError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
