from __future__ import annotations

import html
from datetime import date
from pathlib import Path
from typing import Any

from .redact import redact_data, redact_text

INDIA_CATEGORIES = {
    "aadhaar_exposure",
    "pan_exposure",
    "bank_or_upi_exposure",
    "kyc_document_exposure",
    "residence_exposure",
    "phone_email_exposure",
    "job_resume_exposure",
    "indian_local_directory",
    "property_or_rental",
    "fintech_or_loan_app",
    "telecom_or_kyc",
    "gst_mca_business_record",
    "court_or_public_record",
}


def _records(data: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return data
    return data.get("records") or data.get("sources") or []


def line_for(record: dict[str, Any]) -> str:
    return redact_text(
        f"- {record.get('id')}: {record.get('risk_level', record.get('risk'))} "
        f"{record.get('risk_score', record.get('score', 0))} "
        f"{record.get('category', '')} {record.get('title') or record.get('source_url') or record.get('url')} "
        f"status={record.get('status')} next={record.get('next_step', '')}"
    )


def has_category(record: dict[str, Any], categories: set[str]) -> bool:
    all_categories = {record.get("category", "")}
    metadata = record.get("metadata") or {}
    if isinstance(metadata.get("categories"), list):
        all_categories.update(metadata["categories"])
    return bool(all_categories.intersection(categories))


def critical_report(records: list[dict[str, Any]]) -> str:
    critical = sorted(records, key=lambda r: int(r.get("risk_score", 0)), reverse=True)
    critical = [r for r in critical if r.get("risk_level") == "critical" or r.get("risk") == "Critical"]
    lines = ["Critical Exposure Report", f"Generated: {date.today().isoformat()}", ""]
    lines.extend(line_for(r) for r in critical)
    if not critical:
        lines.append("- No critical records currently tracked.")
    return "\n".join(lines)


def india_report(records: list[dict[str, Any]]) -> str:
    india = [r for r in records if r.get("country", "India") == "India" or r.get("category") in INDIA_CATEGORIES]
    grouped: dict[str, list[dict[str, Any]]] = {}
    for record in india:
        grouped.setdefault(record.get("category", "unknown"), []).append(record)
    lines = ["India Removal Progress Report", f"Generated: {date.today().isoformat()}", ""]
    for category in sorted(grouped):
        lines.append(category)
        lines.extend(line_for(r) for r in sorted(grouped[category], key=lambda x: int(x.get("risk_score", 0)), reverse=True))
        lines.append("")
    return "\n".join(lines).strip()


def monthly_report(data: dict[str, Any], redacted: bool = True) -> str:
    payload = redact_data(data) if redacted else data
    records = _records(payload)
    critical = [r for r in records if r.get("risk_level") == "critical" or r.get("risk") == "Critical"]
    aadhaar_pan = [r for r in records if has_category(r, {"aadhaar_exposure", "pan_exposure"})]
    residence = [r for r in records if has_category(r, {"residence_exposure"})]
    bank = [r for r in records if has_category(r, {"bank_or_upi_exposure", "kyc_document_exposure"})]
    docs = [r for r in records if has_category(r, {"public_pdf_document", "public_cloud_document", "image_media_exposure"})]
    jobs = [r for r in records if has_category(r, {"job_resume_exposure"})]
    accounts = [r for r in records if r.get("type") == "account"]
    cleanup = [r for r in records if r.get("type") == "search_cleanup"]
    brokers = [r for r in records if r.get("type") == "broker"]
    breaches = [r for r in records if r.get("type") == "breach"]
    followups = [r for r in records if r.get("follow_up_at")]

    lines = [
        f"Self-OSINT and Digital Footprint Monthly Redacted Report - {date.today().isoformat()}",
        "",
        "Critical exposure report",
        f"- Critical records: {len(critical)}",
        *[line_for(r) for r in sorted(critical, key=lambda x: int(x.get("risk_score", 0)), reverse=True)],
        "",
        "Aadhaar/PAN exposure report",
        f"- Records: {len(aadhaar_pan)}",
        "",
        "Residence/address exposure report",
        f"- Records: {len(residence)}",
        "",
        "Bank/KYC/UPI exposure report",
        f"- Records: {len(bank)}",
        "",
        "Public documents/PDF report",
        f"- Records: {len(docs)}",
        "",
        "Job/resume exposure report",
        f"- Records: {len(jobs)}",
        "",
        "Old account deletion report",
        f"- Accounts tracked: {len(accounts)}",
        "",
        "Search cleanup report",
        f"- Search cleanup records: {len(cleanup)}",
        "",
        "Broker opt-out report",
        f"- Broker records: {len(brokers)}",
        "",
        "Breach remediation report",
        f"- Breach records: {len(breaches)}",
        "",
        "Follow-up calendar",
        *[line_for(r) for r in sorted(followups, key=lambda x: x.get("follow_up_at") or "")],
        "",
        "Legal and practical limits",
        "- This does not create 100% invisibility.",
        "- Public records, regulated KYC, banks, tax systems, archives, backups, screenshots, reposts, and breach dumps may persist.",
    ]
    return "\n".join(lines)


def executive_summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    unresolved = [r for r in records if r.get("status") not in {"removed", "redacted", "suppressed", "deindexed", "account_deleted", "false_positive"}]
    critical = [r for r in unresolved if r.get("risk_level") == "critical"]
    return {
        "total_unresolved": len(unresolved),
        "critical_unresolved": len(critical),
        "top_categories": category_counts(unresolved),
        "next_10_actions": [r.get("next_step") for r in sorted(unresolved, key=lambda x: int(x.get("risk_score", 0)), reverse=True)[:10]],
    }


def category_counts(records: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in records:
        counts[record.get("category", "unknown")] = counts.get(record.get("category", "unknown"), 0) + 1
    return counts


def html_report(records: list[dict[str, Any]]) -> str:
    summary = executive_summary(records)
    rows = []
    for record in sorted(records, key=lambda r: int(r.get("risk_score", 0)), reverse=True):
        level = html.escape(str(record.get("risk_level", "low")))
        rid = html.escape(str(record.get("id", "")))
        score = html.escape(str(record.get("risk_score", 0)))
        category = html.escape(str(record.get("category", "")))
        status = html.escape(str(record.get("status", "")))
        source = html.escape(str(record.get("source_url") or record.get("title", "")))
        next_step = html.escape(str(record.get("next_step", "")))
        rows.append(
            f"<tr class='{level}'><td>{rid}</td><td>{level}:{score}</td><td>{category}</td><td>{status}</td><td>{source}</td><td>{next_step}</td></tr>"
        )
    return f"""<!doctype html>
<html><head><meta charset='utf-8'><title>Footprint Report</title>
<style>
body{{font-family:system-ui,Segoe UI,sans-serif;margin:2rem;background:#0f1720;color:#e6edf3}}
a{{color:#7dd3fc}} .critical{{background:#4c0519}} .high{{background:#422006}} .medium{{background:#172554}} .low{{background:#052e16}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #334155;padding:.45rem}}th{{background:#1e293b}}
.card{{border:1px solid #334155;padding:1rem;margin:1rem 0;background:#111827}}
</style></head><body>
<h1>Redacted Privacy Operations Report</h1>
<nav><a href='#summary'>Summary</a> | <a href='#actions'>Next Actions</a> | <a href='#records'>Records</a></nav>
<section id='summary' class='card'><h2>Executive Summary</h2><pre>{redact_text(str(summary))}</pre></section>
<section id='actions' class='card'><h2>Next 10 Actions</h2><ol>{''.join(f'<li>{redact_text(str(a))}</li>' for a in summary['next_10_actions'])}</ol></section>
<section id='records'><h2>Records</h2><table><tr><th>ID</th><th>Risk</th><th>Category</th><th>Status</th><th>Source</th><th>Next Step</th></tr>{''.join(rows)}</table></section>
</body></html>"""


def write_pdf_report(records: list[dict[str, Any]], output: str | Path) -> Path:
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas

    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    c = canvas.Canvas(str(path), pagesize=A4)
    width, height = A4
    y = height - 50
    c.setFont("Helvetica-Bold", 14)
    c.drawString(40, y, "Redacted Privacy Operations Report")
    y -= 30
    c.setFont("Helvetica", 9)
    summary = executive_summary(records)
    for line in redact_text(str(summary)).splitlines():
        c.drawString(40, y, line[:110])
        y -= 12
        if y < 50:
            c.showPage()
            y = height - 50
    y -= 12
    for record in sorted(records, key=lambda r: int(r.get("risk_score", 0)), reverse=True)[:50]:
        c.drawString(40, y, redact_text(f"{record.get('id')} {record.get('risk_level')} {record.get('category')} {record.get('status')} {record.get('next_step')}")[:120])
        y -= 12
        if y < 50:
            c.showPage()
            y = height - 50
    c.save()
    return path
