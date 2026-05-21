from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from typing import Any

from .redact import EMAIL_RE, MOBILE_RE, UPI_RE, redact_data


def node_id(kind: str, value: str) -> str:
    return f"{kind}:{hashlib.sha256(value.lower().encode('utf-8')).hexdigest()[:12]}"


def build_graph(profile: dict[str, Any], records: list[dict[str, Any]]) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []

    def add_node(kind: str, value: str, label: str | None = None) -> str:
        if not value:
            return ""
        nid = node_id(kind, value)
        nodes[nid] = {"id": nid, "kind": kind, "label": label or value}
        return nid

    person = add_node("person", profile.get("legal_name") or profile.get("full_legal_name") or "self", "self")
    for key, kind in [
        ("legal_name", "name"),
        ("full_legal_name", "name"),
        ("aadhaar_last4", "aadhaar_last4"),
        ("pan_last4_or_masked", "pan_masked"),
    ]:
        nid = add_node(kind, str(profile.get(key, "")))
        if nid:
            edges.append({"from": person, "to": nid, "type": "owned_by"})
    for key, kind in [
        ("nicknames", "alias"),
        ("mobile_numbers", "phone"),
        ("email_addresses", "email"),
        ("previous_addresses", "address"),
        ("upi_ids", "upi_id"),
        ("banks_used", "bank_reference"),
        ("usernames", "username"),
        ("social_profile_urls", "social_profile"),
        ("job_portals", "account"),
    ]:
        for value in profile.get(key, []) or []:
            nid = add_node(kind, str(value))
            if nid:
                edges.append({"from": person, "to": nid, "type": "owned_by"})
    if profile.get("current_address"):
        nid = add_node("address", str(profile["current_address"]))
        edges.append({"from": person, "to": nid, "type": "owned_by"})

    for record in records:
        source_value = record.get("source_url") or record.get("entity_name") or record.get("id", "")
        source_kind = "source_url" if record.get("source_url") else record.get("type", "source")
        src = add_node(source_kind, source_value, record.get("title") or source_value)
        if not src:
            continue
        edges.append({"from": src, "to": person, "type": "mentions"})
        text = " ".join(str(record.get(k, "")) for k in ("source_url", "title", "redacted_summary", "notes"))
        for email in EMAIL_RE.findall(text):
            val = email[0] + "@" + email[1] if isinstance(email, tuple) else email
            nid = add_node("email", val)
            edges.append({"from": src, "to": nid, "type": "exposes"})
        for phone in MOBILE_RE.findall(text):
            val = "".join(phone)
            nid = add_node("phone", val)
            edges.append({"from": src, "to": nid, "type": "exposes"})
        for upi in UPI_RE.findall(text):
            val = upi[0] + "@" + upi[1] if isinstance(upi, tuple) else upi
            nid = add_node("upi_id", val)
            edges.append({"from": src, "to": nid, "type": "exposes"})
        for category in [record.get("category")] + (record.get("metadata", {}).get("categories") or []):
            if category:
                nid = add_node("public_record" if "record" in category else "document" if "document" in category else "broker" if "broker" in category else "source_category", category)
                edges.append({"from": src, "to": nid, "type": "linked_to"})
    return {"nodes": list(nodes.values()), "edges": edges}


def bridge_identifiers(graph: dict[str, Any]) -> list[dict[str, Any]]:
    counts: Counter[str] = Counter()
    labels = {n["id"]: n for n in graph.get("nodes", [])}
    source_kinds = {"source_url", "broker", "document", "account", "breach"}
    incoming_sources: dict[str, set[str]] = defaultdict(set)
    for edge in graph.get("edges", []):
        target = edge["to"]
        source = labels.get(edge["from"], {})
        if source.get("kind") in source_kinds or edge["from"].startswith("source_url:"):
            incoming_sources[target].add(edge["from"])
    for target, sources in incoming_sources.items():
        counts[target] = len(sources)
    rows = []
    for nid, count in counts.most_common():
        node = labels.get(nid, {})
        if node.get("kind") in {"phone", "email", "username", "upi_id", "address", "alias"} and count > 0:
            rows.append({"node": node, "linked_sources": count, "risk": "bridge_identifier"})
    return rows


def top_risks(graph: dict[str, Any]) -> list[dict[str, Any]]:
    labels = {n["id"]: n for n in graph.get("nodes", [])}
    source_counts: Counter[str] = Counter()
    for edge in graph.get("edges", []):
        if edge["type"] in {"exposes", "linked_to", "mentions"}:
            source_counts[edge["from"]] += 1
    return [{"node": labels.get(nid, {"id": nid}), "connections": count} for nid, count in source_counts.most_common(10)]


def graph_report(graph: dict[str, Any]) -> str:
    return json.dumps(redact_data({"top_risks": top_risks(graph), "bridge_identifiers": bridge_identifiers(graph)}), indent=2)


def removal_recommendations(graph: dict[str, Any], records: list[dict[str, Any]], limit: int = 5) -> list[dict[str, Any]]:
    connections = {row["node"]["id"]: row["connections"] for row in top_risks(graph)}
    rows = []
    for record in records:
        source_value = record.get("source_url") or record.get("entity_name") or record.get("id", "")
        nid = node_id("source_url" if record.get("source_url") else record.get("type", "source"), source_value)
        graph_reduction = connections.get(nid, 0)
        score = int(record.get("risk_score", 0)) + graph_reduction * 10
        rows.append(
            {
                "source_id": record.get("id"),
                "source": source_value,
                "risk_score": record.get("risk_score", 0),
                "graph_connections": graph_reduction,
                "estimated_reduction": min(100, score),
                "reason": "High-risk source with identity-linking graph connections",
            }
        )
    return sorted(rows, key=lambda row: row["estimated_reduction"], reverse=True)[:limit]


def identity_clusters(graph: dict[str, Any]) -> list[dict[str, Any]]:
    labels = {n["id"]: n for n in graph.get("nodes", [])}
    clusters: dict[str, set[str]] = {}
    for edge in graph.get("edges", []):
        target = labels.get(edge["to"], {})
        if target.get("kind") in {"email", "phone", "username"}:
            clusters.setdefault(edge["to"], set()).add(edge["from"])
    return [
        {"identifier": labels.get(nid), "linked_nodes": sorted(nodes), "size": len(nodes)}
        for nid, nodes in sorted(clusters.items(), key=lambda item: len(item[1]), reverse=True)
    ]


def reappearance_chains(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    chains = []
    for record in records:
        meta = record.get("metadata", {})
        if record.get("status") in {"reappeared", "duplicate", "likely_duplicate", "reposted", "cached_copy", "mirror"} or meta.get("matched_id"):
            chains.append({"source_id": record.get("id"), "status": record.get("status"), "matched_id": meta.get("matched_id"), "signal": meta.get("signal")})
    return chains
