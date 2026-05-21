from __future__ import annotations

import hashlib
import re
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import urlparse


def normalize_url(url: str) -> str:
    parsed = urlparse((url or "").strip())
    netloc = parsed.netloc.lower().removeprefix("www.")
    path = parsed.path.rstrip("/").lower()
    path = re.sub(r"/amp/?$", "", path)
    path = re.sub(r"^/amp/", "/", path)
    if "webcache.googleusercontent.com" in netloc or "web.archive.org" in netloc:
        parts = [p for p in path.split("/") if p.startswith("http")]
        if parts:
            return normalize_url(parts[-1])
    return f"{netloc}{path}"


def domain_cluster(url: str) -> str:
    netloc = urlparse(url or "").netloc.lower().removeprefix("www.")
    bits = netloc.split(".")
    return ".".join(bits[-2:]) if len(bits) >= 2 else netloc


def source_signature(record: dict[str, Any]) -> str:
    parts = [
        normalize_url(record.get("source_url") or record.get("url", "")),
        (record.get("title") or "").strip().lower(),
        (record.get("redacted_summary") or record.get("snippet") or "").strip().lower(),
        record.get("metadata", {}).get("sha256", ""),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def detect_reappearances(existing: list[dict[str, Any]], imported: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_url = {normalize_url(r.get("source_url") or r.get("url", "")): r for r in existing if r.get("source_url") or r.get("url")}
    by_sig = {source_signature(r): r for r in existing}
    results = []
    for item in imported:
        norm = normalize_url(item.get("source_url") or item.get("url", ""))
        sig = source_signature(item)
        match = by_url.get(norm) or by_sig.get(sig)
        signal = "normalized_url_or_signature"
        if not match:
            item_text = " ".join(str(item.get(k, "")) for k in ("title", "snippet", "redacted_summary"))
            item_domain = domain_cluster(item.get("source_url") or item.get("url", ""))
            for record in existing:
                record_domain = domain_cluster(record.get("source_url") or record.get("url", ""))
                if item_domain and item_domain == record_domain:
                    record_text = " ".join(str(record.get(k, "")) for k in ("title", "redacted_summary", "notes"))
                    if SequenceMatcher(None, item_text.lower(), record_text.lower()).ratio() >= 0.82:
                        match = record
                        signal = "domain_cluster_fuzzy_text"
                        break
        if match:
            status = "reappeared" if match.get("status") in {"removed", "redacted", "deindexed"} else "duplicate"
            results.append({"imported": item, "matched_id": match.get("id"), "status": status, "signal": signal})
    return results


def average_image_hash(path: str) -> str:
    try:
        from PIL import Image

        img = Image.open(path).convert("L").resize((8, 8))
        pixels = list(img.getdata())
        avg = sum(pixels) / len(pixels)
        bits = "".join("1" if p > avg else "0" for p in pixels)
        return f"{int(bits, 2):016x}"
    except Exception:
        return ""
