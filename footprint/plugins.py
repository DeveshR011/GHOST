from __future__ import annotations

from typing import Any

PLUGIN_REGISTRY = {
    "manual-query-generator": {
        "name": "manual-query-generator",
        "description": "Generates manual search queries without network calls.",
        "type": "query_generator",
        "network_access_required": False,
        "pii_sent": False,
        "api_key_required": False,
        "rate_limits": "not applicable",
        "safety_notes": "Local query generation only.",
        "enabled_by_default": False,
    },
    "hibp-breach-checker": {
        "name": "hibp-breach-checker",
        "description": "Optional Have I Been Pwned email breach checker.",
        "type": "breach_checker",
        "network_access_required": True,
        "pii_sent": "email address",
        "api_key_required": True,
        "rate_limits": "provider-defined; must be respected",
        "safety_notes": "Disabled by default; do not send emails without explicit approval.",
        "enabled_by_default": False,
    },
    "github-owned-repo-checker": {
        "name": "github-owned-repo-checker",
        "description": "Optional checker for user-owned GitHub repositories.",
        "type": "code_repo_checker",
        "network_access_required": True,
        "pii_sent": "repository metadata/search terms",
        "api_key_required": True,
        "rate_limits": "GitHub API limits",
        "safety_notes": "Only user-owned repos; disabled by default.",
        "enabled_by_default": False,
    },
}


def list_plugins() -> list[dict[str, Any]]:
    return list(PLUGIN_REGISTRY.values())
