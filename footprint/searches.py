from __future__ import annotations

from typing import Any

from .osint.queries import generate_queries


def generate_india_queries(profile: dict[str, Any]) -> list[dict[str, str]]:
    return generate_queries(profile, scope="india")


def generate_global_queries(profile: dict[str, Any]) -> list[dict[str, str]]:
    return generate_queries(profile, scope="global")


def generate_category_queries(profile: dict[str, Any], category: str) -> list[dict[str, str]]:
    return generate_queries(profile, scope="india", category=category)
