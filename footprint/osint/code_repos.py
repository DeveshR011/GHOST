from pathlib import Path

PATTERNS = ["aadhaar", "pan", "mobile", "address", "api_key", "secret", ".env", "resume", "kyc"]


def local_scan_plan(path: str | Path) -> dict[str, object]:
    return {
        "path": str(path),
        "scope": "local/user-owned repository only",
        "patterns": PATTERNS,
        "cleanup_steps": ["remove file", "rotate secret", "consider history purge", "contact platform for cache", "deindex exposed pages"],
    }
