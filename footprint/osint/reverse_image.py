from __future__ import annotations

from pathlib import Path
from typing import Any

CHECKLIST = [
    "Use Google Lens manually; do not upload sensitive ID images unless absolutely necessary.",
    "Use Bing Visual Search manually for non-sensitive profile/photo reuse checks.",
    "Use Yandex/TinEye manually where lawful and appropriate.",
    "Check social profile image reuse and old profile photos.",
    "Check document screenshots, Aadhaar/PAN/passbook image leaks only with user-approved images.",
    "Detect EXIF GPS locally and strip EXIF before future uploads.",
]


def image_metadata(path: str | Path) -> dict[str, Any]:
    file_path = Path(path)
    stat = file_path.stat()
    return {"path": str(file_path), "size": stat.st_size, "suffix": file_path.suffix.lower(), "gps_check": "use metadata module for EXIF GPS"}


def checklist() -> list[str]:
    return CHECKLIST
