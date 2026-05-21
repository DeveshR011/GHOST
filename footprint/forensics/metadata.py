from __future__ import annotations

from pathlib import Path


def extract_basic_metadata(path: str | Path) -> dict[str, object]:
    file_path = Path(path)
    stat = file_path.stat()
    return {
        "path": str(file_path),
        "size": stat.st_size,
        "suffix": file_path.suffix.lower(),
        "gps_exif": "not parsed by dependency-light mode",
        "sanitized_copy_recommendation": "strip metadata with a trusted local tool; never overwrite originals by default",
    }
