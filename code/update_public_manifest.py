#!/usr/bin/env python3
"""Regenerate the LF-normalized public package manifest deterministically."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


TEXT_SUFFIXES = {".cff", ".csv", ".json", ".md", ".py", ".tex", ".txt"}
TEXT_FILENAMES = {".gitattributes", ".gitignore", "LICENSE"}


def identity(path: Path) -> tuple[str, int]:
    data = path.read_bytes()
    if path.suffix.lower() in TEXT_SUFFIXES or path.name in TEXT_FILENAMES:
        data = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return hashlib.sha256(data).hexdigest(), len(data)


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    target = root / "results" / "PUBLIC_MANIFEST.json"
    files = []
    for path in sorted(root.rglob("*"), key=lambda item: item.as_posix()):
        if (
            not path.is_file()
            or ".git" in path.parts
            or "__pycache__" in path.parts
            or path.suffix.lower() == ".pyc"
            or path == target
        ):
            continue
        sha256, byte_count = identity(path)
        files.append(
            {
                "path": path.relative_to(root).as_posix(),
                "sha256": sha256,
                "bytes": byte_count,
            }
        )
    payload = {
        "schema_version": "1.1",
        "package": "corrected_same_session_and_ait_controlled_aggregate_evidence",
        "source_run": (
            "internal corrected same-session runs plus the externally sourced "
            "AIT controlled-linkage benchmark"
        ),
        "text_identity": "SHA-256 and byte counts use LF-normalized bytes for text files",
        "files": files,
    }
    target.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"wrote {target} with {len(files)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
