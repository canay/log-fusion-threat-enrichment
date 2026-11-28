#!/usr/bin/env python3
"""Regenerate the public package manifest and the SHA256SUMS inventory deterministically.

Both describe the stored bytes of every package file. The repository declares
`* -text` in .gitattributes, so git stores and checks out these bytes unchanged
on every platform, and `sha256sum -c SHA256SUMS` verifies a fresh clone. Tool
caches and operating-system litter are not package files and are skipped.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


SKIP_PARTS = {".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".ipynb_checkpoints"}
SKIP_NAMES = {".DS_Store", "Thumbs.db", "desktop.ini"}
SKIP_SUFFIXES = {".pyc", ".pyo"}
MANIFEST = Path("results") / "PUBLIC_MANIFEST.json"
SUMS = Path("SHA256SUMS")


def package_files(root: Path) -> list[Path]:
    """Every package file under root, in a stable order, without caches and litter."""
    files = []
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = path.relative_to(root)
        if (
            not path.is_file()
            or SKIP_PARTS & set(relative.parts)
            or path.name in SKIP_NAMES
            or path.suffix.lower() in SKIP_SUFFIXES
        ):
            continue
        files.append(path)
    return files


def identity(path: Path) -> tuple[str, int]:
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data)


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    manifest_path = root / MANIFEST
    sums_path = root / SUMS
    files = []
    for path in package_files(root):
        if path in (manifest_path, sums_path):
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
        "schema_version": "1.2",
        "package": "aggregate_audit_evidence_and_observability_contract_benchmark",
        "source_run": (
            "internal corrected same-session runs, the externally sourced AIT "
            "controlled-linkage benchmark, and the constructed observability-contract "
            "benchmark (confirmatory run, matched-coverage comparison, twin-witness "
            "and default-profile arms, recount)"
        ),
        "text_identity": (
            "SHA-256 and byte counts describe the stored bytes; .gitattributes "
            "declares * -text, so every checkout reproduces them"
        ),
        "files": files,
    }
    manifest_path.write_bytes(
        (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    )
    lines = []
    for path in package_files(root):
        if path == sums_path:
            continue
        sha256, _ = identity(path)
        lines.append(f"{sha256}  {path.relative_to(root).as_posix()}\n")
    sums_path.write_bytes("".join(lines).encode("utf-8"))
    print(
        f"wrote {MANIFEST.as_posix()} with {len(files)} files and "
        f"{SUMS.as_posix()} with {len(lines)} lines"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
