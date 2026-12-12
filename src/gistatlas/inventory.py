"""Fast single-pass repository inventory with containment, secret exclusion, and verified content hashing."""

from __future__ import annotations

from dataclasses import dataclass, asdict
import hashlib
import os
from pathlib import Path
from typing import Any

from gistatlas.constants import PARSED_EXTENSIONS, UNSUPPORTED_CODE_EXTENSIONS
from gistatlas.policy import ScanPolicy
from gistatlas.security import has_reserved_state_segment, is_reserved_state_segment


@dataclass
class InventoryEntry:
    path: str
    size: int
    mtime_ns: int
    sha256: str
    language: str
    status: str  # eligible, inventory_only, excluded_secret, excluded_symlink, excluded_binary, excluded_size
    is_test: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_test_path(rel_posix: str) -> bool:
    """Strictly classify test files; never mislabel production files as tests."""
    p = Path(rel_posix)
    name = p.name.lower()
    parts = [part.lower() for part in p.parts[:-1]]
    if any(part in {"tests", "test", "__tests__", "spec", "specs"} for part in parts):
        if name == "__init__.py":
            return False
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    if name.endswith("_test.py") or name.endswith("_test.go"):
        return True
    if name.endswith((".test.js", ".spec.js", ".test.ts", ".spec.ts", ".test.tsx", ".spec.tsx", "Test.php")):
        return True
    if p.name.endswith("Test.php"):
        return True
    return False


def detect_language(rel_posix: str) -> tuple[str, str]:
    """Return (language, parse_eligibility: 'eligible' | 'inventory_only')."""
    p = Path(rel_posix)
    ext = p.suffix.lower()
    if ext in PARSED_EXTENSIONS:
        return PARSED_EXTENSIONS[ext], "eligible"
    if ext in UNSUPPORTED_CODE_EXTENSIONS:
        return ext.lstrip("."), "inventory_only"
    if p.name in {"Dockerfile", "Makefile", "Procfile"}:
        return p.name.lower(), "inventory_only"
    return (ext.lstrip(".") or "unknown"), "inventory_only"


def _is_binary_bytes(sample: bytes) -> bool:
    if not sample:
        return False
    return b"\x00" in sample[:4096]


def _hash_file(path: Path) -> tuple[str, bool]:
    h = hashlib.sha256()
    is_bin = False
    first = True
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            if first:
                is_bin = _is_binary_bytes(chunk)
                first = False
            h.update(chunk)
    return h.hexdigest(), is_bin


def scan_inventory(
    repo: Path,
    policy: ScanPolicy,
    stat_cache: dict[str, dict[str, Any]] | None = None,
    *,
    verify_content: bool = True,
) -> tuple[list[InventoryEntry], str, list[dict[str, Any]]]:
    """Single-pass inventory returning (entries, source_fingerprint, excluded_summary).

    When verify_content=True (default), content SHA-256 is always verified so same-size edits
    with restored modification timestamps are reliably detected while parse-result reuse stays intact.
    """
    repo_real = repo.resolve()
    entries: list[InventoryEntry] = []
    excluded: list[dict[str, Any]] = []
    stat_cache = stat_cache or {}

    def walk_dir(current: Path, rel_prefix: str) -> None:
        try:
            dir_entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError:
            return
        for de in dir_entries:
            name = de.name
            rel_posix = f"{rel_prefix}/{name}" if rel_prefix else name

            # Check symlink FIRST before following
            if de.is_symlink():
                try:
                    resolved = Path(de.path).resolve()
                    resolved.relative_to(repo_real)
                    excluded.append({"path": rel_posix, "reason": "symlink"})
                except ValueError:
                    excluded.append({"path": rel_posix, "reason": "symlink_escape"})
                continue

            if de.is_dir(follow_symlinks=False):
                if is_reserved_state_segment(name):
                    excluded.append({"path": rel_posix, "reason": "reserved_state_dir"})
                    continue
                if name in policy.ignore_dirs:
                    if not any(pat.startswith(rel_posix) for pat in policy.extra_include_patterns):
                        continue
                walk_dir(Path(de.path), rel_posix)
                continue

            if not de.is_file(follow_symlinks=False):
                continue

            if has_reserved_state_segment(rel_posix):
                excluded.append({"path": rel_posix, "reason": "reserved_state_dir"})
                continue

            if policy.is_secret_path(rel_posix):
                excluded.append({"path": rel_posix, "reason": "secret_policy"})
                continue

            if policy.is_ignored(rel_posix):
                continue

            try:
                st = de.stat(follow_symlinks=False)
            except OSError:
                continue

            if st.st_size > policy.max_file_bytes:
                excluded.append({"path": rel_posix, "reason": "max_file_bytes", "size": st.st_size})
                continue

            lang, eligibility = detect_language(rel_posix)
            cached = stat_cache.get(rel_posix)
            if (
                not verify_content
                and cached
                and cached.get("size") == st.st_size
                and cached.get("mtime_ns") == st.st_mtime_ns
                and isinstance(cached.get("sha256"), str)
            ):
                digest = cached["sha256"]
                is_bin = bool(cached.get("is_binary", False))
            else:
                try:
                    digest, is_bin = _hash_file(Path(de.path))
                except OSError:
                    continue

            if is_bin:
                excluded.append({"path": rel_posix, "reason": "binary"})
                continue

            entries.append(
                InventoryEntry(
                    path=rel_posix,
                    size=st.st_size,
                    mtime_ns=st.st_mtime_ns,
                    sha256=digest,
                    language=lang,
                    status=eligibility,
                    is_test=is_test_path(rel_posix),
                )
            )

    walk_dir(repo_real, "")
    entries.sort(key=lambda e: e.path)

    fp = hashlib.sha256()
    for e in entries:
        fp.update(f"{e.path}\0{e.sha256}\0{e.status}\n".encode("utf-8"))
    source_fingerprint = fp.hexdigest()
    return entries, source_fingerprint, excluded
