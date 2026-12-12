"""Centralized path confinement, opaque ID validation, and unconditional state-dir exclusion (R2)."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
import re

# Both GistAtlas and legacy CodeAtlas state directories are unconditionally excluded
# at every depth, before traversal and before any extra_include_patterns override.
RESERVED_STATE_DIRS: frozenset[str] = frozenset({".gistatlas", ".codeatlas"})

_WINDOWS_DEVICE_NAMES: frozenset[str] = frozenset({
    "con", "prn", "aux", "nul",
    "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
    "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
})

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def is_reserved_state_segment(name: str) -> bool:
    """Return True if a single path segment matches a reserved product state dir (case-insensitive)."""
    return name.casefold() in RESERVED_STATE_DIRS


def has_reserved_state_segment(rel_posix: str) -> bool:
    """Return True if any segment of a relative path is .gistatlas or .codeatlas (case-insensitive)."""
    norm = rel_posix.replace("\\", "/")
    for part in norm.split("/"):
        if part and part.casefold() in RESERVED_STATE_DIRS:
            return True
    return False


def validate_safe_id(value: str, kind: str = "id") -> str:
    """Validate an internal identifier (task_id, attempt_id, plan_id, handle) against path traversal."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"invalid_{kind}:empty")
    if "\x00" in value or any(ord(c) < 32 for c in value):
        raise ValueError(f"invalid_{kind}:control_char")
    if "/" in value or "\\" in value or ":" in value:
        raise ValueError(f"invalid_{kind}:separator_or_drive")
    if value in {".", ".."} or ".." in value:
        raise ValueError(f"invalid_{kind}:dot_segment")
    if value.endswith(".") or value.endswith(" "):
        raise ValueError(f"invalid_{kind}:trailing_dot_or_space")
    stem = value.split(".")[0].casefold()
    if stem in _WINDOWS_DEVICE_NAMES:
        raise ValueError(f"invalid_{kind}:reserved_device_name")
    if not _SAFE_ID_RE.fullmatch(value):
        raise ValueError(f"invalid_{kind}:illegal_characters")
    return value


def validate_relative_repo_path(rel_path: str) -> str:
    """Validate a repository-relative POSIX path without traversal, drive letters, or state dirs."""
    if not isinstance(rel_path, str) or not rel_path:
        raise ValueError("invalid_repo_path:empty")
    if "\x00" in rel_path or "\\" in rel_path or ":" in rel_path:
        raise ValueError("invalid_repo_path:illegal_chars")
    p = PurePosixPath(rel_path)
    if p.is_absolute() or ".." in p.parts or "." in p.parts:
        raise ValueError("invalid_repo_path:traversal")
    if has_reserved_state_segment(p.as_posix()):
        raise ValueError("invalid_repo_path:reserved_state_dir")
    return p.as_posix()


def assert_no_symlink_chain(root: Path, target: Path) -> Path:
    """Verify target is strictly inside root and no component between root and target is a symlink.

    Raises ValueError on symlink escape, pre-existing symlink directory/file, or outside-root target.
    """
    root_real = root.resolve()
    # Walk relative parts from root without following symlinks
    try:
        rel = target.relative_to(root)
    except ValueError:
        # Also allow target already expressed via resolved root
        try:
            rel = target.relative_to(root_real)
        except ValueError as exc:
            raise ValueError(f"path_outside_root:{target}") from exc

    cur = root_real
    if root.is_symlink():
        raise ValueError(f"unsafe_symlink_root:{root}")
    for part in rel.parts:
        if part in {"", ".", ".."}:
            raise ValueError(f"unsafe_path_segment:{part}")
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"unsafe_symlink_path:{cur}")
    resolved = cur.resolve()
    try:
        resolved.relative_to(root_real)
    except ValueError as exc:
        raise ValueError(f"path_escape:{resolved}") from exc
    return cur


def safe_mkdir_confined(root: Path, *parts: str) -> Path:
    """Create a nested directory strictly inside root, refusing any symlink along the chain."""
    root_real = root.resolve()
    if root.is_symlink():
        raise ValueError(f"unsafe_symlink_root:{root}")
    cur = root_real
    cur.mkdir(parents=True, exist_ok=True)
    for part in parts:
        validate_safe_id(part, "path_segment")
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"unsafe_symlink_path:{cur}")
        if cur.exists() and not cur.is_dir():
            raise ValueError(f"not_a_directory:{cur}")
        if not cur.exists():
            os.mkdir(cur)
        # Re-check after creation against race swaps
        if cur.is_symlink():
            raise ValueError(f"unsafe_symlink_path:{cur}")
        cur.resolve().relative_to(root_real)
    return cur


def safe_write_bytes_confined(root: Path, target: Path, data: bytes) -> Path:
    """Atomically write bytes to target inside root, rejecting any symlink in the chain."""
    checked = assert_no_symlink_chain(root, target)
    parent = checked.parent
    if not parent.exists():
        # Create parent chain safely component by component
        rel_parts = parent.relative_to(root.resolve()).parts
        cur = root.resolve()
        for part in rel_parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"unsafe_symlink_path:{cur}")
            if not cur.exists():
                os.mkdir(cur)
            if cur.is_symlink():
                raise ValueError(f"unsafe_symlink_path:{cur}")
    if checked.is_symlink():
        raise ValueError(f"unsafe_symlink_path:{checked}")
    tmp = parent / f".{checked.name}.tmp.{os.getpid()}"
    if tmp.is_symlink():
        raise ValueError(f"unsafe_symlink_path:{tmp}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    # Re-verify target before atomic replace
    if checked.is_symlink():
        tmp.unlink(missing_ok=True)
        raise ValueError(f"unsafe_symlink_path:{checked}")
    os.replace(tmp, checked)
    return checked


def check_state_tree(repo: Path, task_id: str | None = None) -> None:
    """Reject links and special files in private state before opening a project.
    Use a private checkout. This does not sandbox an untrusted concurrent writer.
    """
    import stat
    if task_id is not None:
        validate_safe_id(task_id,"task_id")
    root=repo.resolve()/".gistatlas"
    if root.is_symlink() or (root.exists() and not root.is_dir()):
        raise ValueError("unsafe_state_directory")
    if not root.exists():
        return
    stack=[root]
    while stack:
        current=stack.pop()
        try:
            entries = os.scandir(current)
        except FileNotFoundError:
            # A completed sync may already have renamed a staging directory.
            continue
        with entries as rows:
            for entry in rows:
                try:
                    info=entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.S_ISDIR(info.st_mode):
                    stack.append(Path(entry.path))
                elif not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
                    raise ValueError("unsafe_state_entry")
