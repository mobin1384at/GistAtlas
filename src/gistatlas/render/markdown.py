"""Generate PROJECT_MAP.md and valid relative module shards inside .gistatlas/."""

from __future__ import annotations

from collections import Counter, defaultdict
import os
from pathlib import Path
import re
import tempfile
from typing import Any


def _safe_group_slug(group: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", group).strip("_")
    return slug or "root"


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".md_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def render_project_map(atlas_dir: Path, manifest: dict[str, Any], nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> Path:
    """Render .gistatlas/PROJECT_MAP.md and .gistatlas/modules/<group>.md with valid relative links."""
    modules_dir = atlas_dir / "modules"
    modules_dir.mkdir(parents=True, exist_ok=True)

    grouped_files: dict[str, list[dict[str, Any]]] = defaultdict(list)
    kind_counts = Counter(n["kind"] for n in nodes)
    routes = [n for n in nodes if n["kind"] == "route"]
    tables = [n for n in nodes if n["kind"] == "table"]

    for n in nodes:
        if n["kind"] == "file":
            top = n["path"].split("/", 1)[0] if "/" in n["path"] else "root"
            grouped_files[top].append(n)

    lines = [
        f"# Project Map — {manifest.get('repo_name', 'Repository')}",
        "",
        f"- **Snapshot ID:** `{manifest.get('snapshot_id', '')}`",
        f"- **Generation ID:** `{manifest.get('generation_id', '')}`",
        f"- **Files:** {manifest.get('coverage', {}).get('total_files', 0)} (parsed: {manifest.get('coverage', {}).get('parsed_ok_files', 0)}, inventory-only: {manifest.get('coverage', {}).get('inventory_only_files', 0)})",
        f"- **Graph:** {len(nodes)} nodes, {len(edges)} edges",
        "",
        "## Modules",
        "",
    ]

    for group in sorted(grouped_files.keys()):
        slug = _safe_group_slug(group)
        shard_rel = f"modules/{slug}.md"
        files = sorted(grouped_files[group], key=lambda x: x["path"])
        lines.append(f"- [`{group}/`]({shard_rel}) — {len(files)} file(s)")

        shard_lines = [
            f"# Module: `{group}`",
            "",
            "[← Back to Project Map](../PROJECT_MAP.md)",
            "",
            "## Files",
            "",
        ]
        for f in files[:250]:
            shard_lines.append(f"- `{f['path']}` ({f.get('language', 'unknown')})")
        if len(files) > 250:
            shard_lines.append(f"- ... and {len(files) - 250} more files")
        _atomic_write_text(modules_dir / f"{slug}.md", "\n".join(shard_lines) + "\n")

    if routes:
        lines.extend(["", "## Entrypoints & Routes", ""])
        for r in sorted(routes, key=lambda x: x["qualified_name"])[:60]:
            lines.append(f"- `{r['qualified_name']}` (`{r.get('path', '')}:{r.get('start_line', 1)}`)")

    if tables:
        lines.extend(["", "## Data Tables", ""])
        for t in sorted(tables, key=lambda x: x["qualified_name"])[:60]:
            lines.append(f"- `{t['qualified_name']}`")

    lines.extend(["", "## Node Kind Summary", ""])
    for kind, count in sorted(kind_counts.items()):
        lines.append(f"- `{kind}`: {count}")

    map_path = atlas_dir / "PROJECT_MAP.md"
    _atomic_write_text(map_path, "\n".join(lines) + "\n")
    return map_path
