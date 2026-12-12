"""Language parser dispatch with explicit inventory_only handling for unsupported languages."""

from __future__ import annotations

from pathlib import Path

from gistatlas.graph.model import FileParseResult, make_node_id
from gistatlas.inventory import InventoryEntry
from gistatlas.parsers.base import ParseBuilder
from gistatlas.parsers.generic_parser import parse_generic_text, parse_json, parse_sql, parse_yaml
from gistatlas.parsers.jsts_parser import parse_jsts
from gistatlas.parsers.php_parser import parse_php
from gistatlas.parsers.python_parser import parse_python


def parse_entry(repo: Path, entry: InventoryEntry) -> FileParseResult:
    """Parse an inventory entry; unsupported code languages return inventory_only (never parsed_ok)."""
    if entry.status == "inventory_only":
        b = ParseBuilder(entry.path, entry.language, entry.sha256, "")
        b.add_node(
            "file",
            Path(entry.path).name,
            entry.path,
            1,
            1,
            claim=f"Inventory-only file ({entry.language})",
            properties={"inventory_only": True, "is_test": entry.is_test},
        )
        return b.build(status="inventory_only")

    full_path = repo / entry.path
    try:
        text = full_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        b = ParseBuilder(entry.path, entry.language, entry.sha256, "")
        return b.build(status="parse_error", error_message=str(exc))

    lang = entry.language
    if lang == "python":
        return parse_python(entry.path, text, entry.sha256)
    if lang in {"javascript", "typescript"}:
        return parse_jsts(entry.path, text, entry.sha256, repo_root=repo)
    if lang == "php":
        return parse_php(entry.path, text, entry.sha256)
    if lang == "sql":
        return parse_sql(entry.path, text, entry.sha256)
    if lang == "yaml":
        return parse_yaml(entry.path, text, entry.sha256)
    if lang == "json":
        return parse_json(entry.path, text, entry.sha256)
    return parse_generic_text(entry.path, lang, text, entry.sha256)
