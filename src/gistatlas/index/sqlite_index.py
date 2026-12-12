"""SQLite FTS5 index with Persian/Arabic normalization, delta updates, and read-only in-memory fallback."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
from typing import Any


def normalize_search_text(text: str) -> str:
    """Normalize Persian/Arabic variants and split camelCase for accurate bilingual retrieval."""
    if not text:
        return ""
    s = text.replace("\u064a", "\u06cc").replace("\u0643", "\u06a9").replace("\u200c", " ")
    s = re.sub(r"([a-z])([A-Z])", r"\1 \2", s)
    return s


def _init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS nodes (
            id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            qualified_name TEXT NOT NULL,
            path TEXT NOT NULL,
            language TEXT NOT NULL,
            start_line INTEGER NOT NULL,
            end_line INTEGER NOT NULL,
            status TEXT NOT NULL,
            props_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_nodes_path ON nodes(path);
        CREATE INDEX IF NOT EXISTS idx_nodes_kind ON nodes(kind);
        CREATE VIRTUAL TABLE IF NOT EXISTS nodes_fts USING fts5(
            node_id UNINDEXED,
            kind,
            name,
            qualified_name,
            path,
            search_text,
            tokenize='unicode61'
        );
    """)


def _node_search_text(nd: dict[str, Any]) -> str:
    parts = [nd.get("name", ""), nd.get("qualified_name", ""), nd.get("path", "")]
    props = nd.get("properties") or {}
    trans = props.get("translations")
    if isinstance(trans, dict):
        for loc, val in trans.items():
            parts.append(f"{loc} {val}")
    if isinstance(props.get("text"), str):
        parts.append(props["text"])
    if isinstance(props.get("description"), str):
        parts.append(props["description"])
    return normalize_search_text(" ".join(p for p in parts if p))


def build_sqlite_index(
    db_path: Path | None,
    snapshot_id: str,
    nodes: list[dict[str, Any]],
) -> sqlite3.Connection | None:
    """Build SQLite FTS5 index atomically on disk (or in-memory when db_path is None)."""
    if db_path is None:
        conn = sqlite3.connect(":memory:")
        _init_schema(conn)
        _bulk_insert_nodes(conn, snapshot_id, nodes)
        return conn

    db_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".idx_", suffix=".sqlite", dir=str(db_path.parent))
    os.close(fd)
    try:
        conn = sqlite3.connect(tmp_name)
        conn.execute("PRAGMA synchronous = OFF")
        conn.execute("PRAGMA journal_mode = MEMORY")
        _init_schema(conn)
        _bulk_insert_nodes(conn, snapshot_id, nodes)
        conn.commit()
        conn.close()
        os.replace(tmp_name, db_path)
        return None
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def update_sqlite_index_delta(
    db_path: Path,
    snapshot_id: str,
    changed_paths: set[str],
    nodes: list[dict[str, Any]],
) -> None:
    """Fast incremental delta update for a small set of changed paths, falling back to atomic rebuild if missing."""
    if not db_path.is_file() or not changed_paths or len(changed_paths) > 200:
        build_sqlite_index(db_path, snapshot_id, nodes)
        return
    try:
        conn = sqlite3.connect(str(db_path))
        conn.execute("PRAGMA synchronous = OFF")
        conn.execute("PRAGMA journal_mode = MEMORY")
        with conn:
            # Remove rows for changed paths (and any shared nodes whose path is empty or changed)
            placeholders = ",".join("?" for _ in changed_paths)
            old_ids = [
                r[0]
                for r in conn.execute(
                    f"SELECT id FROM nodes WHERE path IN ({placeholders}) OR path = ''",
                    list(changed_paths),
                ).fetchall()
            ]
            if old_ids:
                id_ph = ",".join("?" for _ in old_ids)
                conn.execute(f"DELETE FROM nodes WHERE id IN ({id_ph})", old_ids)
                conn.execute(f"DELETE FROM nodes_fts WHERE node_id IN ({id_ph})", old_ids)

            new_rows = [n for n in nodes if n.get("path", "") in changed_paths or n.get("path", "") == ""]
            conn.executemany(
                "INSERT OR REPLACE INTO nodes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        n["id"],
                        n["kind"],
                        n["name"],
                        n["qualified_name"],
                        n.get("path", ""),
                        n.get("language", ""),
                        int(n.get("start_line", 0)),
                        int(n.get("end_line", 0)),
                        n.get("status", ""),
                        json.dumps(n.get("properties", {}), ensure_ascii=False),
                    )
                    for n in new_rows
                ],
            )
            conn.executemany(
                "INSERT INTO nodes_fts(node_id, kind, name, qualified_name, path, search_text) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        n["id"],
                        n["kind"],
                        normalize_search_text(n["name"]),
                        normalize_search_text(n["qualified_name"]),
                        normalize_search_text(n.get("path", "")),
                        _node_search_text(n),
                    )
                    for n in new_rows
                ],
            )
            conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('snapshot_id', ?)", (snapshot_id,))
        conn.close()
    except sqlite3.Error:
        build_sqlite_index(db_path, snapshot_id, nodes)


def _bulk_insert_nodes(conn: sqlite3.Connection, snapshot_id: str, nodes: list[dict[str, Any]]) -> None:
    with conn:
        conn.executemany(
            "INSERT OR REPLACE INTO nodes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    n["id"],
                    n["kind"],
                    n["name"],
                    n["qualified_name"],
                    n.get("path", ""),
                    n.get("language", ""),
                    int(n.get("start_line", 0)),
                    int(n.get("end_line", 0)),
                    n.get("status", ""),
                    json.dumps(n.get("properties", {}), ensure_ascii=False),
                )
                for n in nodes
            ],
        )
        conn.executemany(
            "INSERT INTO nodes_fts(node_id, kind, name, qualified_name, path, search_text) VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    n["id"],
                    n["kind"],
                    normalize_search_text(n["name"]),
                    normalize_search_text(n["qualified_name"]),
                    normalize_search_text(n.get("path", "")),
                    _node_search_text(n),
                )
                for n in nodes
            ],
        )
        conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('snapshot_id', ?)", (snapshot_id,))


def query_fts_index(
    db_path: Path,
    query: str,
    *,
    limit: int = 30,
    read_only: bool = True,
    fallback_nodes: list[dict[str, Any]] | None = None,
    snapshot_id: str = "",
) -> list[dict[str, Any]]:
    """Query SQLite FTS5 index without mutating disk in read_only mode (uses in-memory fallback on cache miss)."""
    norm_q = normalize_search_text(query)
    terms = [t for t in re.findall(r"[^\W_]+", norm_q) if len(t) >= 2]
    if not terms:
        return []

    conn: sqlite3.Connection | None = None
    close_conn = True
    try:
        if db_path.is_file():
            if read_only:
                uri = f"file:{db_path.resolve()}?mode=ro"
                conn = sqlite3.connect(uri, uri=True)
            else:
                conn = sqlite3.connect(str(db_path))
        elif fallback_nodes is not None:
            # Never write to disk on read-only cache miss!
            conn = build_sqlite_index(None, snapshot_id, fallback_nodes)
        else:
            return []

        fts_expr = " OR ".join(f'"{t.replace(chr(34), "")}"' for t in terms[:24])
        rows = conn.execute(
            """
            SELECT n.id, n.kind, n.name, n.qualified_name, n.path, n.start_line, n.end_line, n.status, bm25(nodes_fts) AS rank
            FROM nodes_fts
            JOIN nodes n ON n.id = nodes_fts.node_id
            WHERE nodes_fts MATCH ?
            ORDER BY rank ASC
            LIMIT ?
            """,
            (fts_expr, limit),
        ).fetchall()
        return [
            {
                "id": r[0],
                "kind": r[1],
                "name": r[2],
                "qualified_name": r[3],
                "path": r[4],
                "start_line": r[5],
                "end_line": r[6],
                "status": r[7],
                "score": round(-float(r[8]), 4),
            }
            for r in rows
        ]
    except sqlite3.Error:
        return []
    finally:
        if conn is not None and close_conn:
            conn.close()
