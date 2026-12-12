"""Fast incremental repository scan/sync with generation-bound atomic publication and CAS concurrency protection."""

from __future__ import annotations

from datetime import datetime, timezone
from gistatlas.locking import exclusive_file_lock
import importlib.metadata as md
import json
import os
from pathlib import Path
import shutil
import tempfile
import time
from typing import Any

from gistatlas.constants import VERSION
from gistatlas.graph.model import FileParseResult
from gistatlas.graph.resolver import resolve_graph
from gistatlas.graph.store import (
    atomic_write_json,
    read_jsonl,
    resolve_current_index_path,
    stage_snapshot,
)
from gistatlas.index.sqlite_index import build_sqlite_index, update_sqlite_index_delta
from gistatlas.inventory import scan_inventory
from gistatlas.parsers.registry import parse_entry
from gistatlas.policy import (
    TrustStore,
    assert_within_root,
    compute_rules_fingerprint,
    load_policy,
    redact_value,
    safe_git_run,
    sha256_json,
)
from gistatlas.render.markdown import render_project_map


def _get_git_head(repo: Path) -> str:
    if not (repo / ".git").exists():
        return ""
    res = safe_git_run(repo, ["rev-parse", "HEAD"])
    return res.stdout.strip() if res.returncode == 0 else ""


def compute_parser_capabilities_fingerprint() -> str:
    """Fingerprint active parser packages and tool version so parser upgrades/downgrades invalidate stale caches."""
    caps: dict[str, str] = {"gistatlas_version": VERSION}
    for mod in ("tree-sitter", "tree-sitter-python", "tree-sitter-javascript", "tree-sitter-typescript", "tree-sitter-php"):
        try:
            caps[mod] = md.version(mod)
        except Exception:
            caps[mod] = "absent"
    return sha256_json(caps)[:24]


def _load_parse_cache(cache_path: Path, expected_parser_caps: str) -> dict[str, Any]:
    if not cache_path.is_file():
        return {"stat": {}, "results": {}, "parser_capabilities_sha256": expected_parser_caps}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        if (
            isinstance(data, dict)
            and isinstance(data.get("results"), dict)
            and data.get("parser_capabilities_sha256") == expected_parser_caps
        ):
            return data
    except (OSError, ValueError):
        pass
    return {"stat": {}, "results": {}, "parser_capabilities_sha256": expected_parser_caps}


def _save_parse_cache(cache_path: Path, cache_data: dict[str, Any]) -> None:
    atomic_write_json(cache_path, redact_value(cache_data))


def _dict_to_parse_result(d: dict[str, Any]) -> FileParseResult:
    return FileParseResult(
        path=d["path"],
        language=d["language"],
        sha256=d["sha256"],
        status=d["status"],
        nodes=d.get("nodes", []),
        edges=d.get("edges", []),
        evidence=d.get("evidence", []),
        pending_edges=d.get("pending_edges", []),
        unresolved=d.get("unresolved", []),
        imports=d.get("imports", {}),
        exports=d.get("exports", {}),
        constants=d.get("constants", {}),
        error_message=d.get("error_message", ""),
    )


def _read_published_pointer(atlas_dir: Path) -> dict[str, Any] | None:
    cur_path = atlas_dir / "CURRENT.json"
    if not cur_path.is_file():
        return None
    try:
        data = json.loads(cur_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _compute_published_index_delta(
    atlas_dir: Path,
    published_ptr: dict[str, Any] | None,
    entries: list[Any],
    *,
    rules_sha: str,
    policy_sha: str,
    parser_caps: str,
) -> tuple[bool, set[str]]:
    """Compute changed paths strictly against the PUBLISHED CURRENT.json inventory (NEVER parse_cache.json!).

    Returns (can_use_delta, delta_paths). If anything about the published generation mismatches
    (missing/corrupt pointer, missing inventory, rules/policy/parser change), returns (False, set()).
    """
    if not published_ptr:
        return False, set()
    if (
        published_ptr.get("rules_sha256") != rules_sha
        or published_ptr.get("policy_sha256") != policy_sha
        or published_ptr.get("parser_capabilities_sha256") != parser_caps
    ):
        return False, set()
    snap_rel = published_ptr.get("snapshot_dir")
    if not isinstance(snap_rel, str) or not snap_rel:
        return False, set()
    try:
        snap_dir = (atlas_dir / snap_rel).resolve()
        assert_within_root(atlas_dir, snap_dir)
        inv_path = snap_dir / "inventory.jsonl"
        if not inv_path.is_file():
            return False, set()
        prev_inv = read_jsonl(inv_path)
    except Exception:
        return False, set()

    prev_map = {row["path"]: row.get("sha256") for row in prev_inv if isinstance(row, dict) and "path" in row}
    curr_map = {e.path: e.sha256 for e in entries}
    delta: set[str] = set()
    for p, sha in curr_map.items():
        if prev_map.get(p) != sha:
            delta.add(p)
    for p in prev_map:
        if p not in curr_map:
            delta.add(p)
    return True, delta


def _stage_generation_index(
    prev_db: Path,
    target_db: Path,
    snapshot_id: str,
    nodes: list[dict[str, Any]],
    index_delta_paths: set[str],
    can_use_delta: bool,
    full: bool,
) -> None:
    """Build or delta-update a generation-bound SQLite index inside staging without ever mutating any published index."""
    target_db.parent.mkdir(parents=True, exist_ok=True)
    if not full and can_use_delta and prev_db.is_file() and len(index_delta_paths) <= 150:
        if not index_delta_paths:
            # Zero file changes relative to published generation: copy verified published index & update metadata
            fd, tmp_name = tempfile.mkstemp(prefix=".idx_copy_", suffix=".sqlite", dir=str(target_db.parent))
            os.close(fd)
            tmp_path = Path(tmp_name)
            try:
                shutil.copy2(prev_db, tmp_path)
                update_sqlite_index_delta(tmp_path, snapshot_id, set(), nodes)
                os.replace(tmp_path, target_db)
                return
            except Exception:
                tmp_path.unlink(missing_ok=True)
        else:
            fd, tmp_name = tempfile.mkstemp(prefix=".idx_delta_", suffix=".sqlite", dir=str(target_db.parent))
            os.close(fd)
            tmp_path = Path(tmp_name)
            try:
                shutil.copy2(prev_db, tmp_path)
                update_sqlite_index_delta(tmp_path, snapshot_id, index_delta_paths, nodes)
                os.replace(tmp_path, target_db)
                return
            except Exception:
                tmp_path.unlink(missing_ok=True)
    build_sqlite_index(target_db, snapshot_id, nodes)


def _publish_top_level_map(staged_map_dir: Path, atlas_dir: Path) -> None:
    """Copy validated generation-bound PROJECT_MAP.md and modules/ into .gistatlas/ after CURRENT.json commit."""
    staged_pm = staged_map_dir / "PROJECT_MAP.md"
    if staged_pm.is_file():
        tmp_pm = atlas_dir / f".tmp_PROJECT_MAP.{os.getpid()}.md"
        shutil.copy2(staged_pm, tmp_pm)
        os.replace(tmp_pm, atlas_dir / "PROJECT_MAP.md")
    staged_mods = staged_map_dir / "modules"
    if staged_mods.is_dir():
        dst_mods = atlas_dir / "modules"
        tmp_mods = Path(tempfile.mkdtemp(prefix=".tmp_modules_", dir=str(atlas_dir)))
        try:
            for f in staged_mods.glob("*.md"):
                shutil.copy2(f, tmp_mods / f.name)
            if dst_mods.exists():
                shutil.rmtree(dst_mods, ignore_errors=True)
            os.replace(tmp_mods, dst_mods)
        except Exception:
            shutil.rmtree(tmp_mods, ignore_errors=True)
            raise


def run_scan_or_sync(
    repo: Path,
    *,
    full: bool = False,
    trust_store: TrustStore | None = None,
) -> dict[str, Any]:
    """Scan or incrementally sync a repository with generation-bound atomic publication and CAS concurrency protection."""
    started = time.perf_counter()
    repo_real = repo.resolve()
    atlas_dir = (repo_real / ".gistatlas").resolve()
    assert_within_root(repo_real, atlas_dir)
    atlas_dir.mkdir(parents=True, exist_ok=True)
    cache_path = atlas_dir / "cache" / "parse_cache.json"

    published_at_start = _read_published_pointer(atlas_dir)
    start_seq = int((published_at_start or {}).get("publish_seq") or 0)
    prev_db = resolve_current_index_path(repo_real)

    ts = trust_store or TrustStore()
    policy = load_policy(repo_real, trust_store=ts)
    policy_sha = policy.policy_fingerprint()
    rules_sha, rules = compute_rules_fingerprint(repo_real)
    rules_approved = bool(rules) and ts.is_rules_approved(repo_real, rules_sha)
    parser_caps = compute_parser_capabilities_fingerprint()

    cache = (
        {"stat": {}, "results": {}, "parser_capabilities_sha256": parser_caps}
        if full
        else _load_parse_cache(cache_path, parser_caps)
    )
    stat_cache = {} if full else cache.get("stat", {})
    cached_results = {} if full else cache.get("results", {})

    # Single-pass inventory with content SHA-256 verification
    entries, source_fingerprint, excluded = scan_inventory(
        repo_real, policy, stat_cache=stat_cache, verify_content=True
    )

    # Compute index delta strictly relative to PUBLISHED CURRENT.json (never parse_cache.json!)
    can_use_delta, index_delta_paths = _compute_published_index_delta(
        atlas_dir,
        published_at_start,
        entries,
        rules_sha=rules_sha,
        policy_sha=policy_sha,
        parser_caps=parser_caps,
    )

    # Parse only changed/new files; reuse redacted cached parse results for unchanged files
    parse_results: list[FileParseResult] = []
    new_stat_cache: dict[str, dict[str, Any]] = {}
    new_results_cache: dict[str, dict[str, Any]] = {}
    reparsed_count = 0
    reused_count = 0
    slow_parsed_files: list[str] = []

    for entry in entries:
        new_stat_cache[entry.path] = {
            "size": entry.size,
            "mtime_ns": entry.mtime_ns,
            "sha256": entry.sha256,
            "is_binary": False,
        }
        cached_item = cached_results.get(entry.path)
        if not full and cached_item and cached_item.get("sha256") == entry.sha256:
            pr = _dict_to_parse_result(cached_item)
            parse_results.append(pr)
            new_results_cache[entry.path] = cached_item
            reused_count += 1
        else:
            t0 = time.perf_counter()
            pr = parse_entry(repo_real, entry)
            elapsed_parse = time.perf_counter() - t0
            if elapsed_parse > policy.slow_parse_threshold_s:
                slow_parsed_files.append(entry.path)
            pr_dict = redact_value(pr.to_dict())
            parse_results.append(_dict_to_parse_result(pr_dict))
            new_results_cache[entry.path] = pr_dict
            reparsed_count += 1

    resolved = resolve_graph(
        repo_name=repo_real.name,
        entries=entries,
        parse_results=parse_results,
        policy=policy,
        rules=rules,
        rules_approved=rules_approved,
    )
    if slow_parsed_files:
        resolved["coverage"].setdefault("limits_hit", []).append("slow_parsed_files")
        resolved["coverage"]["slow_parsed_files"] = slow_parsed_files

    git_head = _get_git_head(repo_real)
    created_at = datetime.now(timezone.utc).isoformat()

    def _build_derived_in_staging(staging_dir: Path, snap_id: str, manifest_obj: dict[str, Any]) -> None:
        # Build generation-bound SQLite FTS5 index & map INSIDE staging BEFORE atomic directory publish
        _stage_generation_index(
            prev_db,
            staging_dir / "index.sqlite",
            snap_id,
            resolved["nodes"],
            index_delta_paths,
            can_use_delta,
            full,
        )
        gen_map_dir = staging_dir / "map"
        gen_map_dir.mkdir(parents=True, exist_ok=True)
        render_project_map(gen_map_dir, manifest_obj, resolved["nodes"], resolved["edges"])

    # Stage 1–3 atomically inside .stage_* -> immutable snapshots/<id> (or <id>__<nonce>)
    snapshot_id, snap_dir, manifest = stage_snapshot(
        atlas_dir,
        repo_name=repo_real.name,
        inventory=[e.to_dict() for e in entries],
        nodes=resolved["nodes"],
        edges=resolved["edges"],
        evidence=resolved["evidence"],
        unresolved=resolved["unresolved"],
        coverage=resolved["coverage"],
        source_fingerprint=source_fingerprint,
        rules_sha256=rules_sha,
        policy_sha256=policy_sha,
        git_head=git_head,
        created_at=created_at,
        parser_capabilities_sha256=parser_caps,
        post_stage_hook=_build_derived_in_staging,
    )

    rel_snap_dir = snap_dir.relative_to(atlas_dir).as_posix()

    # Stage 4: Compare-and-swap publish with monotonic publish_seq ledger so an older overlapping sync NEVER overwrites a newer CURRENT.json
    from gistatlas.graph.store import atomic_write_json as _store_atomic_write_json

    lock_path = atlas_dir / ".sync.lock"
    ledger_path = atlas_dir / ".publish_ledger.json"
    superseded = False
    published_seq = start_seq
    pointer: dict[str, Any] | None = None

    def _read_ledger() -> dict[str, Any]:
        if not ledger_path.is_file():
            return {}
        try:
            obj = json.loads(ledger_path.read_text(encoding="utf-8"))
            return obj if isinstance(obj, dict) else {}
        except (OSError, ValueError):
            return {}

    # Phase 4: Single atomic generation commit under writer lock (NEVER release lock before CURRENT.json publish)
    with exclusive_file_lock(lock_path):
        if True:
            live_ptr = _read_published_pointer(atlas_dir)
            ledger = _read_ledger()
            live_seq = max(int((live_ptr or {}).get("publish_seq") or 0), int(ledger.get("publish_seq") or 0))
            if live_ptr and live_seq > start_seq and live_ptr.get("snapshot_id") != snapshot_id:
                _, live_src_fp, _ = scan_inventory(repo_real, policy, stat_cache={}, verify_content=True)
                live_rules_now, _ = compute_rules_fingerprint(repo_real)
                live_policy_now = load_policy(repo_real).policy_fingerprint()
                if (
                    live_src_fp != source_fingerprint
                    or live_rules_now != rules_sha
                    or live_policy_now != policy_sha
                ):
                    superseded = True
                    published_seq = live_seq
            if not superseded:
                published_seq = max(live_seq, start_seq) + 1
                pointer = {
                    "schema_version": manifest["schema_version"],
                    "snapshot_id": snapshot_id,
                    "generation_id": manifest["generation_id"],
                    "publish_seq": published_seq,
                    "snapshot_dir": rel_snap_dir,
                    "index_path": f"{rel_snap_dir}/index.sqlite",
                    "map_path": f"{rel_snap_dir}/map/PROJECT_MAP.md",
                    "source_fingerprint": source_fingerprint,
                    "rules_sha256": rules_sha,
                    "policy_sha256": policy_sha,
                    "parser_capabilities_sha256": parser_caps,
                    "git_head": git_head,
                    "updated_at": created_at,
                }
                # Single durable commit point: CURRENT.json published ONCE under exclusive lock
                atomic_write_json(atlas_dir / "CURRENT.json", pointer)
                # Derived state mirrors updated only after durable CURRENT.json commit
                _store_atomic_write_json(ledger_path, {"publish_seq": published_seq, "pointer": pointer})
                _save_parse_cache(
                    cache_path,
                    {
                        "parser_capabilities_sha256": parser_caps,
                        "snapshot_id": snapshot_id,
                        "stat": new_stat_cache,
                        "results": new_results_cache,
                    },
                )
                _publish_top_level_map(snap_dir / "map", atlas_dir)


    duration_ms = round((time.perf_counter() - started) * 1000, 2)
    return {
        "snapshot_id": snapshot_id,
        "generation_id": manifest["generation_id"],
        "publish_seq": published_seq,
        "published": not superseded,
        "superseded_by_newer_sync": superseded,
        "source_fingerprint": source_fingerprint,
        "rules_sha256": rules_sha,
        "policy_sha256": policy_sha,
        "parser_capabilities_sha256": parser_caps,
        "eligible_files": len(entries),
        "excluded_files": len(excluded),
        "reparsed_count": reparsed_count,
        "reused_count": reused_count,
        "duration_ms": duration_ms,
        "coverage": resolved["coverage"],
    }
