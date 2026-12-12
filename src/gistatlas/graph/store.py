"""Atomic snapshot storage, canonical ID verification, bounded archive import, and generation-bound paths."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import shutil
import tempfile
from typing import Any, Callable
import zipfile

from gistatlas.constants import (
    MAX_IMPORT_BUNDLE_BYTES,
    MAX_IMPORT_MEMBER_BYTES,
    SCHEMA_VERSION,
    VERSION,
)
from gistatlas.policy import assert_within_root, sha256_bytes, sha256_json

SNAPSHOT_ARTIFACTS = (
    "inventory.jsonl",
    "nodes.jsonl",
    "edges.jsonl",
    "evidence.jsonl",
    "unresolved.jsonl",
)


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> bytes:
    payload = "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows).encode("utf-8")
    path.write_bytes(payload)
    return payload


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def atomic_write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def compute_canonical_snapshot_id(
    artifact_hashes: dict[str, str],
    source_fingerprint: str,
    rules_sha256: str,
    policy_sha256: str,
) -> str:
    """Derive canonical snapshot_id strictly from validated artifact hashes and fingerprints."""
    digest = sha256_json({
        "schema_version": SCHEMA_VERSION,
        "source_fingerprint": source_fingerprint,
        "rules_sha256": rules_sha256,
        "policy_sha256": policy_sha256,
        "artifacts": {k: artifact_hashes[k] for k in sorted(artifact_hashes)},
    })
    return f"snap_{digest[:16]}"


def resolve_current_index_path(repo: Path) -> Path:
    """Return the generation-bound SQLite index path for CURRENT.json (with legacy fallback)."""
    repo_real = repo.resolve()
    atlas_dir = (repo_real / ".gistatlas").resolve()
    assert_within_root(repo_real, atlas_dir)
    cur_path = atlas_dir / "CURRENT.json"
    if cur_path.is_file():
        try:
            pointer = json.loads(cur_path.read_text(encoding="utf-8"))
            idx_rel = pointer.get("index_path")
            if isinstance(idx_rel, str) and idx_rel:
                idx_p = (atlas_dir / idx_rel).resolve()
                assert_within_root(atlas_dir, idx_p)
                return idx_p
            snap_rel = pointer.get("snapshot_dir")
            if isinstance(snap_rel, str) and snap_rel:
                cand = (atlas_dir / snap_rel / "index.sqlite").resolve()
                assert_within_root(atlas_dir, cand)
                if cand.is_file():
                    return cand
        except (OSError, ValueError, PermissionError):
            pass
    return atlas_dir / "index" / "atlas.sqlite"


def _is_complete_snapshot_dir(snap_dir: Path, expected_hashes: dict[str, str]) -> bool:
    """Return True only when snap_dir has intact manifest, all 5 hashed artifacts, index.sqlite, and map/PROJECT_MAP.md."""
    try:
        if not (snap_dir / "manifest.json").is_file():
            return False
        if not (snap_dir / "index.sqlite").is_file():
            return False
        if not (snap_dir / "map" / "PROJECT_MAP.md").is_file():
            return False
        for name, expected in expected_hashes.items():
            p = snap_dir / name
            if not p.is_file() or sha256_bytes(p.read_bytes()) != expected:
                return False
        return True
    except OSError:
        return False


def stage_snapshot(
    atlas_dir: Path,
    *,
    repo_name: str,
    inventory: list[dict[str, Any]],
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    evidence: list[dict[str, Any]],
    unresolved: list[dict[str, Any]],
    coverage: dict[str, Any],
    source_fingerprint: str,
    rules_sha256: str,
    policy_sha256: str,
    git_head: str = "",
    created_at: str = "",
    parser_capabilities_sha256: str = "",
    post_stage_hook: Callable[[Path, str, dict[str, Any]], None] | None = None,
) -> tuple[str, Path, dict[str, Any]]:
    """Write snapshot (+ optional index & map via post_stage_hook) inside a private staging dir, then atomically publish without ever mutating an active snapshot dir."""
    snapshots_root = atlas_dir / "snapshots"
    snapshots_root.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".stage_", dir=str(snapshots_root)))
    try:
        artifact_hashes: dict[str, str] = {}
        for filename, rows in (
            ("inventory.jsonl", inventory),
            ("nodes.jsonl", nodes),
            ("edges.jsonl", edges),
            ("evidence.jsonl", evidence),
            ("unresolved.jsonl", unresolved),
        ):
            raw = write_jsonl(staging / filename, rows)
            artifact_hashes[filename] = sha256_bytes(raw)

        snapshot_id = compute_canonical_snapshot_id(
            artifact_hashes, source_fingerprint, rules_sha256, policy_sha256
        )
        generation_id = sha256_json({
            "source_fingerprint": source_fingerprint,
            "rules_sha256": rules_sha256,
            "policy_sha256": policy_sha256,
            "snapshot_id": snapshot_id,
        })[:24]

        manifest = {
            "schema_version": SCHEMA_VERSION,
            "tool_version": VERSION,
            "snapshot_id": snapshot_id,
            "generation_id": generation_id,
            "repo_name": repo_name,
            "source_fingerprint": source_fingerprint,
            "rules_sha256": rules_sha256,
            "policy_sha256": policy_sha256,
            "parser_capabilities_sha256": parser_capabilities_sha256,
            "git_head": git_head,
            "created_at": created_at,
            "coverage": coverage,
            "artifacts": artifact_hashes,
        }
        atomic_write_json(staging / "manifest.json", manifest)

        final_dir = snapshots_root / snapshot_id
        assert_within_root(snapshots_root, final_dir)

        # If final_dir ALREADY exists and is 100% complete (artifacts + index + map), reuse it without mutating a single byte!
        if final_dir.exists() and _is_complete_snapshot_dir(final_dir, artifact_hashes):
            shutil.rmtree(staging, ignore_errors=True)
            existing_manifest = json.loads((final_dir / "manifest.json").read_text(encoding="utf-8"))
            return snapshot_id, final_dir, existing_manifest

        # Build generation-bound index & map strictly inside staging BEFORE exposing to readers
        if post_stage_hook is not None:
            post_stage_hook(staging, snapshot_id, manifest)

        if not final_dir.exists():
            try:
                os.replace(staging, final_dir)
                return snapshot_id, final_dir, manifest
            except OSError:
                # Another concurrent writer may have created final_dir first; fall through to immutable nonce dir
                pass

        if final_dir.exists() and _is_complete_snapshot_dir(final_dir, artifact_hashes):
            shutil.rmtree(staging, ignore_errors=True)
            existing_manifest = json.loads((final_dir / "manifest.json").read_text(encoding="utf-8"))
            return snapshot_id, final_dir, existing_manifest

        # Never mutate an existing incomplete/live final_dir in place: publish under an immutable generation directory
        nonce_dir = snapshots_root / f"{snapshot_id}__{secrets.token_hex(4)}"
        assert_within_root(snapshots_root, nonce_dir)
        os.replace(staging, nonce_dir)
        return snapshot_id, nonce_dir, manifest
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def load_snapshot(repo: Path, snapshot_id: str | None = None) -> dict[str, Any]:
    """Load current or specified snapshot with repository boundary containment checks."""
    repo_real = repo.resolve()
    atlas_dir = (repo_real / ".gistatlas").resolve()
    assert_within_root(repo_real, atlas_dir)
    snapshots_root = atlas_dir / "snapshots"
    if snapshot_id:
        from gistatlas.security import validate_safe_id
        validate_safe_id(snapshot_id, "snapshot_id")
        snap_dir = (snapshots_root / snapshot_id).resolve()
        assert_within_root(snapshots_root, snap_dir)
        if not snap_dir.is_dir():
            # Fallback to immutable nonce directory for the same snapshot_id if present
            cands = sorted(snapshots_root.glob(f"{snapshot_id}__*"))
            if cands:
                snap_dir = cands[-1].resolve()
                assert_within_root(snapshots_root, snap_dir)
    else:
        cur_path = atlas_dir / "CURRENT.json"
        if not cur_path.is_file():
            raise FileNotFoundError("No CURRENT.json snapshot pointer found. Run `gistatlas scan` first.")
        pointer = json.loads(cur_path.read_text(encoding="utf-8"))
        snap_dir = (atlas_dir / pointer["snapshot_dir"]).resolve()
        assert_within_root(snapshots_root, snap_dir)

    manifest = json.loads((snap_dir / "manifest.json").read_text(encoding="utf-8"))
    if set(manifest["artifacts"]) != set(SNAPSHOT_ARTIFACTS) or any(
            sha256_bytes((snap_dir/n).read_bytes())!=manifest["artifacts"][n] for n in SNAPSHOT_ARTIFACTS):
        raise ValueError("Snapshot data changed. Rebuild with a full scan.")
    if not snapshot_id and (manifest["snapshot_id"]!=pointer["snapshot_id"]
                            or manifest["generation_id"]!=pointer["generation_id"]):
        raise ValueError("Snapshot pointer disagrees with manifest.")
    return {
        "snapshot_dir": snap_dir,
        "manifest": manifest,
        "inventory": read_jsonl(snap_dir / "inventory.jsonl"),
        "nodes": read_jsonl(snap_dir / "nodes.jsonl"),
        "edges": read_jsonl(snap_dir / "edges.jsonl"),
        "evidence": read_jsonl(snap_dir / "evidence.jsonl"),
        "unresolved": read_jsonl(snap_dir / "unresolved.jsonl"),
    }


def export_snapshot_bundle(repo: Path, output_zip: Path, snapshot_id: str | None = None) -> dict[str, Any]:
    """Export ONLY manifest.json and its hashed SNAPSHOT_ARTIFACTS (zero unhashed extra files)."""
    snap = load_snapshot(repo, snapshot_id)
    snap_dir: Path = snap["snapshot_dir"]
    manifest = snap["manifest"]
    output_zip = output_zip.resolve()
    output_zip.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(snap_dir / "manifest.json", arcname="manifest.json")
        for name in SNAPSHOT_ARTIFACTS:
            p = snap_dir / name
            if not p.is_file():
                raise FileNotFoundError(f"Missing snapshot artifact: {name}")
            if sha256_bytes(p.read_bytes()) != manifest["artifacts"].get(name):
                raise ValueError(f"Artifact hash mismatch before export: {name}")
            zf.write(p, arcname=name)

    return {
        "snapshot_id": manifest["snapshot_id"],
        "output_zip": str(output_zip),
        "bundle_sha256": sha256_bytes(output_zip.read_bytes()),
    }


def import_snapshot_bundle(
    repo: Path,
    bundle_zip: Path,
    *,
    max_total_bytes: int = MAX_IMPORT_BUNDLE_BYTES,
    max_member_bytes: int = MAX_IMPORT_MEMBER_BYTES,
) -> dict[str, Any]:
    """Safely import a snapshot bundle as strictly historical with bounded extraction and member uniqueness."""
    repo_real = repo.resolve()
    atlas_dir = (repo_real / ".gistatlas").resolve()
    assert_within_root(repo_real, atlas_dir)
    snapshots_root = atlas_dir / "snapshots"
    snapshots_root.mkdir(parents=True, exist_ok=True)
    allowed_members = {"manifest.json", *SNAPSHOT_ARTIFACTS}

    staging = Path(tempfile.mkdtemp(prefix=".import_", dir=str(snapshots_root)))
    assert_within_root(snapshots_root, staging)
    try:
        with zipfile.ZipFile(bundle_zip, "r") as zf:
            infos = zf.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                raise PermissionError("Rejected archive containing duplicate member names")

            total_uncompressed = 0
            for info in infos:
                name = info.filename
                if name not in allowed_members:
                    raise PermissionError(f"Rejected unexpected or unhashed archive member: {name}")
                if "/" in name or "\\" in name or ".." in name:
                    raise PermissionError(f"Rejected unsafe archive path: {name}")
                if info.file_size > max_member_bytes:
                    raise PermissionError(f"Rejected oversized archive member {name}: {info.file_size} > {max_member_bytes}")
                total_uncompressed += info.file_size
                if total_uncompressed > max_total_bytes:
                    raise PermissionError(f"Rejected oversized archive total: {total_uncompressed} > {max_total_bytes}")

            if set(names) != allowed_members:
                missing = sorted(allowed_members - set(names))
                raise ValueError(f"Incomplete snapshot bundle; missing: {missing}")

            actual_total = 0
            for name in sorted(allowed_members):
                chunks: list[bytes] = []
                member_len = 0
                with zf.open(name, "r") as src:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        member_len += len(chunk)
                        actual_total += len(chunk)
                        if member_len > max_member_bytes or actual_total > max_total_bytes:
                            raise PermissionError(f"Archive extraction exceeded byte limit while reading {name}")
                        chunks.append(chunk)
                (staging / name).write_bytes(b"".join(chunks))

        manifest = json.loads((staging / "manifest.json").read_text(encoding="utf-8"))
        declared_artifacts = manifest.get("artifacts")
        if not isinstance(declared_artifacts, dict):
            raise ValueError("Invalid manifest: missing artifacts map")

        computed_hashes: dict[str, str] = {}
        for name in SNAPSHOT_ARTIFACTS:
            actual_hash = sha256_bytes((staging / name).read_bytes())
            if declared_artifacts.get(name) != actual_hash:
                raise ValueError(f"Integrity check failed for {name}")
            computed_hashes[name] = actual_hash

        canonical_id = compute_canonical_snapshot_id(
            computed_hashes,
            str(manifest.get("source_fingerprint", "")),
            str(manifest.get("rules_sha256", "")),
            str(manifest.get("policy_sha256", "")),
        )
        manifest["snapshot_id"] = canonical_id
        manifest["imported_historical"] = True
        atomic_write_json(staging / "manifest.json", manifest)

        final_dir = (snapshots_root / canonical_id).resolve()
        assert_within_root(snapshots_root, final_dir)
        if final_dir.parent.resolve() != snapshots_root.resolve():
            raise PermissionError("Imported snapshot must be a direct child of snapshots/")

        if final_dir.exists():
            shutil.rmtree(staging, ignore_errors=True)
            already_existed = True
        else:
            os.replace(staging, final_dir)
            already_existed = False

        return {
            "snapshot_id": canonical_id,
            "snapshot_dir": str(final_dir),
            "already_existed": already_existed,
            "promoted_to_current": False,
            "historical_only": True,
        }
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
