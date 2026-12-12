"""Release readiness gate reading the single authoritative evaluated decision from check_freshness."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from gistatlas.constants import EXIT_OK, EXIT_VERIFICATION_FAILED
from gistatlas.lifecycle.workflow import check_freshness
from gistatlas.policy import TrustStore


def run_release_check(
    repo: Path,
    trust_store: TrustStore | None = None,
    *,
    task_id: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Enforce exact generation, HEAD, pinned durable scope, live plan hash, profile, canonical required tests, and real passing execution."""
    repo_real = repo.resolve()
    ts = trust_store or TrustStore()
    fresh = check_freshness(repo_real, trust_store=ts, task_id=task_id)

    blockers: list[str] = list(fresh.get("reasons") or [])
    if not fresh["initialized"] and "no_snapshot_initialized" not in blockers:
        blockers.insert(0, "no_snapshot_initialized")
    active_rec = fresh.get("active_receipt")
    if not fresh["verified"] and active_rec is None and not blockers:
        blockers.append("missing_verified_receipt")
    blockers = list(dict.fromkeys(blockers))

    ready = bool(fresh.get("ready")) and bool(fresh["verified"]) and len(blockers) == 0
    return (EXIT_OK if ready else EXIT_VERIFICATION_FAILED), {
        "ready": ready,
        "active_scope": fresh.get("active_scope"),
        "active_task_id": fresh.get("active_task_id", ""),
        "scope_candidates": fresh.get("scope_candidates", []),
        "verification_state": fresh["verification_state"],
        "current_snapshot_id": fresh.get("current_snapshot_id"),
        "verified_snapshot_id": fresh.get("verified_snapshot_id"),
        "current_generation_id": fresh.get("current_generation_id"),
        "verified_generation_id": fresh.get("verified_generation_id"),
        "tests_discovered": active_rec.get("tests_discovered") if active_rec else None,
        "tests_executed": active_rec.get("tests_executed") if active_rec else None,
        "tests_passed": active_rec.get("tests_passed") if active_rec else None,
        "tests_skipped": active_rec.get("tests_skipped") if active_rec else None,
        "required_tests_satisfied": active_rec.get("required_tests_satisfied") if active_rec else None,
        "required_test_results": active_rec.get("required_test_results", []) if active_rec else [],
        "blockers": blockers,
    }
