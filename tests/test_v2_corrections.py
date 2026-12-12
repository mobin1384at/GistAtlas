"""Targeted regression suite for GistAtlas 2.0.0 Corrective Brief (Sections 2-6)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

import pytest

from gistatlas.cli import main as cli_main
from gistatlas.constants import (
    EXIT_ERROR,
    EXIT_INSUFFICIENT_BUDGET,
    EXIT_OK,
    EXIT_STALE_STATE,
    EXIT_VERIFICATION_FAILED,
)
from gistatlas.devops.release import run_release_check
from gistatlas.graph.model import count_tokens
from gistatlas.graph.store import export_snapshot_bundle, import_snapshot_bundle, resolve_current_index_path
from gistatlas.graph.sync import run_scan_or_sync
from gistatlas.lifecycle.workflow import check_freshness, run_verify
from gistatlas.policy import TrustStore, load_policy
from gistatlas.render.atlas_html import render_atlas_html
from gistatlas.retrieval.context import build_context_pack, compute_impact


def _make_repo(tmp_path: Path, *, failing_test: bool = False, no_tests: bool = False) -> Path:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "locales").mkdir(parents=True)
    (repo / "app" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "locales" / "fa.json").write_text('{"errors.queue_closed": "رزروهای امروز بسته است."}\n', encoding="utf-8")
    (repo / "locales" / "en.json").write_text('{"errors.queue_closed": "Reservations are closed for today."}\n', encoding="utf-8")
    if not no_tests:
        (repo / "tests").mkdir(parents=True)
        expected = 999 if failing_test else 5
        (repo / "tests" / "test_calc.py").write_text(
            f"import unittest\nfrom app.calc import add\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), {expected})\n",
            encoding="utf-8",
        )
    return repo


# --- Section 2: Release blocker — Zero false verification ---

def test_sec2_baseline_never_promotes_and_failing_test_blocks_release(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, failing_test=True)
    ts = TrustStore(tmp_path / "trust.json")
    (repo / ".gistatlas").mkdir(exist_ok=True)
    (repo / ".gistatlas" / "config.toml").write_text('[verify.profiles.dummy]\nargv = ["python3", "-c", "print(1)"]\n', encoding="utf-8")
    pol = load_policy(repo, trust_store=ts)
    ts.approve_config(repo, pol.config_sha256)

    run_scan_or_sync(repo, full=True, trust_store=ts)

    # Approved-config baseline MUST NOT promote VERIFIED!
    code_b, rec_b = run_verify(repo, baseline=True, trust_store=ts)
    assert code_b == EXIT_VERIFICATION_FAILED
    assert rec_b["promoted"] is False
    assert rec_b["passed"] is False
    assert rec_b["verification_kind"] == "baseline"
    assert not (repo / ".gistatlas" / "VERIFIED.json").exists()

    # Real failing test blocks readiness
    code_f, rec_f = run_verify(repo, profile="python-unittest", trust_store=ts)
    assert code_f == EXIT_VERIFICATION_FAILED
    assert rec_f["passed"] is False
    assert rec_f["tests_executed"] == 1
    assert rec_f["tests_failed"] == 1

    rc, rel = run_release_check(repo, trust_store=ts)
    assert rc == EXIT_VERIFICATION_FAILED
    assert rel["ready"] is False


def test_sec2_zero_tests_discovered_never_promotes(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, no_tests=True)
    ts = TrustStore(tmp_path / "trust.json")
    run_scan_or_sync(repo, full=True, trust_store=ts)

    code, rec = run_verify(repo, profile="python-unittest", trust_store=ts)
    assert code == EXIT_VERIFICATION_FAILED
    assert rec["passed"] is False
    assert rec["promoted"] is False
    assert rec["tests_executed"] == 0
    assert rec["reason"] == "zero_tests_discovered"
    assert not (repo / ".gistatlas" / "VERIFIED.json").exists()


def test_sec2_subsequent_required_failure_invalidates_earlier_pass_on_same_generation(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path, failing_test=False)
    ts = TrustStore(tmp_path / "trust.json")
    (repo / ".gistatlas").mkdir(exist_ok=True)
    (repo / ".gistatlas" / "config.toml").write_text(
        f'[verify.profiles.fail_profile]\nargv = ["{sys.executable}", "-c", "import sys; sys.exit(1)"]\n',
        encoding="utf-8",
    )
    pol = load_policy(repo, trust_store=ts)
    ts.approve_config(repo, pol.config_sha256)

    run_scan_or_sync(repo, full=True, trust_store=ts)

    # First: genuine passing test promotes VERIFIED
    code1, rec1 = run_verify(repo, profile="python-unittest", trust_store=ts)
    assert code1 == EXIT_OK and rec1["promoted"] is True and rec1["tests_executed"] == 1
    rc1, rel1 = run_release_check(repo, trust_store=ts)
    assert rc1 == EXIT_OK and rel1["ready"] is True

    # Second: required run FAILS on the exact same generation -> readiness MUST be blocked!
    code2, rec2 = run_verify(repo, profile="fail_profile", trust_store=ts)
    assert code2 == EXIT_VERIFICATION_FAILED and rec2["passed"] is False
    fresh = check_freshness(repo, trust_store=ts)
    assert fresh["verified"] is False
    assert fresh["verification_state"] == "failed"

    rc2, rel2 = run_release_check(repo, trust_store=ts)
    assert rc2 == EXIT_VERIFICATION_FAILED
    assert rel2["ready"] is False
    assert "latest_required_run_failed" in rel2["blockers"]


# --- Section 3: Coherent generation, same-size restored-mtime edit, and stale task suppression ---

def test_sec3_interrupted_update_keeps_current_and_index_coherent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _make_repo(tmp_path)
    s1 = run_scan_or_sync(repo, full=True)
    cur_before = (repo / ".gistatlas" / "CURRENT.json").read_text(encoding="utf-8")
    idx_before = resolve_current_index_path(repo)
    assert idx_before.is_file()

    # Modify source and simulate render_project_map failure mid-update
    (repo / "app" / "calc.py").write_text("def add(a, b):\n    return a + b + 1\n", encoding="utf-8")
    import gistatlas.graph.sync as sync_mod
    monkeypatch.setattr(sync_mod, "render_project_map", lambda *a, **kw: (_ for _ in ()).throw(OSError("simulated map write failure")))

    with pytest.raises(OSError):
        run_scan_or_sync(repo, full=False)

    # CURRENT.json AND its bound index path MUST remain unchanged on s1!
    assert (repo / ".gistatlas" / "CURRENT.json").read_text(encoding="utf-8") == cur_before
    assert resolve_current_index_path(repo) == idx_before
    assert s1["snapshot_id"] in cur_before


def test_sec3_same_size_restored_mtime_edit_detected_by_status_and_warm_sync(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    calc = repo / "app" / "calc.py"
    s1 = run_scan_or_sync(repo, full=True)
    st = calc.stat()

    # Same-size edit ("a + b" -> "a - b") with original mtime restored!
    calc.write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    os.utime(calc, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert calc.stat().st_size == st.st_size
    assert calc.stat().st_mtime_ns == st.st_mtime_ns

    fresh = check_freshness(repo)
    assert fresh["stale"] is True
    assert "source_files_changed" in fresh["reasons"]

    s2_warm = run_scan_or_sync(repo, full=False)
    assert s2_warm["snapshot_id"] != s1["snapshot_id"]
    s2_full = run_scan_or_sync(repo, full=True)
    assert s2_warm["snapshot_id"] == s2_full["snapshot_id"]


def test_sec3_stale_task_impact_suppressed_in_atlas_and_invalid_compare_nonzero(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    run_scan_or_sync(repo, full=True)
    code_i, _ = compute_impact(repo, task_id="old-task", targets=["app/calc.py"])
    assert code_i == EXIT_OK

    # Advance snapshot
    (repo / "app" / "calc.py").write_text("def add(a, b):\n    return a + b + 2\n", encoding="utf-8")
    run_scan_or_sync(repo, full=False)

    out_html = tmp_path / "atlas.html"
    render_atlas_html(repo, out_html, task_id="old-task")
    m = re.search(r'<script[^>]+id="gistatlas-data"[^>]*>([^<]+)</script>', out_html.read_text(encoding="utf-8"))
    assert m is not None
    ds = json.loads(base64.b64decode(m.group(1)).decode("utf-8"))
    assert ds["impact_pack"] is None
    assert ds["impact_stale_notice"] is not None

    # Invalid compare snapshot via CLI MUST exit non-zero!
    rc = cli_main(["render", "--repo", str(repo), "--output", str(tmp_path / "bad.html"), "--compare-snapshot", "snap_does_not_exist"])
    assert rc == EXIT_ERROR


# --- Section 4: Exact emitted CLI token budget enforcement ---

def test_sec4_cli_emitted_budget_strictly_honored_for_80_120_300_800(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _make_repo(tmp_path)
    run_scan_or_sync(repo, full=True)

    # 80 and 120 are too small for minimum safe envelope -> MUST return EXIT_INSUFFICIENT_BUDGET
    for tiny in (80, 120):
        rc = cli_main(["context", "--repo", str(repo), "--task-id", f"t-{tiny}", "--request", "update add in calc", "--budget", str(tiny)])
        out = capsys.readouterr().out.strip()
        assert rc == EXIT_INSUFFICIENT_BUDGET
        assert "insufficient_budget" in out
        assert count_tokens(out) <= tiny

    # 300 and 800: either fits strictly <= cap with EXIT_OK, or returns EXIT_INSUFFICIENT_BUDGET
    for cap in (300, 800):
        rc = cli_main(["context", "--repo", str(repo), "--task-id", f"t-{cap}", "--request", "update add in calc", "--budget", str(cap)])
        out = capsys.readouterr().out.strip()
        assert rc == EXIT_OK
        assert count_tokens(out) <= cap
        md = (repo / ".gistatlas" / "changes" / f"t-{cap}" / "context.md").read_text(encoding="utf-8")
        assert count_tokens(md) <= cap


# --- Section 6: Duplicate archive member rejection ---

def test_sec6_import_rejects_duplicate_members(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    run_scan_or_sync(repo, full=True)
    bundle = tmp_path / "orig.zip"
    export_snapshot_bundle(repo, bundle)

    dup_zip = tmp_path / "dup.zip"
    with zipfile.ZipFile(bundle, "r") as zin, zipfile.ZipFile(dup_zip, "w") as zout:
        for name in zin.namelist():
            data = zin.read(name)
            zout.writestr(name, data)
            if name == "manifest.json":
                zout.writestr(name, data)
    with pytest.raises(PermissionError):
        import_snapshot_bundle(repo, dup_zip)
