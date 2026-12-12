"""Regression & acceptance tests for GistAtlas v3.0.0 follow-up audit requirements."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zipfile

import tiktoken

from gistatlas.constants import EXIT_INSUFFICIENT_BUDGET, EXIT_OK, EXIT_VERIFICATION_FAILED
from gistatlas.devops.release import run_release_check
from gistatlas.graph.store import export_snapshot_bundle
from gistatlas.graph.sync import run_scan_or_sync
from gistatlas.lifecycle.workflow import _safe_runner_env, check_freshness, run_verify, save_change_plan
from gistatlas.policy import TrustStore, sha256_bytes
from gistatlas.render.atlas_html import render_atlas_html

ENC = tiktoken.get_encoding("o200k_base")


def _mk_repo(tmp_path: Path, name: str = "repo") -> Path:
    r = tmp_path / name
    (r / "app").mkdir(parents=True)
    (r / "tests").mkdir(parents=True)
    (r / "app" / "__init__.py").write_text("", encoding="utf-8")
    (r / "app" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (r / "tests" / "test_calc.py").write_text(
        "import unittest\nfrom app.calc import add\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_add(self):\n"
        "        self.assertEqual(add(2, 3), 5)\n",
        encoding="utf-8",
    )
    return r


def test_v3_all_skipped_never_verifies(tmp_path: Path) -> None:
    r = _mk_repo(tmp_path, "skip_repo")
    (r / "tests" / "test_calc.py").write_text(
        "import unittest\n\n"
        "class TestSkip(unittest.TestCase):\n"
        "    @unittest.skip('intentionally skipped')\n"
        "    def test_only_skip(self):\n"
        "        self.assertTrue(True)\n",
        encoding="utf-8",
    )
    run_scan_or_sync(r, full=True)
    code, rec = run_verify(r, profile="python-unittest")
    assert code == EXIT_VERIFICATION_FAILED
    assert rec["passed"] is False
    assert rec["promoted"] is False
    assert rec["reason"] == "all_tests_skipped"
    assert rec["tests_skipped"] == 1
    assert rec["tests_passed"] == 0
    rc, rel = run_release_check(r)
    assert rc == EXIT_VERIFICATION_FAILED
    assert rel["ready"] is False


def test_v3_zero_tests_rc5_reports_zero_tests_discovered(tmp_path: Path) -> None:
    r = _mk_repo(tmp_path, "zero_repo")
    (r / "tests" / "test_calc.py").unlink()
    run_scan_or_sync(r, full=True)
    # Test both python-unittest and pytest (pytest exits with rc=5 on 0 tests)
    for prof in ("python-unittest", "pytest"):
        code, rec = run_verify(r, profile=prof)
        assert code == EXIT_VERIFICATION_FAILED
        assert rec["reason"] == "zero_tests_discovered"
        assert rec["promoted"] is False


def test_v3_plan_change_invalidates_release_check(tmp_path: Path) -> None:
    r = _mk_repo(tmp_path, "plan_repo")
    run_scan_or_sync(r, full=True)
    save_change_plan(r, "t1", "update calc", ["app/calc.py"], ["tests/test_calc.py"])
    code, rec = run_verify(r, task_id="t1", profile="python-unittest")
    assert code == EXIT_OK and rec["promoted"] is True
    rc1, rel1 = run_release_check(r)
    assert rc1 == EXIT_OK and rel1["ready"] is True

    # Re-save plan with changed scope/tests -> MUST invalidate release-check!
    save_change_plan(r, "t1", "expanded scope", ["app/calc.py", "app/extra.py"], ["tests/test_calc.py"])
    rc2, rel2 = run_release_check(r)
    assert rc2 == EXIT_VERIFICATION_FAILED
    assert rel2["ready"] is False
    assert "verified_plan_changed" in rel2["blockers"]


def test_v3_config_edit_invalidates_release_check(tmp_path: Path) -> None:
    r = _mk_repo(tmp_path, "cfg_repo")
    ts = TrustStore(tmp_path / "trust.json")
    (r / ".gistatlas").mkdir(exist_ok=True)
    cfg = r / ".gistatlas" / "config.toml"
    cfg.write_text(
        f'[verify.profiles.custom]\nargv = ["{sys.executable}", "-m", "unittest", "discover", "-s", "tests", "-p", "test*.py", "-v"]\n',
        encoding="utf-8",
    )
    ts.approve_config(r, sha256_bytes(cfg.read_bytes()))
    run_scan_or_sync(r, full=True, trust_store=ts)
    code, rec = run_verify(r, profile="custom", trust_store=ts)
    assert code == EXIT_OK and rec["promoted"] is True
    rc1, rel1 = run_release_check(r, trust_store=ts)
    assert rc1 == EXIT_OK and rel1["ready"] is True

    # Edit config file after verification -> MUST invalidate release-check!
    cfg.write_text('[verify.profiles.custom]\nargv = ["echo", "tampered"]\n', encoding="utf-8")
    rc2, rel2 = run_release_check(r, trust_store=ts)
    assert rc2 == EXIT_VERIFICATION_FAILED
    assert rel2["ready"] is False


def test_v3_head_change_same_tree_invalidates_release_check(tmp_path: Path) -> None:
    r = _mk_repo(tmp_path, "git_repo")
    subprocess.run(["git", "init"], cwd=str(r), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(r), check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(r), check=True)
    subprocess.run(["git", "add", "."], cwd=str(r), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(r), check=True, capture_output=True)

    run_scan_or_sync(r, full=True)
    code, rec = run_verify(r, profile="python-unittest")
    assert code == EXIT_OK and rec["promoted"] is True
    rc1, rel1 = run_release_check(r)
    assert rc1 == EXIT_OK and rel1["ready"] is True

    # Empty commit changes HEAD with identical file tree -> MUST invalidate release-check!
    subprocess.run(["git", "commit", "--allow-empty", "-m", "bump head"], cwd=str(r), check=True, capture_output=True)
    rc2, rel2 = run_release_check(r)
    assert rc2 == EXIT_VERIFICATION_FAILED
    assert rel2["ready"] is False
    assert "verified_head_mismatch" in rel2["blockers"]
    fresh = check_freshness(r)
    assert fresh["verified"] is False


def test_v3_runner_env_is_strict_allowlist(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("ARBITRARY_CUSTOM_VAR", "must_not_leak")
    monkeypatch.setenv("MY_API_KEY", "secret123")
    env = _safe_runner_env(tmp_path)
    assert "ARBITRARY_CUSTOM_VAR" not in env
    assert "MY_API_KEY" not in env
    assert env["PYTHONPATH"] == str(tmp_path)
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"


def test_v3_legacy_canary_redacted_everywhere(tmp_path: Path) -> None:
    r = _mk_repo(tmp_path, "canary_repo")
    canary = "GISTATLAS_SECRET_CANARY_NORMAL_CONTROL_7283"
    (r / "app" / "calc.py").write_text(
        f"def boom():\n    raise RuntimeError({canary!r})\n",
        encoding="utf-8",
    )
    run_scan_or_sync(r, full=True)
    cur = json.loads((r / ".gistatlas" / "CURRENT.json").read_text(encoding="utf-8"))
    snap_dir = r / ".gistatlas" / cur["snapshot_dir"]
    canonical = "\n".join(p.read_text(encoding="utf-8") for p in sorted(snap_dir.glob("*.json*")))
    assert canary not in canonical

    html_out = tmp_path / "atlas.html"
    render_atlas_html(r, html_out)
    m = re.search(r'<script[^>]+id="gistatlas-data"[^>]*>([^<]+)</script>', html_out.read_text(encoding="utf-8"))
    assert m is not None
    payload = base64.b64decode(m.group(1)).decode("utf-8")
    assert canary not in payload

    bundle = tmp_path / "snap.zip"
    export_snapshot_bundle(r, bundle)
    with zipfile.ZipFile(bundle) as zf:
        portable = "\n".join(zf.read(n).decode("utf-8") for n in zf.namelist())
    assert canary not in portable


def test_v3_all_five_surfaces_respect_budget(tmp_path: Path) -> None:
    r = _mk_repo(tmp_path, "budget_repo")
    run_scan_or_sync(r, full=True)

    # Budget 1 -> stdout MUST be <= 1 token (out-of-band stderr)
    p1 = subprocess.run(
        ["gistatlas", "context", "--repo", str(r), "--request", "Fix add function", "--budget", "1"],
        capture_output=True, text=True,
    )
    assert p1.returncode == EXIT_INSUFFICIENT_BUDGET
    assert len(ENC.encode(p1.stdout)) <= 1

    # Budget 300 -> CLI json, CLI text, persisted context.json, persisted context.md ALL <= 300!
    for fmt in ("json", "text"):
        p300 = subprocess.run(
            ["gistatlas", "context", "--repo", str(r), "--task-id", f"t_{fmt}", "--request", "Fix add function in calc.py", "--budget", "300", "--format", fmt],
            capture_output=True, text=True,
        )
        assert p300.returncode == EXIT_OK
        assert len(ENC.encode(p300.stdout)) <= 300
        cdir = r / ".gistatlas" / "changes" / f"t_{fmt}"
        assert len(ENC.encode((cdir / "context.json").read_text(encoding="utf-8"))) <= 300
        assert len(ENC.encode((cdir / "context.md").read_text(encoding="utf-8"))) <= 300


def test_v3_branch_specific_vs_association_tests(tmp_path: Path) -> None:
    r = tmp_path / "branch_repo"
    (r / "app").mkdir(parents=True)
    (r / "locales").mkdir(parents=True)
    (r / "tests").mkdir(parents=True)
    (r / "app" / "__init__.py").write_text("", encoding="utf-8")
    (r / "app" / "booking.py").write_text(
        'class QueueClosed(Exception):\n    pass\n\ndef reserve(is_open):\n    if not is_open:\n        raise QueueClosed("queue closed")\n    return "ok"\n',
        encoding="utf-8",
    )
    (r / "app" / "responses.py").write_text(
        'from app.booking import QueueClosed, reserve\n\n'
        'def handle_reservation(is_open):\n'
        '    try:\n'
        '        return {"status": 200, "msg": reserve(is_open)}\n'
        '    except QueueClosed:\n'
        '        key = "errors.queue_closed"\n'
        '        return {"status": 409, "code": key}\n',
        encoding="utf-8",
    )
    (r / "locales" / "en.json").write_text('{"errors.queue_closed":"Reservations are closed for today."}\n', encoding="utf-8")
    (r / "locales" / "fa.json").write_text('{"errors.queue_closed":"رزروهای امروز بسته است."}\n', encoding="utf-8")
    (r / "tests" / "test_booking.py").write_text(
        'import unittest\nfrom app.responses import handle_reservation\n\n'
        'class TestBooking(unittest.TestCase):\n'
        '    def test_open(self):\n'
        '        self.assertEqual(handle_reservation(True)["status"], 200)\n'
        '    def test_closed_409(self):\n'
        '        self.assertEqual(handle_reservation(False)["status"], 409)\n',
        encoding="utf-8",
    )
    run_scan_or_sync(r, full=True)
    html_out = tmp_path / "branch_atlas.html"
    render_atlas_html(r, html_out)
    m = re.search(r'<script[^>]+id="gistatlas-data"[^>]*>([^<]+)</script>', html_out.read_text(encoding="utf-8"))
    assert m is not None
    model = json.loads(base64.b64decode(m.group(1)).decode("utf-8"))
    qe = [e for e in model["error_catalog"] if e["name"] == "QueueClosed"][0]
    b_names = [t["name"] for t in qe["branch_specific_tests"]]
    a_names = [t["name"] for t in qe["association_tests"]]
    assert "test_closed_409" in b_names
    assert "test_open" not in b_names
    assert "test_open" in a_names


def test_v3_delta_required_test_skipped_or_missing_fails_closed(tmp_path: Path):
    """If a required planned test is skipped or missing while an unrelated test passes, verify and release-check fail closed."""
    repo = tmp_path / "req_scope_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_unrelated.py").write_text(
        "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(1, 1)\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_required.py").write_text(
        "import unittest\nclass R(unittest.TestCase):\n    @unittest.skip('skipped on purpose')\n    def test_req(self):\n        self.assertEqual(2, 2)\n",
        encoding="utf-8",
    )
    run_scan_or_sync(repo, full=True)
    save_change_plan(repo, "t-skip", "Update add", ["src/app.py"], ["tests/test_required.py"])
    rc, rec = run_verify(repo, task_id="t-skip", profile="python-unittest")
    assert rc != 0
    assert rec["promoted"] is False
    assert rec["required_tests_satisfied"] is False
    assert any("required_test_skipped:tests/test_required.py" in b for b in rec["required_test_blockers"])
    r_rc, r_out = run_release_check(repo)
    assert r_rc != 0
    assert r_out["ready"] is False

    # Case 2: required test missing while unrelated test passes
    save_change_plan(repo, "t-miss", "Update add", ["src/app.py"], ["tests/test_missing.py"])
    rc2, rec2 = run_verify(repo, task_id="t-miss", profile="python-unittest")
    assert rc2 != 0
    assert rec2["promoted"] is False
    assert rec2["required_tests_satisfied"] is False
    assert any("required_test_missing:tests/test_missing.py" in b for b in rec2["required_test_blockers"])

    # Case 3: unskip required test -> passes and promotes
    (repo / "tests" / "test_required.py").write_text(
        "import unittest\nclass R(unittest.TestCase):\n    def test_req(self):\n        self.assertEqual(2, 2)\n",
        encoding="utf-8",
    )
    run_scan_or_sync(repo, full=False)
    save_change_plan(repo, "t-pass", "Update add", ["src/app.py"], ["tests/test_required.py"])
    rc3, rec3 = run_verify(repo, task_id="t-pass", profile="python-unittest")
    assert rc3 == 0
    assert rec3["promoted"] is True
    assert rec3["required_tests_satisfied"] is True
    r_rc3, r_out3 = run_release_check(repo, task_id="t-pass")
    assert r_rc3 == 0
    assert r_out3["ready"] is True


def test_v3_delta_stale_and_mcp_tiny_budgets_strictly_capped(tmp_path: Path):
    """CLI stale/uninitialized context --budget 1 preserves exit 3 with stdout <= 1 token; MCP budget=1,2 <= budget."""
    import subprocess, sys
    from gistatlas.graph.model import count_tokens
    from gistatlas.mcp.server import handle_rpc_message

    repo = tmp_path / "stale_budget_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")

    # Uninitialized repo -> exit 3, stdout <= 1 token
    for fmt in ("json", "text"):
        p_cli = subprocess.run(
            [sys.executable, "-m", "gistatlas", "context", "--repo", str(repo), "--request", "f", "--budget", "1", "--format", fmt],
            capture_output=True, text=True, check=False,
        )
        assert p_cli.returncode == 3
        assert count_tokens(p_cli.stdout) <= 1, f"fmt={fmt} stdout tokens={count_tokens(p_cli.stdout)}"

    # Scan then make stale -> exit 3, stdout <= 1 token
    run_scan_or_sync(repo, full=True)
    (repo / "src" / "a.py").write_text("def f():\n    return 2\n", encoding="utf-8")
    p_stale = subprocess.run(
        [sys.executable, "-m", "gistatlas", "context", "--repo", str(repo), "--request", "f", "--budget", "1", "--format", "json"],
        capture_output=True, text=True, check=False,
    )
    assert p_stale.returncode == 3
    assert count_tokens(p_stale.stdout) <= 1

    # Sync then test MCP budget=1 and budget=2
    run_scan_or_sync(repo, full=False)
    for b in (1, 2):
        resp = handle_rpc_message({
            "jsonrpc": "2.0",
            "id": b,
            "method": "tools/call",
            "params": {"name": "gistatlas_context", "arguments": {"repo": str(repo), "request": "f", "budget": b}},
        })
        assert resp is not None
        assert resp["result"]["isError"] is True
        txt = resp["result"]["content"][0]["text"]
        assert count_tokens(txt) <= b, f"MCP budget={b} emitted {count_tokens(txt)} tokens: {txt!r}"
