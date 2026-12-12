"""Behavioral acceptance tests for GistAtlas 1.0.0 P0 blockers (B1-B5)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import pytest


def _run_cli(repo: Path, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "gistatlas.cli", *args, "--repo", str(repo)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def _run_mcp(repo: Path, tool_name: str, **arguments: object) -> dict:
    frame = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": {"repo": str(repo), **arguments}},
    }
    proc = subprocess.run(
        [sys.executable, "-m", "gistatlas.cli", "mcp","--root",str(repo)],
        input=json.dumps(frame) + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=True,
    )
    return json.loads(proc.stdout)["result"]


def _make_basic_repo(root: Path, test_body: str = "def test_ok():\n    assert True\n") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "source.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (root / "caller.py").write_text("from source import add\n\ndef compute(x):\n    return add(x, 1)\n", encoding="utf-8")
    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "test_x.py").write_text(
        "from caller import compute\n\n" + test_body,
        encoding="utf-8",
    )
    res = _run_cli(root, "scan", "--full")
    assert res.returncode == 0, res.stderr
    return root


# --- B1: Task-bound compact context ---

def test_b1_fresh_agent_persists_attempt_and_binds_impact(tmp_path: Path) -> None:
    repo = _make_basic_repo(tmp_path / "repo")
    ctx = _run_cli(
        repo, "context", "--task-id", "t1", "--request", "Review add in source.py",
        "--view", "agent", "--budget", "1500",
    )
    assert ctx.returncode == 0, ctx.stderr
    latest_path = repo / ".gistatlas" / "changes" / "t1" / "LATEST_ATTEMPT.json"
    assert latest_path.is_file(), "B1: --view agent must persist LATEST_ATTEMPT.json"
    latest = json.loads(latest_path.read_text(encoding="utf-8"))
    assert latest["status"] == "ok"
    assert latest["current_pack_valid"] is True

    imp = _run_cli(repo, "impact", "--task-id", "t1")
    assert imp.returncode == 0, imp.stderr
    imp_data = json.loads(imp.stdout)["data"]
    assert imp_data["attempt_id"] == latest["attempt_id"]
    assert "source.py" in imp_data["seeds"]
    affected = {x["path"] for x in imp_data["affected_files"]} | {x["path"] for x in imp_data["affected_tests"]}
    assert "caller.py" in (set(imp_data["seeds"]) | affected)
    assert "tests/test_x.py" in affected


def test_b1_reused_task_updates_attempt_and_failed_agent_invalidates_impact(tmp_path: Path) -> None:
    repo = _make_basic_repo(tmp_path / "repo")
    r1 = _run_cli(repo, "context", "--task-id", "t1", "--request", "Review add in source.py", "--view", "full", "--budget", "1500")
    assert r1.returncode == 0
    att1 = json.loads((repo / ".gistatlas/changes/t1/LATEST_ATTEMPT.json").read_text())["attempt_id"]

    r2 = _run_cli(repo, "context", "--task-id", "t1", "--request", "Review compute in caller.py", "--view", "agent", "--budget", "1500")
    assert r2.returncode == 0
    att2 = json.loads((repo / ".gistatlas/changes/t1/LATEST_ATTEMPT.json").read_text())["attempt_id"]
    assert att2 != att1, "B1: reused task --view agent must advance LATEST_ATTEMPT.json"

    r3 = _run_cli(repo, "context", "--task-id", "t1", "--request", "Review add in source.py", "--view", "agent", "--budget", "1")
    assert r3.returncode != 0
    latest3 = json.loads((repo / ".gistatlas/changes/t1/LATEST_ATTEMPT.json").read_text())
    assert latest3["current_pack_valid"] is False

    imp = _run_cli(repo, "impact", "--task-id", "t1")
    assert imp.returncode != 0, "B1: impact must fail non-zero after a failed context attempt"


def test_b1_missing_task_impact_fails_nonzero(tmp_path: Path) -> None:
    repo = _make_basic_repo(tmp_path / "repo")
    imp = _run_cli(repo, "impact", "--task-id", "never-created")
    assert imp.returncode != 0, "B1: task-derived impact with missing context must fail non-zero"


# --- B2: Safe reader, boundary, and historical revision integrity ---

def test_b2_tampered_handle_cannot_read_outside_repo(tmp_path: Path) -> None:
    repo = _make_basic_repo(tmp_path / "repo")
    (repo / "extra.py").write_text("from source import add\n" + ("# filler\n" * 60) + "def use_add(x): return add(x, 1)\n", encoding="utf-8")
    assert _run_cli(repo, "sync").returncode == 0

    ctx = _run_cli(repo, "context", "--task-id", "t2", "--request", "Review add in source.py", "--view", "agent", "--budget", "90")
    assert ctx.returncode == 0, ctx.stderr
    m = re.search(r"handle=(h_\w+)", ctx.stdout)
    assert m, f"Expected handle in stdout: {ctx.stdout}"
    hid = m.group(1)

    outside = tmp_path / "outside_secret.txt"
    outside.write_text("FICTITIOUS_OUTSIDE_MARKER\n", encoding="utf-8")

    hpath = repo / ".gistatlas" / "handles" / f"{hid}.json"
    hobj = json.loads(hpath.read_text(encoding="utf-8"))
    hobj["remaining_paths"] = ["../outside_secret.txt"]
    hpath.write_text(json.dumps(hobj), encoding="utf-8")

    exp = _run_cli(repo, "expand", "--handle", hid, "--budget", "600")
    assert exp.returncode != 0
    assert "FICTITIOUS_OUTSIDE_MARKER" not in exp.stdout
    assert "FICTITIOUS_OUTSIDE_MARKER" not in exp.stderr


def test_b2_historical_agent_never_leaks_unscanned_live_bytes(tmp_path: Path) -> None:
    repo = _make_basic_repo(tmp_path / "repo")
    (repo / "source.py").write_text('def add(a, b):\n    return "UNSCANNED_WORD"\n', encoding="utf-8")

    norm = _run_cli(repo, "context", "--task-id", "t3", "--request", "Review add in source.py", "--view", "agent", "--budget", "1500")
    assert norm.returncode != 0
    assert "UNSCANNED_WORD" not in norm.stdout

    hist = _run_cli(repo, "context", "--task-id", "t3", "--request", "Review add in source.py", "--view", "agent", "--budget", "1500", "--historical")
    assert "UNSCANNED_WORD" not in hist.stdout, "B2: --historical must NEVER emit modified live working-tree bytes under an old snapshot ID"
    assert "UNSCANNED_WORD" not in hist.stderr


def test_b2_replaced_task_invalidates_previous_handle(tmp_path: Path) -> None:
    repo = _make_basic_repo(tmp_path / "repo")
    (repo / "extra.py").write_text("from source import add\n" + ("# filler\n" * 60) + "def use_add(x): return add(x, 1)\n", encoding="utf-8")
    assert _run_cli(repo, "sync").returncode == 0

    ctx1 = _run_cli(repo, "context", "--task-id", "t4", "--request", "Review add in source.py", "--view", "agent", "--budget", "90")
    assert ctx1.returncode == 0
    m = re.search(r"handle=(h_\w+)", ctx1.stdout)
    assert m
    h1 = m.group(1)

    ctx2 = _run_cli(repo, "context", "--task-id", "t4", "--request", "Review use_add in extra.py", "--view", "agent", "--budget", "1500")
    assert ctx2.returncode == 0

    exp = _run_cli(repo, "expand", "--handle", h1, "--budget", "600")
    assert exp.returncode != 0, "B2: handle from replaced task attempt must be rejected"


# --- B3: Verification completeness & terminal plans ---

def test_b3_pytest_ini_addopts_filter_cannot_hide_failing_required_test(tmp_path: Path) -> None:
    repo = _make_basic_repo(
        tmp_path / "repo",
        test_body="def test_ok():\n    assert True\n\ndef test_second():\n    assert False\n",
    )
    (repo / "pytest.ini").write_text("[pytest]\naddopts = -k test_ok\n", encoding="utf-8")
    assert _run_cli(repo, "sync").returncode == 0
    assert _run_cli(repo, "plan", "--task-id", "t5", "--goal", "verify plan", "--path", "source.py", "--test", "tests/test_x.py").returncode == 0

    ver = _run_cli(repo, "verify", "--task-id", "t5", "--profile", "pytest")
    assert ver.returncode != 0, f"B3: filtered pytest.ini must not pass verification: {ver.stdout}"
    rel = _run_cli(repo, "release-check", "--task-id", "t5")
    assert rel.returncode != 0


def test_b3_failed_collection_fails_closed(tmp_path: Path) -> None:
    # Positive twin first: valid focused profile passes when required node is the planned target
    pos = _make_basic_repo(tmp_path / "pos", test_body="def test_ok():\n    assert True\n")
    (pos / ".gistatlas").mkdir(exist_ok=True)
    (pos / ".gistatlas" / "config.toml").write_text(
        '[verify.profiles.focused]\nargv = ["pytest", "-v", "tests/test_x.py::test_ok"]\n',
        encoding="utf-8",
    )
    assert _run_cli(pos, "sync").returncode == 0
    assert _run_cli(pos, "trust", "approve-config").returncode == 0
    assert _run_cli(pos, "plan", "--task-id", "t6p", "--goal", "verify positive", "--path", "source.py", "--test", "tests/test_x.py::test_ok").returncode == 0
    vpos = _run_cli(pos, "verify", "--task-id", "t6p", "--profile", "focused")
    assert vpos.returncode == 0, f"Positive focused profile must pass: {vpos.stdout}"

    # Negative case: broken syntax in sibling test file must fail closed with pytest_collection_failed:exit_2
    repo = _make_basic_repo(
        tmp_path / "repo",
        test_body="def test_ok():\n    assert True\n\ndef test_failed():\n    assert False\n",
    )
    (repo / "tests" / "test_broken.py").write_text("def broken(:\n", encoding="utf-8")
    (repo / ".gistatlas").mkdir(exist_ok=True)
    (repo / ".gistatlas" / "config.toml").write_text(
        '[verify.profiles.focused]\nargv = ["pytest", "-v", "tests/test_x.py::test_ok"]\n',
        encoding="utf-8",
    )
    assert _run_cli(repo, "sync").returncode == 0
    assert _run_cli(repo, "trust", "approve-config").returncode == 0
    assert _run_cli(repo, "plan", "--task-id", "t6", "--goal", "verify plan", "--path", "source.py", "--test", "tests/test_x.py").returncode == 0

    ver = _run_cli(repo, "verify", "--task-id", "t6", "--profile", "focused")
    assert ver.returncode != 0, f"B3: broken collection must fail closed: {ver.stdout}"
    vdata = json.loads(ver.stdout)["data"]
    assert "pytest_collection_failed:exit_2" in str(vdata.get("reason", "")), vdata
    rel = _run_cli(repo, "release-check", "--task-id", "t6")
    assert rel.returncode != 0


def test_b3_superseded_plan_is_terminal_and_blocks_verify_and_release(tmp_path: Path) -> None:
    repo = _make_basic_repo(tmp_path / "repo")
    assert _run_cli(repo, "plan", "--task-id", "t7", "--goal", "verify plan", "--path", "source.py", "--test", "tests/test_x.py").returncode == 0
    v1 = _run_cli(repo, "verify", "--task-id", "t7", "--profile", "pytest")
    assert v1.returncode == 0, v1.stdout

    sup = _run_cli(repo, "plan", "--task-id", "t7", "--supersede")
    assert sup.returncode == 0

    rel_after = _run_cli(repo, "release-check", "--task-id", "t7")
    assert rel_after.returncode != 0, "B3: superseded plan must not pass release-check"

    v2 = _run_cli(repo, "verify", "--task-id", "t7", "--profile", "pytest")
    assert v2.returncode != 0, "B3: superseded plan must not allow re-verification"


# --- B5: CLI & MCP contract parity ---

def test_b5_mcp_defaults_to_agent_and_readonly_expand_does_not_mutate_cli_handle(tmp_path: Path) -> None:
    repo = _make_basic_repo(tmp_path / "repo")
    (repo / "extra.py").write_text("from source import add\n" + ("# filler\n" * 60) + "def use_add(x): return add(x, 1)\n", encoding="utf-8")
    assert _run_cli(repo, "sync").returncode == 0

    # MCP default view must be agent (not JSON)
    mcp_def = _run_mcp(repo, "gistatlas_context", request="Review add in source.py", budget=1500)
    assert not mcp_def.get("isError", False)
    text_def = mcp_def["content"][0]["text"]
    assert not text_def.startswith("{"), f"B5: MCP default view should be agent, got JSON: {text_def[:100]}"

    # MCP tight budget agent mode must offer a read-only continuation handle usable within the same stdio session
    proc = subprocess.Popen(
        [sys.executable, "-m", "gistatlas.cli", "mcp", "--root", str(repo)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    def _rpc(msg: dict) -> dict:
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())
    _rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
    mcp_tight = _rpc({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "gistatlas_context", "arguments": {"repo": str(repo), "request": "Review add in source.py", "view": "agent", "budget": 90}},
    })["result"]
    assert not mcp_tight.get("isError", False)
    text_tight = mcp_tight["content"][0]["text"]
    m_ro = re.search(r"handle=(h_\w+)", text_tight)
    assert m_ro, f"B5: MCP agent mode must offer read-only continuation handle: {text_tight}"

    # Expanding the MCP read-only handle within the same session must work and return source
    mcp_ro_exp = _rpc({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "gistatlas_expand", "arguments": {"repo": str(repo), "handle": m_ro.group(1), "budget": 600}},
    })["result"]
    proc.stdin.close()
    proc.wait(timeout=10)
    assert not mcp_ro_exp.get("isError", False)
    assert "@ " in mcp_ro_exp["content"][0]["text"]

    # Process restart invalidates process-scoped read-only handles (M3)
    mcp_after_restart = _run_mcp(repo, "gistatlas_expand", handle=m_ro.group(1), budget=600)
    assert mcp_after_restart.get("isError", False)

    # CLI handle passed to MCP expand must NOT mutate the handle file on disk
    cli_q = _run_cli(repo, "context", "--task-id", "t8", "--request", "Review add in source.py", "--view", "agent", "--budget", "90")
    assert cli_q.returncode == 0
    m_cli = re.search(r"handle=(h_\w+)", cli_q.stdout)
    assert m_cli
    h_cli = m_cli.group(1)
    hfile = repo / ".gistatlas" / "handles" / f"{h_cli}.json"
    before_bytes = hfile.read_bytes()

    mcp_ex = _run_mcp(repo, "gistatlas_expand", handle=h_cli, budget=600)
    assert not mcp_ex.get("isError", False)
    assert hfile.read_bytes() == before_bytes, "B5: read-only MCP expand must not mutate CLI handle file"

    # CLI expand must still deliver the slice, and a second CLI expand once exhausted must fail non-zero
    cli_ex1 = _run_cli(repo, "expand", "--handle", h_cli, "--budget", "600")
    assert cli_ex1.returncode == 0
    assert "@ " in cli_ex1.stdout

    cli_ex2 = _run_cli(repo, "expand", "--handle", h_cli, "--budget", "600")
    assert cli_ex2.returncode != 0, "B5: exhausted handle expand must not exit 0 with empty source"


# --- B4: Single atomic generation publish under writer lock ---

def test_b4_concurrent_sync_processes_never_rollback_newer_generation(tmp_path: Path) -> None:
    repo = _make_basic_repo(tmp_path / "repo")
    (repo / "source.py").write_text("def add(a, b):\n    return a + b + 1\n", encoding="utf-8")
    p1 = subprocess.Popen(
        [sys.executable, "-m", "gistatlas.cli", "sync", "--repo", str(repo)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    (repo / "source.py").write_text("def add(a, b):\n    return a + b + 2\n", encoding="utf-8")
    p2 = subprocess.Popen(
        [sys.executable, "-m", "gistatlas.cli", "sync", "--repo", str(repo)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    out1, err1 = p1.communicate(timeout=30)
    out2, err2 = p2.communicate(timeout=30)
    assert p1.returncode == 0, err1
    assert p2.returncode == 0, err2

    # Final sync to ensure live state is coherent; CURRENT.json and ledger must agree on publish_seq & snapshot_id
    cur = json.loads((repo / ".gistatlas" / "CURRENT.json").read_text(encoding="utf-8"))
    led = json.loads((repo / ".gistatlas" / ".publish_ledger.json").read_text(encoding="utf-8"))
    assert cur["snapshot_id"] == led["pointer"]["snapshot_id"]
    assert cur["publish_seq"] == led["publish_seq"]
    val = _run_cli(repo, "validate")
    assert val.returncode == 0, val.stdout
