"""GistAtlas 1.0.0 acceptance tests covering RENAME, R1-R3, M1-M3, A1, and migration invariants."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import gistatlas
from gistatlas.mcp.server import handle_rpc_message
from gistatlas.retrieval import context as ctx_mod


def _cli(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "gistatlas", *args, "--repo", str(repo)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=30,
    )


def _make_repo(root: Path, test_body: str = "def test_ok():\n    assert True\n") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "source.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (root / "tests").mkdir(exist_ok=True)
    (root / "tests" / "test_x.py").write_text(test_body, encoding="utf-8")
    assert _cli(root, "scan", "--full").returncode == 0
    return root


def test_rename_identity_and_unconditional_state_exclusion(tmp_path: Path) -> None:
    assert gistatlas.__version__ == "1.0.0"
    repo = tmp_path / "mig"
    repo.mkdir()
    (repo / "price.py").write_text("def current_price(n):\n    return n * 4\n", encoding="utf-8")
    for d in (repo / ".codeatlas", repo / ".gistatlas", repo / "sub" / ".codeatlas", repo / "sub" / ".gistatlas"):
        d.mkdir(parents=True, exist_ok=True)
        (d / "trap.py").write_text("CANARY = 'NEVER_INDEX'\n", encoding="utf-8")
    (repo / ".gistatlas" / "config.toml").write_text(
        '[scan]\nextra_include_patterns = [".codeatlas/*", ".gistatlas/*", "sub/.codeatlas/*", "sub/.gistatlas/*"]\n',
        encoding="utf-8",
    )
    res = _cli(repo, "scan", "--full")
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)["data"]
    assert data["eligible_files"] == 1
    ptr = json.loads((repo / ".gistatlas" / "CURRENT.json").read_text(encoding="utf-8"))
    inv = (repo / ".gistatlas" / ptr["snapshot_dir"] / "inventory.jsonl").read_text(encoding="utf-8").splitlines()
    paths = [json.loads(line)["path"] for line in inv]
    assert paths == ["price.py"]


def test_r1_conftest_hook_and_testpaths_fail_closed_with_positive_twin(tmp_path: Path) -> None:
    # 1. Positive twin
    pos = _make_repo(tmp_path / "pos", "def test_ok():\n    assert True\n\ndef test_other():\n    assert True\n")
    assert _cli(pos, "plan", "--task-id", "p1", "--goal", "g", "--path", "source.py", "--test", "tests/test_x.py").returncode == 0
    assert _cli(pos, "verify", "--task-id", "p1", "--profile", "pytest").returncode == 0
    rel_pos = _cli(pos, "release-check", "--task-id", "p1")
    assert rel_pos.returncode == 0 and json.loads(rel_pos.stdout)["data"]["ready"] is True

    # 2. conftest.py hook deselecting failing test_other
    hook_repo = _make_repo(tmp_path / "hook", "def test_ok():\n    assert True\n\ndef test_other():\n    assert False\n")
    (hook_repo / "conftest.py").write_text(
        "def pytest_collection_modifyitems(config, items):\n"
        "    gone = [i for i in items if i.name == 'test_other']\n"
        "    items[:] = [i for i in items if i not in gone]\n"
        "    config.hook.pytest_deselected(items=gone)\n",
        encoding="utf-8",
    )
    assert _cli(hook_repo, "sync").returncode == 0
    assert _cli(hook_repo, "plan", "--task-id", "h1", "--goal", "g", "--path", "source.py", "--test", "tests/test_x.py").returncode == 0
    v_hook = _cli(hook_repo, "verify", "--task-id", "h1", "--profile", "pytest")
    assert v_hook.returncode != 0
    assert _cli(hook_repo, "release-check", "--task-id", "h1").returncode != 0

    # 3. pytest.ini testpaths hiding required file with focused profile
    tp_repo = _make_repo(tmp_path / "tp", "def test_ok():\n    assert True\n\ndef test_other():\n    assert False\n")
    (tp_repo / "other_tests").mkdir()
    (tp_repo / "other_tests" / "test_disc.py").write_text("def test_disc():\n    assert True\n", encoding="utf-8")
    (tp_repo / "pytest.ini").write_text("[pytest]\ntestpaths = other_tests\n", encoding="utf-8")
    (tp_repo / ".gistatlas" / "config.toml").write_text(
        '[verify.profiles.focused]\nargv = ["pytest", "-v", "tests/test_x.py::test_ok"]\n',
        encoding="utf-8",
    )
    assert _cli(tp_repo, "sync").returncode == 0
    assert _cli(tp_repo, "trust", "approve-config").returncode == 0
    assert _cli(tp_repo, "plan", "--task-id", "tp1", "--goal", "g", "--path", "source.py", "--test", "tests/test_x.py").returncode == 0
    v_tp = _cli(tp_repo, "verify", "--task-id", "tp1", "--profile", "focused")
    assert v_tp.returncode != 0
    assert _cli(tp_repo, "release-check", "--task-id", "tp1").returncode != 0


def test_r2_parent_traversal_and_symlink_confinement(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    # Parent-relative task_id rejected with zero files created outside
    res = _cli(repo, "context", "--request", "Explain add in source.py", "--view", "agent", "--budget", "1500", "--task-id", "../../../outside")
    assert res.returncode != 0
    assert not (tmp_path / "outside").exists()

    # Pre-existing symlink under changes/ rejected with zero writes to sink
    sink = tmp_path / "sink"
    sink.mkdir()
    link = repo / ".gistatlas" / "changes" / "link"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(sink, target_is_directory=True)
    res2 = _cli(repo, "context", "--request", "Explain add in source.py", "--view", "agent", "--budget", "1500", "--task-id", "link")
    assert res2.returncode != 0
    assert not any(sink.iterdir())


def test_r3_lost_pointer_wrong_attempt_and_store_failure(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "repo")
    assert _cli(repo, "context", "--request", "Explain add in source.py", "--view", "agent", "--budget", "1500", "--task-id", "toy").returncode == 0
    imp1 = _cli(repo, "impact", "--task-id", "toy")
    assert imp1.returncode == 0

    ptr = repo / ".gistatlas" / "changes" / "toy" / "LATEST_ATTEMPT.json"
    ptr_data = json.loads(ptr.read_text(encoding="utf-8"))
    ctx_file = repo / ".gistatlas" / "changes" / "toy" / ptr_data["context_json"]

    # Wrong attempt / tampered digest
    raw = json.loads(ctx_file.read_text(encoding="utf-8"))
    raw["task_id"] = "other"
    raw["attempt_id"] = "att_mismatch"
    ctx_file.write_text(json.dumps(raw), encoding="utf-8")
    imp_bad = _cli(repo, "impact", "--task-id", "toy")
    assert imp_bad.returncode != 0

    # Lost pointer
    ptr.unlink()
    imp_lost = _cli(repo, "impact", "--task-id", "toy")
    assert imp_lost.returncode != 0

    # Persistence failure must not return 0
    with patch.object(ctx_mod, "_record_context_attempt", side_effect=OSError("disk_full")):
        code, out = ctx_mod.build_context_pack(
            repo, task_id="toy2", request="Explain add in source.py", budget=1500, view="agent"
        )
    assert code != 0
    assert out.get("status") == "attempt_persistence_failed"


def test_m1_m2_m3_mcp_root_binding_malformed_frames_and_ping(tmp_path: Path) -> None:
    repo1 = _make_repo(tmp_path / "repo1")
    repo2 = _make_repo(tmp_path / "repo2")

    # Ping & server/discover
    p = handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert p == {"jsonrpc": "2.0", "id": 1, "result": {}}
    disc = handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "server/discover"}, authorized_root=repo1)
    assert disc and disc["result"]["rootBound"] is True

    # Malformed list params returns JSON-RPC error instead of crashing
    bad = handle_rpc_message({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": ["bad"]})
    assert bad and "error" in bad and bad["error"]["code"] == -32602

    # Root binding rejects sibling repo2
    denied = handle_rpc_message(
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "gistatlas_status", "arguments": {"repo": str(repo2)}}},
        authorized_root=repo1,
    )
    assert denied and denied["result"]["isError"] is True

    # Invalid view rejected cleanly
    inv_view = handle_rpc_message(
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "gistatlas_context", "arguments": {"repo": str(repo1), "request": "add", "view": "bogus"}}},
        authorized_root=repo1,
    )
    assert inv_view and "error" in inv_view and inv_view["error"]["code"] == -32602

    # Empty targets rejected cleanly
    emp_imp = handle_rpc_message(
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "gistatlas_impact", "arguments": {"repo": str(repo1), "targets": []}}},
        authorized_root=repo1,
    )
    assert emp_imp and "error" in emp_imp and emp_imp["error"]["code"] == -32602
