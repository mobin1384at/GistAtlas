"""Comprehensive acceptance tests for GistAtlas 1.0.0 (V1, V2, V-D, C1, C2, P1)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest

from gistatlas.constants import EXIT_INSUFFICIENT_BUDGET, EXIT_OK, EXIT_STALE_STATE, SCHEMA_VERSION, VERSION
from gistatlas.devops.release import run_release_check
from gistatlas.graph.model import count_tokens, reset_tokenizer_cache
from gistatlas.graph.sync import run_scan_or_sync
from gistatlas.lifecycle.workflow import check_freshness, run_verify, save_change_plan
from gistatlas.mcp.server import handle_rpc_message
from gistatlas.policy import TrustStore
from gistatlas.retrieval.context import build_context_pack, compute_impact


def _init_mini_repo(tmp_path: Path) -> tuple[Path, TrustStore]:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_same.py").write_text(
        "from src.calc import add\n\n"
        "class TestA:\n"
        "    def test_ok(self):\n"
        "        assert add(1, 2) == 3\n\n"
        "class TestB:\n"
        "    def test_ok(self):\n"
        "        assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_param.py").write_text(
        "import pytest\nfrom src.calc import add\n\n"
        "@pytest.mark.parametrize('x', [1, 2])\n"
        "def test_val(x):\n"
        "    if x == 2:\n"
        "        pytest.skip('skip second case')\n"
        "    assert add(x, 0) == x\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_mut.py").write_text("from pathlib import Path\n\ndef test_mutates_src():\n    Path('src/calc.py').write_text('def add(a, b):\\n    return a + b + 0\\n', encoding='utf-8')\n    assert True\n", encoding="utf-8")
    (repo / ".gistatlas").mkdir(exist_ok=True)
    (repo / ".gistatlas" / "config.toml").write_text(
        '[verify.profiles.only_b]\nargv = ["pytest", "-v", "tests/test_same.py::TestB::test_ok"]\n\n'
        '[verify.profiles.both_ab]\nargv = ["pytest", "-v", "tests/test_same.py"]\n\n'
        '[verify.profiles.param_skip]\nargv = ["pytest", "-v", "tests/test_param.py"]\n\n'
        '[verify.profiles.mutate_during_run]\nargv = ["pytest", "-v", "tests/test_mut.py"]\n',
        encoding="utf-8",
    )
    ts = TrustStore(tmp_path / "trust.json")
    from gistatlas.policy import load_policy
    pol = load_policy(repo, trust_store=ts)
    assert pol.config_sha256
    ts.approve_config(repo, pol.config_sha256)
    run_scan_or_sync(repo, full=True, trust_store=ts)
    return repo, ts


def test_v1_canonical_class_method_and_ambiguous_alias(tmp_path: Path) -> None:
    repo, ts = _init_mini_repo(tmp_path)
    save_change_plan(
        repo,
        "t-v1",
        "Verify TestA::test_ok strictly",
        ["src/calc.py"],
        ["tests/test_same.py::TestA::test_ok"],
    )
    # Running only TestB::test_ok MUST NOT satisfy TestA::test_ok
    code, res = run_verify(repo, task_id="t-v1", profile="only_b", trust_store=ts)
    assert code != EXIT_OK
    assert res["passed"] is False
    assert any("tests/test_same.py::TestA::test_ok" in b for b in res.get("required_test_blockers", []))

    # Running both TestA and TestB MUST satisfy TestA::test_ok
    code2, res2 = run_verify(repo, task_id="t-v1", profile="both_ab", trust_store=ts)
    assert code2 == EXIT_OK
    assert res2["passed"] is True

    # Ambiguous short alias `test_ok` MUST be rejected with candidate IDs
    save_change_plan(
        repo,
        "t-ambig",
        "Ambiguous alias check",
        ["src/calc.py"],
        ["test_ok"],
    )
    code3, res3 = run_verify(repo, task_id="t-ambig", profile="both_ab", trust_store=ts)
    assert code3 != EXIT_OK
    assert res3["passed"] is False
    assert any(m["status"] == "ambiguous" and len(m.get("candidates", [])) >= 2 for m in res3.get("required_test_results", []))


def test_v1_parametrized_partial_skip_rejected(tmp_path: Path) -> None:
    repo, ts = _init_mini_repo(tmp_path)
    save_change_plan(
        repo,
        "t-param",
        "All parametrized members must pass",
        ["src/calc.py"],
        ["tests/test_param.py::test_val"],
    )
    code, res = run_verify(repo, task_id="t-param", profile="param_skip", trust_store=ts)
    assert code != EXIT_OK
    assert res["passed"] is False
    assert any("tests/test_param.py::test_val" in b and "skipped" in b for b in res.get("required_test_blockers", []))


def test_v2_scoped_release_state_and_before_after_mutation(tmp_path: Path) -> None:
    repo, ts = _init_mini_repo(tmp_path)

    # Explicit unknown --task-id must fail immediately (never run taskless)
    code_bad, res_bad = run_verify(repo, task_id="does-not-exist", profile="both_ab", trust_store=ts)
    assert code_bad != EXIT_OK
    assert res_bad.get("passed") is False and ("plan" in json.dumps(res_bad).lower())

    # Create active plan t-main
    save_change_plan(
        repo,
        "t-main",
        "Main scoped plan",
        ["src/calc.py"],
        ["tests/test_same.py::TestA::test_ok"],
    )
    # Taskless smoke run MUST NOT promote t-main to verified
    code_smoke, res_smoke = run_verify(repo, task_id=None, profile="only_b", trust_store=ts)
    assert res_smoke.get("smoke_only") is True
    assert res_smoke.get("promoted") is False
    fresh = check_freshness(repo, trust_store=ts, task_id="t-main")
    assert fresh["verification_state"] != "verified"
    rel_code, _ = run_release_check(repo, trust_store=ts, task_id="t-main")
    assert rel_code != EXIT_OK

    # Before/after mutation during test execution MUST fail verification (V-D)
    code_mut, res_mut = run_verify(repo, task_id="t-main", profile="mutate_during_run", trust_store=ts)
    assert code_mut != EXIT_OK
    assert res_mut["passed"] is False
    assert (res_mut.get("candidate_mutated_during_run") is True or res_mut.get("receipt", {}).get("candidate_mutated_during_run") is True or "mutat" in json.dumps(res_mut).lower())


def test_c1_cold_cache_strict_and_invalid_budgets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, ts = _init_mini_repo(tmp_path)

    # budget <= 0 rejected cleanly on CLI & MCP
    code0, out0 = build_context_pack(repo, task_id="t-zero", request="add", budget=0, trust_store=ts)
    assert code0 == EXIT_INSUFFICIENT_BUDGET
    assert out0["status"] == "invalid_budget"

    mcp_resp = handle_rpc_message({
        "jsonrpc": "2.0",
        "id": 99,
        "method": "tools/call",
        "params": {"name": "gistatlas_context", "arguments": {"repo": str(repo), "request": "add", "budget": 0}},
    })
    assert mcp_resp is not None
    assert mcp_resp["result"]["isError"] is True
    assert mcp_resp["result"]["content"][0]["text"] == ""

    # Simulate cold offline tiktoken cache (non-existent / empty cache dir + blocked network)
    cold_dir = tmp_path / "cold_tiktoken"
    cold_dir.mkdir()
    monkeypatch.setenv("TIKTOKEN_CACHE_DIR", str(cold_dir))
    import gistatlas.graph.model as gmodel
    monkeypatch.setattr(gmodel, "get_tokenizer_info", lambda: (None, "byte_estimate_fallback"))
    monkeypatch.setattr(gmodel, "is_exact_tokenizer_available", lambda: False)
    import gistatlas.retrieval.context as rctx
    monkeypatch.setattr(rctx, "get_tokenizer_info", lambda: (None, "byte_estimate_fallback"))
    monkeypatch.setattr(rctx, "is_exact_tokenizer_available", lambda: False)

    # Strict mode MUST NOT succeed on byte_estimate_fallback
    code_strict, out_strict = build_context_pack(repo, task_id="t-cold", request="add", budget=175, trust_store=ts)
    assert code_strict == EXIT_INSUFFICIENT_BUDGET
    assert out_strict["status"] == "exact_tokenizer_unavailable"

    # Explicit approximate_budget=True succeeds with conservative bound & exact=False
    code_approx, out_approx = build_context_pack(
        repo, task_id="t-cold-approx", request="add", budget=1200, approximate_budget=True, trust_store=ts
    )
    assert code_approx == EXIT_OK
    assert out_approx["budget"]["exact"] is False
    assert out_approx["budget"]["mode"] == "approximate"
    reset_tokenizer_cache()


def test_c2_traceable_attempt_identity_and_stale_pack_cleanup(tmp_path: Path) -> None:
    repo, ts = _init_mini_repo(tmp_path)
    cdir = repo / ".gistatlas" / "changes" / "t-retry"

    # 1. Successful attempt
    code1, out1 = build_context_pack(repo, task_id="t-retry", request="add function", budget=800, trust_store=ts)
    assert code1 == EXIT_OK
    att1 = out1["attempt_id"]
    assert (cdir / "context.json").is_file()
    assert (cdir / "context.md").is_file()
    assert (cdir / "attempts" / att1 / "context.json").is_file()
    latest1 = json.loads((cdir / "LATEST_ATTEMPT.json").read_text(encoding="utf-8"))
    assert latest1["attempt_id"] == att1
    assert latest1["status"] == "ok"
    assert latest1["last_good_attempt_id"] == att1

    # 2. Failed retry on same task_id (budget too small)
    code2, out2 = build_context_pack(repo, task_id="t-retry", request="add function", budget=1, trust_store=ts)
    assert code2 == EXIT_INSUFFICIENT_BUDGET
    att2 = out2["attempt_id"]
    assert att2 != att1
    # Top-level context.{json,md} MUST be removed so no consumer treats att1 as att2's result
    assert not (cdir / "context.json").exists()
    assert not (cdir / "context.md").exists()
    # Historical att1 archive remains intact, and att2 failure is archived
    assert (cdir / "attempts" / att1 / "context.json").is_file()
    assert (cdir / "attempts" / att2 / "failure.json").is_file()
    latest2 = json.loads((cdir / "LATEST_ATTEMPT.json").read_text(encoding="utf-8"))
    assert latest2["attempt_id"] == att2
    assert latest2["current_pack_valid"] is False
    assert latest2["last_good_attempt_id"] == att1

    # Downstream impact --task-id must fail cleanly rather than using stale context
    imp_code, imp_res = compute_impact(repo, task_id="t-retry", trust_store=ts)
    assert imp_code == EXIT_STALE_STATE
    assert "failed" in imp_res.get("error", "").lower()


def test_p1_consistent_release_locks_and_sbom() -> None:
    assert VERSION == "1.0.0"
    assert SCHEMA_VERSION == "2.0.0"
    root = Path(__file__).resolve().parents[1]
    rel = root / "release"
    lock_target = (rel / "requirements-linux-x86_64-py311.lock").read_text(encoding="utf-8")
    lock_default = (rel / "requirements.lock").read_text(encoding="utf-8")
    assert lock_target == lock_default

    if not (rel / "dependency-lock.json").is_file() or not (rel / "sbom.cdx.json").is_file():
        pytest.skip("Generated dependency-lock.json / sbom.cdx.json are verified after release build")
    dep_lock = json.loads((rel / "dependency-lock.json").read_text(encoding="utf-8"))
    sbom = json.loads((rel / "sbom.cdx.json").read_text(encoding="utf-8"))

    assert dep_lock["version"] == VERSION
    assert sbom["metadata"]["component"]["version"] == VERSION

    lock_pairs = dict(re.findall(r"^([A-Za-z0-9_.-]+)==([^\s\\]+)", lock_target, flags=re.M))
    dep_pairs = {r["name"]: r["version"] for r in dep_lock["core_dependencies"]}
    sbom_pairs = {c["name"]: c["version"] for c in sbom["components"]}

    assert lock_pairs == dep_pairs == sbom_pairs
    dep_hashes = {r["name"]: r["sha256"] for r in dep_lock["core_dependencies"]}
    sbom_hashes = {c["name"]: c["hashes"][0]["content"] for c in sbom["components"]}
    assert dep_hashes == sbom_hashes
