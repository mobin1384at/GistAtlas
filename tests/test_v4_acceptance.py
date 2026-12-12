"""GistAtlas v1.0.0 comprehensive acceptance & adversarial test suite (V-A..V-F, G-A..G-B, C-A..C-E, A-A..A-E)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import pytest

import gistatlas.graph.sync as sync
from gistatlas.graph.store import load_snapshot
from gistatlas.index.sqlite_index import query_fts_index


def _call(repo: Path, *args: str, env: dict[str, str] | None = None) -> dict:
    p = subprocess.run(
        ["gistatlas", args[0], "--repo", str(repo), *args[1:]],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    try:
        data = json.loads(p.stdout)["data"]
    except Exception:
        data = {"stdout": p.stdout, "stderr": p.stderr}
    return {"exit": p.returncode, **data}


def _prepare(
    folder: Path,
    test_src: str = "def test_ok():\n    assert 1 + 1 == 2\n",
    profiles: dict[str, list[str]] | None = None,
    env: dict[str, str] | None = None,
) -> Path:
    r = folder / "repo"
    (r / "tests").mkdir(parents=True)
    (r / "source.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (r / "tests" / "test_x.py").write_text(test_src, encoding="utf-8")
    if profiles:
        (r / ".gistatlas").mkdir(exist_ok=True)
        toml_txt = "".join(f"[verify.profiles.{name}]\nargv = {json.dumps(argv)}\n" for name, argv in profiles.items())
        (r / ".gistatlas" / "config.toml").write_text(toml_txt, encoding="utf-8")
        assert _call(r, "trust", "approve-config", env=env)["exit"] == 0
    assert _call(r, "scan", "--full", env=env)["exit"] == 0
    return r


def _render_data(repo: Path, task_id: str = "x", env: dict[str, str] | None = None) -> dict:
    out_html = repo.parent / f"atlas_{task_id}.html"
    res = _call(repo, "render", "--task-id", task_id, "--output", str(out_html), env=env)
    assert res["exit"] == 0
    m = re.search(r'<script[^>]+id="gistatlas-data"[^>]*>([^<]+)</script>', out_html.read_text(encoding="utf-8"))
    assert m is not None
    return json.loads(base64.b64decode(m.group(1)))


def _disposable_env(tmp_path: Path) -> dict[str, str]:
    env = dict(os.environ)
    h = tmp_path / "home"
    h.mkdir(exist_ok=True)
    env["HOME"] = str(h)
    return env


# --- V-A: Durable active plan lifecycle across edit + sync & deletion ---

@pytest.mark.parametrize("mode", ["pass", "fail"])
def test_va_plan_survives_edit_and_sync(tmp_path: Path, mode: str) -> None:
    env = _disposable_env(tmp_path)
    r = _prepare(tmp_path, env=env)
    req_test = "tests/test_x.py" if mode == "pass" else "tests/test_missing.py"
    base_plan = _call(r, "plan", "--task-id", "x", "--goal", "Review source", "--path", "source.py", "--test", req_test, env=env)
    assert base_plan["exit"] == 0

    (r / "source.py").write_text("def add(a, b):\n    return b + a\n", encoding="utf-8")
    synced = _call(r, "sync", env=env)
    assert synced["generation_id"] != base_plan["base_generation_id"]

    named_v = _call(r, "verify", "--task-id", "x", "--profile", "pytest", env=env)
    rel_default = _call(r, "release-check", env=env)
    rel_named = _call(r, "release-check", "--task-id", "x", env=env)
    atlas = _render_data(r, "x", env=env)

    # Default release-check MUST still resolve task:x after generation change!
    assert rel_default["active_scope"] == "task:x"
    assert rel_named["active_scope"] == "task:x"

    if mode == "pass":
        assert named_v["promoted"] is True
        assert rel_default["ready"] is True
        assert rel_named["ready"] is True
        assert atlas["verified"] is True
        assert atlas["verification_state"] == "verified"
    else:
        assert named_v["promoted"] is False
        assert rel_default["ready"] is False
        assert rel_named["ready"] is False
        assert atlas["verified"] is False
        assert atlas["verification_state"] == "failed"

    # Generic taskless verify MUST remain smoke-only and never override task:x!
    generic_v = _call(r, "verify", "--profile", "pytest", env=env)
    assert generic_v["smoke_only"] is True
    assert generic_v["promoted"] is False
    rel_after_generic = _call(r, "release-check", env=env)
    assert rel_after_generic["active_scope"] == "task:x"
    assert rel_after_generic["ready"] is (mode == "pass")


def test_va_smoke_then_deleted_plan_blocks_fallback(tmp_path: Path) -> None:
    env = _disposable_env(tmp_path)
    r = _prepare(tmp_path, env=env)
    _call(r, "plan", "--task-id", "x", "--goal", "Review", "--path", "source.py", "--test", "tests/test_missing.py", env=env)
    _call(r, "verify", "--task-id", "x", "--profile", "pytest", env=env)
    smoke = _call(r, "verify", "--profile", "pytest", env=env)
    assert smoke["smoke_only"] is True
    assert smoke["promoted"] is False
    assert _call(r, "release-check", env=env)["ready"] is False

    # Deleting the active plan file MUST NOT fall back to repo smoke verification!
    (r / ".gistatlas" / "changes" / "x" / "plan.json").unlink()
    after = _call(r, "release-check", env=env)
    assert after["ready"] is False
    assert after["verification_state"] == "failed"
    assert any("active_task_plan_deleted" in b for b in after["blockers"])


# --- V-B: Live recomputation of normalized plan_hash ---

def test_vb_saved_plan_edit_invalidates_verification(tmp_path: Path) -> None:
    env = _disposable_env(tmp_path)
    r = _prepare(tmp_path, env=env)
    _call(r, "plan", "--task-id", "x", "--goal", "Review", "--path", "source.py", "--test", "tests/test_x.py", env=env)
    v = _call(r, "verify", "--task-id", "x", "--profile", "pytest", env=env)
    assert v["promoted"] is True

    pfile = r / ".gistatlas" / "changes" / "x" / "plan.json"
    obj = json.loads(pfile.read_text(encoding="utf-8"))
    obj["planned_tests"].append("tests/test_late.py")
    pfile.write_text(json.dumps(obj), encoding="utf-8")

    rel = _call(r, "release-check", "--task-id", "x", env=env)
    st = _call(r, "status", "--task-id", "x", env=env)
    ho = _call(r, "handoff", "--task-id", "x", env=env)
    at = _render_data(r, "x", env=env)
    assert rel["ready"] is False
    assert st["verified"] is False
    assert ho["verified"] is False
    assert at["verified"] is False
    assert any("verified_plan_changed" in b for b in rel["blockers"])


# --- V-C: Single evaluated decision across all views + corrupt/empty receipt rejection ---

def test_vc_two_plans_and_corrupt_empty_receipts(tmp_path: Path) -> None:
    env = _disposable_env(tmp_path)
    r = _prepare(tmp_path, env=env)
    _call(r, "plan", "--task-id", "x", "--goal", "A", "--path", "source.py", "--test", "tests/test_x.py", env=env)
    _call(r, "verify", "--task-id", "x", "--profile", "pytest", env=env)
    _call(r, "plan", "--task-id", "y", "--goal", "B", "--path", "source.py", "--test", "tests/test_missing.py", env=env)
    _call(r, "verify", "--task-id", "y", "--profile", "pytest", env=env)

    # All 4 views MUST agree for x (verified) and y (failed)!
    for tid, exp_v, exp_st in [("x", True, "verified"), ("y", False, "failed")]:
        rel = _call(r, "release-check", "--task-id", tid, env=env)
        st = _call(r, "status", "--task-id", tid, env=env)
        ho = _call(r, "handoff", "--task-id", tid, env=env)
        at = _render_data(r, tid, env=env)
        assert rel["ready"] is exp_v
        assert st["verified"] is exp_v and st["verification_state"] == exp_st
        assert ho["verified"] is exp_v and ho["verification_state"] == exp_st
        assert at["verified"] is exp_v and at["verification_state"] == exp_st

    # Corrupt and empty LATEST_VERIFY.json MUST both fail readiness across all views!
    lat = r / ".gistatlas" / "scopes" / "task_x" / "LATEST_VERIFY.json"
    for bad_payload in ("{", "{}"):
        lat.write_text(bad_payload, encoding="utf-8")
        rel = _call(r, "release-check", "--task-id", "x", env=env)
        st = _call(r, "status", "--task-id", "x", env=env)
        ho = _call(r, "handoff", "--task-id", "x", env=env)
        at = _render_data(r, "x", env=env)
        assert rel["ready"] is False and rel["verification_state"] == "failed"
        assert st["verified"] is False and st["verification_state"] == "failed"
        assert ho["verified"] is False and ho["verification_state"] == "failed"
        assert at["verified"] is False and at["verification_state"] == "failed"


# --- V-D: Overlapping verify runs use monotonic run_seq CAS ---

def test_vd_overlapping_verify_runs_do_not_clobber_newer(tmp_path: Path) -> None:
    env = _disposable_env(tmp_path)
    r = _prepare(
        tmp_path,
        test_src=(
            "import time\nfrom pathlib import Path\n"
            "def test_ok():\n    Path('../running').touch()\n    time.sleep(1.5)\n    assert True\n"
            "def test_fail():\n    assert False\n"
        ),
        profiles={
            "slow": ["pytest", "-v", "tests/test_x.py::test_ok"],
            "fast": ["pytest", "-v", "tests/test_x.py::test_fail"],
        },
        env=env,
    )
    _call(r, "plan", "--task-id", "x", "--goal", "Overlap", "--path", "source.py", "--test", "tests/test_x.py::test_ok", env=env)
    proc = subprocess.Popen(
        ["gistatlas", "verify", "--repo", str(r), "--task-id", "x", "--profile", "slow"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and not (tmp_path / "running").exists() and proc.poll() is None:
        time.sleep(0.02)
    assert (tmp_path / "running").exists()
    faster = _call(r, "verify", "--task-id", "x", "--profile", "fast", env=env)
    assert faster["promoted"] is False
    out, _ = proc.communicate(timeout=20)
    first_data = json.loads(out)["data"]
    assert first_data["promoted"] is False
    assert first_data.get("superseded_by_newer_run") is True
    at_end = _call(r, "release-check", "--task-id", "x", env=env)
    assert at_end["ready"] is False
    assert at_end["verification_state"] == "failed"


# --- V-E & V-F: Independent collection, space params, strict XPASS, conflicting counts, Node TAP ---

@pytest.mark.parametrize(
    "title,source,required,argv,expect_ready",
    [
        (
            "skipped_qualified",
            'import pytest\nclass TestA:\n    def test_ok(self): pytest.skip("skip")\nclass TestB:\n    def test_ok(self): assert True\n',
            "tests/test_x.py::TestA::test_ok",
            None,
            False,
        ),
        (
            "same_name_positive",
            'import pytest\nclass TestA:\n    def test_ok(self): pytest.skip("skip")\nclass TestB:\n    def test_ok(self): assert True\n',
            "tests/test_x.py::TestB::test_ok",
            None,
            True,
        ),
        (
            "deselected_file_member",
            "def test_ok(): assert True\ndef test_missing(): assert False\n",
            "tests/test_x.py",
            ["pytest", "-v", "tests/test_x.py", "-k", "test_ok"],
            False,
        ),
        (
            "deselected_parameter",
            'import pytest\n@pytest.mark.parametrize("n",[1,2])\ndef test_case(n): assert n==1\n',
            "tests/test_x.py::test_case",
            ["pytest", "-v", "tests/test_x.py::test_case[1]"],
            False,
        ),
        (
            "xpass_and_pass",
            'import pytest\ndef test_ok(): assert True\n@pytest.mark.xfail(reason="review")\ndef test_extra(): assert True\n',
            "tests/test_x.py",
            None,
            False,
        ),
        (
            "space_in_parameter",
            'import pytest\n@pytest.mark.parametrize("item",["late entry"])\ndef test_item(item): assert item\n',
            "tests/test_x.py::test_item[late entry]",
            None,
            True,
        ),
        (
            "filtered_alias",
            "class TestA:\n    def test_ok(self): assert True\nclass TestB:\n    def test_ok(self): assert False\n",
            "test_ok",
            ["pytest", "-v", "tests/test_x.py::TestA::test_ok"],
            False,
        ),
        (
            "conflicting_result",
            "def test_ok(): assert True\n",
            "tests/test_x.py::test_ok",
            [
                sys.executable,
                "-c",
                'print("GISTATLAS_TEST_COUNT=1");print("GISTATLAS_TEST_RESULT=tests/test_x.py::test_ok:passed");print("GISTATLAS_TEST_RESULT=tests/test_x.py::test_other:passed")',
            ],
            False,
        ),
    ],
)
def test_ve_runner_collection_and_reconciliation(
    tmp_path: Path,
    title: str,
    source: str,
    required: str,
    argv: list[str] | None,
    expect_ready: bool,
) -> None:
    env = _disposable_env(tmp_path)
    r = _prepare(tmp_path, test_src=source, profiles={"sample": argv} if argv else None, env=env)
    _call(r, "plan", "--task-id", "x", "--goal", title, "--path", "source.py", "--test", required, env=env)
    v = _call(r, "verify", "--task-id", "x", "--profile", "sample" if argv else "pytest", env=env)
    rel = _call(r, "release-check", env=env)
    assert v["promoted"] is expect_ready, f"{title}: verify={v}"
    assert rel["ready"] is expect_ready, f"{title}: release={rel}"


def test_vf_node_structured_test_runner(tmp_path: Path) -> None:
    env = _disposable_env(tmp_path)
    r = _prepare(tmp_path, env=env)
    (r / "tests" / "seat.test.js").write_text('const test = require("node:test"); test("seat", () => {});\n', encoding="utf-8")
    _call(r, "sync", env=env)
    _call(r, "plan", "--task-id", "x", "--goal", "Node test", "--path", "source.py", "--test", "tests/seat.test.js", env=env)
    v = _call(r, "verify", "--task-id", "x", "--profile", "node-test", env=env)
    rel = _call(r, "release-check", env=env)
    assert v["promoted"] is True, f"node verify={v}"
    assert rel["ready"] is True, f"node release={rel}"
    assert rel["tests_passed"] >= 1


# --- G-A & G-B: Generation staging, pre-publish cache, and overlapping sync CAS ---

def test_ga_gb_generation_coherence_and_cas(tmp_path: Path) -> None:
    env = _disposable_env(tmp_path)
    r = _prepare(tmp_path, env=env)
    c0 = json.loads((r / ".gistatlas" / "CURRENT.json").read_text(encoding="utf-8"))
    live_map = r / ".gistatlas" / c0["map_path"]
    old_bytes = live_map.read_bytes()

    # Same-ID interruption must never mutate live reader files
    with patch.object(sync, "render_project_map", side_effect=OSError("map write interrupted")):
        try:
            sync.run_scan_or_sync(r, full=True)
        except OSError:
            pass
    assert live_map.read_bytes() == old_bytes
    assert _call(r, "validate", env=env)["exit"] == 0

    # Overlapping sync: older finishes after newer -> CURRENT.json stays on newer
    (r / "source.py").write_text("def first(v): return v\n", encoding="utf-8")
    real_render = sync.render_project_map
    newer: dict = {}

    def nested(*args, **kwargs):
        if not newer:
            (r / "source.py").write_text("def second(v): return v\n", encoding="utf-8")
            newer.update(_call(r, "sync", env=env))
        return real_render(*args, **kwargs)

    with patch.object(sync, "render_project_map", side_effect=nested):
        older = sync.run_scan_or_sync(r, full=False)

    final_c = json.loads((r / ".gistatlas" / "CURRENT.json").read_text(encoding="utf-8"))
    assert final_c["snapshot_id"] == newer["snapshot_id"]
    assert final_c["snapshot_id"] != older["snapshot_id"]
    assert _call(r, "validate", env=env)["exit"] == 0


# --- C-A..C-E: Context attempt atomicity, universal bounded serializer, strict MCP types, expand handle ---

def _tok(text: str) -> int:
    from tiktoken import get_encoding
    return len(get_encoding("o200k_base").encode_ordinary(text))


def _run_ctx(repo: Path, budget: object, *args: str, env: dict[str, str] | None = None, task: str = "x", request: str = "Review add in source.py") -> dict:
    p = subprocess.run(
        ["gistatlas", "context", "--repo", str(repo), "--request", request, "--task-id", task, "--budget", str(budget), *args],
        text=True, capture_output=True, env=env, timeout=25,
    )
    return {"exit": p.returncode, "stdout_tok": _tok(p.stdout), "stderr_tok": _tok(p.stderr), "stdout": p.stdout, "stderr": p.stderr}


def _run_mcp_budgets(repo: Path, values: list[tuple[object, bool]], env: dict[str, str] | None = None) -> list[dict]:
    frames = [
        {"jsonrpc": "2.0", "method": "initialize", "id": 1},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "method": "tools/list", "id": 2},
    ]
    for idx, (b, h) in enumerate(values, 3):
        frames.append({
            "jsonrpc": "2.0", "method": "tools/call", "id": idx,
            "params": {"name": "gistatlas_context", "arguments": {"repo": str(repo), "request": "Check add in source.py", "historical": h, "budget": b}},
        })
    out = subprocess.run(
        ["gistatlas", "mcp","--root",str(repo)], capture_output=True, text=True,
        input="".join(json.dumps(x) + "\n" for x in frames), timeout=25, check=True, env=env,
    )
    results = []
    for line in out.stdout.splitlines():
        f = json.loads(line)
        if f["id"] <= 2:
            continue
        data = f["result"]
        txt = data["content"][0]["text"]
        results.append({"requested": values[f["id"] - 3], "isError": data.get("isError", False), "tokens": _tok(txt), "text": txt})
    return results


def test_ca_retry_clears_stale_impact_and_interrupted_pair_preserves_coherence(tmp_path: Path) -> None:
    from gistatlas.retrieval import context as ctx

    env = _disposable_env(tmp_path)
    r = _prepare(tmp_path, env=env)
    before = _run_ctx(r, 1200, env=env)
    assert before["exit"] == 0
    imp1 = _call(r, "impact", "--task-id", "x", env=env)
    assert imp1["exit"] == 0

    # Failed retry with budget=1 MUST clear stale impact.json across impact, handoff, and render!
    fail = _run_ctx(r, 1, request="Review another task", env=env)
    assert fail["exit"] != 0
    assert fail["stdout_tok"] <= 1
    cdir = r / ".gistatlas" / "changes" / "x"
    assert list(cdir.glob("context.*")) == []
    assert not (cdir / "impact.json").exists()
    assert _call(r, "impact", "--task-id", "x", env=env)["exit"] != 0
    ho = _call(r, "handoff", "--task-id", "x", env=env)
    assert ho.get("impact") is None
    at = _render_data(r, "x", env=env)
    assert at["impact_pack"] is None
    assert at["impact_stale_notice"]

    # Interrupted pair write MUST keep LATEST_ATTEMPT, context.json, and context.md on the previous attempt!
    good = _run_ctx(r, 1400, env=env)
    assert good["exit"] == 0
    prev_att = json.loads(good["stdout"])["data"]["attempt_id"]
    real_write = ctx._atomic_write_text

    def fail_on_md(path: Path, data: str) -> None:
        if path == cdir / "context.md":
            raise OSError("simulated interruption")
        return real_write(path, data)

    with patch.object(ctx, "_atomic_write_text", side_effect=fail_on_md):
        err_code, err_res = ctx.build_context_pack(r, task_id="x", request="New request for add", budget=1300)
        assert err_code != 0
        assert "simulated interruption" in str(err_res.get("error", ""))

    ref = json.loads((cdir / "LATEST_ATTEMPT.json").read_text(encoding="utf-8"))
    js = json.loads((cdir / "context.json").read_text(encoding="utf-8"))
    md_hdr = (cdir / "context.md").read_text(encoding="utf-8").splitlines()[0]
    assert ref["attempt_id"] == prev_att
    assert js["attempt_id"] == prev_att
    assert prev_att in md_hdr


def test_cb_universal_bounded_serializer_and_strict_mcp_types(tmp_path: Path) -> None:
    env = _disposable_env(tmp_path)
    r = _prepare(tmp_path, env=env)

    # Strict MCP budget type validation (reject bool, float, str, None, <=0)
    mcp_res = _run_mcp_budgets(
        r,
        [(0, False), (1, False), (420.5, False), ("420", False), (True, False), (None, False), ("bad", False)],
        env=env,
    )
    for item in mcp_res:
        assert item["isError"] is True, f"Expected isError for {item}"
        b = item["requested"][0]
        if isinstance(b, int) and not isinstance(b, bool) and b > 0:
            assert item["tokens"] <= b
        else:
            assert item["tokens"] == 0

    # Corrupt CURRENT.json MUST still obey budget=1 and budget=0 on CLI and MCP!
    r2 = _prepare(tmp_path / "c2", env=env)
    (r2 / ".gistatlas" / "CURRENT.json").write_text("{", encoding="utf-8")
    assert _run_ctx(r2, 1, env=env)["stdout_tok"] <= 1
    assert _run_ctx(r2, 0, env=env)["stdout_tok"] == 0
    for item in _run_mcp_budgets(r2, [(1, False), (0, False)], env=env):
        assert item["isError"] is True
        assert item["tokens"] <= item["requested"][0]

    # Unwritable .gistatlas/changes (OSError) MUST still obey budget=1 and budget=0!
    r3 = _prepare(tmp_path / "c3", env=env)
    (r3 / ".gistatlas" / "changes").write_text("unavailable", encoding="utf-8")
    assert _run_ctx(r3, 1, env=env)["stdout_tok"] <= 1
    assert _run_ctx(r3, 0, env=env)["stdout_tok"] == 0

    # Unrelated query MUST NOT fabricate files!
    unrel = _call(r, "context", "--task-id", "z", "--request", "Update the unknown submarine_tax statement for regional accounting", "--budget", "1500", env=env)
    assert unrel["must_read"] == []
    assert unrel["readiness"] == "needs_discovery"


def test_ce_compact_agent_view_and_expand_handle(tmp_path: Path) -> None:
    env = _disposable_env(tmp_path)
    r = _prepare(tmp_path, env=env)
    (r / "extra.py").write_text("from source import add\n" + ("# padding line\n" * 60) + "def use_add(x): return add(x, 1)\n", encoding="utf-8")
    _call(r, "sync", env=env)

    # Tiny budget forces handle emission; expand delivers remaining files within budget
    p1 = subprocess.run(
        ["gistatlas", "context", "--repo", str(r), "--task-id", "e1", "--request", "Review add in source.py", "--budget", "90", "--view", "agent"],
        capture_output=True, text=True, env=env, timeout=25,
    )
    assert p1.returncode == 0
    assert _tok(p1.stdout) <= 90
    m = re.search(r"handle=(h_[0-9a-f]+)", p1.stdout)
    assert m is not None
    handle_id = m.group(1)

    p2 = subprocess.run(
        ["gistatlas", "expand", "--repo", str(r), "--handle", handle_id, "--budget", "600"],
        capture_output=True, text=True, env=env, timeout=25,
    )
    assert p2.returncode == 0
    assert _tok(p2.stdout) <= 600
    assert "@ " in p2.stdout


# ---------------------------------------------------------------------------
# Phase 3 (A-A .. A-E): Offline Bilingual Owner Atlas Browser Verification
# ---------------------------------------------------------------------------

def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "gistatlas", *args],
        capture_output=True,
        text=True,
        timeout=60,
    )


def _find_chromium() -> str | None:
    import shutil
    for cand in (
        os.environ.get("CHROMIUM_PATH"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        shutil.which("google-chrome"),
    ):
        if cand and Path(cand).is_file():
            return cand
    return None


def _build_workshop_repo(repo: Path) -> None:
    files = {
        "app/__init__.py": "",
        "app/booking.py": (
            "class QueueClosed(Exception):\n    pass\n\n"
            "def reserve(is_open):\n"
            "    if not is_open:\n"
            '        raise QueueClosed("internal diagnostic: queue window inactive")\n'
            '    return "reserved"\n'
        ),
        "app/responses.py": (
            "import json\nfrom pathlib import Path\n"
            "from app.booking import QueueClosed, reserve\n\n"
            "def handle_reservation(is_open, locale):\n"
            "    try:\n"
            '        return {"status": 200, "message": reserve(is_open)}\n'
            "    except QueueClosed:\n"
            '        key = "errors.queue_closed"\n'
            '        locale_file = Path(__file__).resolve().parents[1] / "locales" / f"{locale}.json"\n'
            '        catalog = json.loads(locale_file.read_text(encoding="utf-8"))\n'
            '        return {"status": 409, "message": catalog[key], "code": key}\n\n'
            "def register(router):\n"
            '    router.add_route("POST", "/workshop/reservations", handle_reservation)\n'
        ),
        "locales/fa.json": json.dumps({"errors.queue_closed": "صف رزرو امروز تکمیل شده است."}, ensure_ascii=False) + "\n",
        "locales/en.json": json.dumps({"errors.queue_closed": "Reservations are closed for today."}, ensure_ascii=False) + "\n",
        "tests/test_reservation.py": (
            "import unittest\nfrom app.responses import handle_reservation\n\n"
            "class TestReservation(unittest.TestCase):\n"
            "    def test_closed_fa(self):\n"
            "        result = handle_reservation(False, 'fa')\n"
            "        self.assertEqual(result['status'], 409)\n"
            "        self.assertEqual(result['code'], 'errors.queue_closed')\n"
            "        self.assertEqual(result['message'], 'صف رزرو امروز تکمیل شده است.')\n"
            "    def test_closed_en(self):\n"
            "        result = handle_reservation(False, 'en')\n"
            "        self.assertEqual(result['status'], 409)\n"
            "        self.assertEqual(result['message'], 'Reservations are closed for today.')\n"
            "    def test_open(self):\n"
            "        self.assertEqual(handle_reservation(True, 'fa'), {'status': 200, 'message': 'reserved'})\n"
        ),
    }
    for rel, content in files.items():
        fp = repo / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")


def _extract_atlas_payload(html_path: Path) -> dict:
    import base64
    import re
    raw = html_path.read_text(encoding="utf-8")
    m = re.search(r'<script[^>]+id="gistatlas-data"[^>]*>([^<]+)</script>', raw)
    assert m, "gistatlas-data payload missing"
    return json.loads(base64.b64decode(m.group(1)))


def test_v4_atlas_aa_ad_diverging_branches_and_missing_locale(tmp_path: Path) -> None:
    """A-A & A-D: Diverging branch journeys exclude QueueClosed from linear .step-chip; lost_fa shows explicit missing locale notice."""
    from playwright.sync_api import sync_playwright

    workshop = tmp_path / "workshop"
    _build_workshop_repo(workshop)
    assert _cli("scan", "--repo", str(workshop), "--full").returncode == 0
    html_full = tmp_path / "workshop.html"
    assert _cli("render", "--repo", str(workshop), "--output", str(html_full)).returncode == 0

    lost_fa = tmp_path / "lost_fa"
    _build_workshop_repo(lost_fa)
    (lost_fa / "locales/fa.json").unlink()
    assert _cli("scan", "--repo", str(lost_fa), "--full").returncode == 0
    html_lost = tmp_path / "lost_fa.html"
    assert _cli("render", "--repo", str(lost_fa), "--output", str(html_lost)).returncode == 0

    exe = _find_chromium()
    screens = Path("/tmp/v4_screens")
    screens.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=exe, args=["--no-sandbox"])
        ctx = browser.new_context(offline=True, viewport={"width": 1440, "height": 1000}, reduced_motion="reduce")
        page = ctx.new_page()
        page_errors = []
        reqs = []
        page.on("pageerror", lambda e: page_errors.append(str(e)))
        page.on("request", lambda r: reqs.append(r.url))

        page.set_content(html_full.read_text(encoding="utf-8"), wait_until="load")
        page.locator('button[data-dest="journeys"]').click()
        step_titles = [t.splitlines()[0] for t in page.locator(".step-chip").all_inner_texts()]
        assert not any("QueueClosed" in t for t in step_titles), f"QueueClosed leaked into linear steps: {step_titles}"
        branch_txt = page.locator(".branch-split").first.inner_text()
        assert "HTTP 200" in branch_txt and "HTTP 409" in branch_txt
        assert "صف رزرو امروز تکمیل شده است." in branch_txt
        assert "Reservations are closed for today." in branch_txt
        page.screenshot(path=str(screens / "v4-journey-branches-fa.png"))

        # Focus retention on #sim-select (A-C)
        page.locator('button[data-dest="errors"]').click()
        opts = page.locator("#sim-select option").all_text_contents()
        q_idx = next(i for i, s in enumerate(opts) if s.startswith("QueueClosed "))
        page.locator("#sim-select").select_option(str(q_idx))
        assert page.evaluate("document.activeElement && document.activeElement.id") == "sim-select"

        # A-D: lost_fa shows explicit missing FA notice in both journeys and errors when switched to FA
        page.goto("about:blank")
        page.set_content(html_lost.read_text(encoding="utf-8"), wait_until="load")
        page.locator("#lang-toggle").click()
        page.locator('button[data-dest="journeys"]').click()
        page.screenshot(path=str(screens / "v4-lost-fa-notice.png"))
        lost_branch = page.locator(".branch-err").first.inner_text()
        assert page.locator('.branch-err [data-missing-locale="fa"]').count() >= 1, lost_branch
        assert "FA" in lost_branch and "EN" in lost_branch
        page.locator('button[data-dest="errors"]').click()
        assert page.locator('.sim-pane-user [data-missing-locale="fa"]').count() >= 1

        assert len(reqs) == 0, f"Unexpected network requests: {reqs}"
        assert len(page_errors) == 0, f"Page errors: {page_errors}"
        ctx.close()
        browser.close()


def test_v4_atlas_ab_ac_ae_folders_counts_lines_escape_and_mobile(tmp_path: Path) -> None:
    """A-B, A-C, A-E: Full parent folder grouping, distinct caller vs file counts, call-site line 4, Escape collapse, lang-toggle preservation, 320px/390px zero overflow."""
    from playwright.sync_api import sync_playwright

    examples = [
        ("twolevel", ["addons/mod_a", "addons/mod_b"], 1, "addons/mod_a", 4, 4, 2),
        ("threelevel", ["src/areas/alpha", "src/areas/beta"], 1, "src/areas/alpha", 4, 4, 2),
        ("multisymbol", ["root"], 2, "root", 4, 2, 1),
    ]
    htmls: dict[str, Path] = {}
    for name, dirs, funcs, *_ in examples:
        repo = tmp_path / name
        (repo / "system_shared").mkdir(parents=True)
        (repo / "system_shared/validation.py").write_text("def normalize(value):\n    return abs(value)\n", encoding="utf-8")
        for j, dn in enumerate(dirs):
            for i in range(2):
                f = repo / dn / f"component_{j}_{i}.py"
                f.parent.mkdir(parents=True, exist_ok=True)
                body = "from system_shared.validation import normalize\n" + "".join(
                    f"\ndef action_{j}_{i}_{h}(value):\n    return normalize(value)\n" for h in range(funcs)
                )
                f.write_text(body, encoding="utf-8")
        assert _cli("scan", "--repo", str(repo), "--full").returncode == 0
        out = tmp_path / f"{name}.html"
        assert _cli("render", "--repo", str(repo), "--output", str(out)).returncode == 0
        htmls[name] = out

    exe = _find_chromium()
    screens = Path("/tmp/v4_screens")
    screens.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=exe, args=["--no-sandbox"])
        ctx = browser.new_context(offline=True, viewport={"width": 1440, "height": 1000}, reduced_motion="reduce")
        page = ctx.new_page()
        page_errors = []
        page.on("pageerror", lambda e: page_errors.append(str(e)))

        for name, _dirs, _funcs, expected_folder, exp_callers, exp_files, exp_mods in examples:
            page.goto("about:blank")
            page.set_content(htmls[name].read_text(encoding="utf-8"), wait_until="load")
            page.locator('button[data-dest="system_map"]').click()
            page.locator("#search-box").fill("system_shared.validation.normalize")

            summary = page.locator("#hub-summary-card")
            assert summary.get_attribute("data-total-callers") == str(exp_callers), name
            assert summary.get_attribute("data-total-files") == str(exp_files), name
            assert summary.get_attribute("data-total-modules") == str(exp_mods), name
            first_folder = page.locator("[data-hub-folder]").first.get_attribute("data-hub-folder")
            assert first_folder == expected_folder, f"{name}: got {first_folder}, expected {expected_folder}"

            # Expand with Enter, check call-site line :4, check focus retention
            folder_btn = page.locator("[data-hub-folder]").first
            folder_btn.press("Enter")
            assert page.locator(".hub-member-btn").count() >= 2
            first_cit = page.locator(".hub-member-btn").first.inner_text()
            assert first_cit.endswith(":4"), f"{name}: expected call-site :4, got {first_cit}"
            assert folder_btn.evaluate("n => document.activeElement === n")

            if name == "multisymbol":
                assert page.locator(".hub-member-btn").count() == 4
                page.screenshot(path=str(screens / "v4-hub-multisymbol.png"))

            # Lang toggle preserves search query, expanded folder, and selection
            page.locator(".orb-chip-strip button").filter(has_text="normalize").first.press("Enter")
            page.locator("#lang-toggle").click()
            assert page.locator("#search-box").input_value() == "system_shared.validation.normalize"
            assert page.locator(".hub-member-btn").count() >= 2
            assert "normalize" in page.locator("#detail-body").inner_text()

            # Escape collapses expanded folder cleanly (A-C)
            page.locator("[data-hub-folder]").first.press("Escape")
            assert page.locator(".hub-member-btn").count() == 0

            # Verify full role_en count (not sliced to 6)
            data = _extract_atlas_payload(htmls[name])
            hub_node = next(n for n in data["nodes"] if n["qualified_name"] == "system_shared.validation.normalize")
            assert f"({exp_callers} incoming caller" in hub_node["role_en"], hub_node["role_en"]

        ctx.close()

        # A-E: Mobile 390px and 320px zero horizontal overflow
        for w, h in ((390, 844), (320, 750)):
            mctx = browser.new_context(offline=True, viewport={"width": w, "height": h}, is_mobile=True, has_touch=True, reduced_motion="reduce")
            mp = mctx.new_page()
            mp.on("pageerror", lambda e: page_errors.append(str(e)))
            mp.set_content(htmls["threelevel"].read_text(encoding="utf-8"), wait_until="load")
            for dest in ("overview", "journeys", "system_map", "errors", "changes"):
                mp.locator(f'button[data-dest="{dest}"]').click()
                if dest == "system_map":
                    mp.locator("#search-box").fill("system_shared.validation.normalize")
                    mp.locator("[data-hub-folder]").first.tap()
                    if w == 390:
                        mp.screenshot(path=str(screens / "v4-mobile-390-hub.png"))
                overflow = mp.evaluate("document.documentElement.scrollWidth - innerWidth")
                assert overflow <= 0, f"Horizontal overflow {overflow}px at {w}x{h} on {dest}"
            mctx.close()

        assert len(page_errors) == 0, f"Page errors: {page_errors}"
        browser.close()
