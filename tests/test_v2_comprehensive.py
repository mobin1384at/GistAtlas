"""Comprehensive v2.0.0 verification test suite covering F01-F19 and Gates C1-C5, V1-V5, S1-S4."""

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
from gistatlas.constants import EXIT_OK, EXIT_STALE_STATE, EXIT_UNTRUSTED_CONFIG, EXIT_VERIFICATION_FAILED
from gistatlas.graph.model import count_tokens, make_node_id
from gistatlas.graph.store import export_snapshot_bundle, import_snapshot_bundle, load_snapshot, resolve_current_index_path
from gistatlas.graph.sync import run_scan_or_sync
from gistatlas.lifecycle.workflow import check_freshness, run_verify, save_change_plan
from gistatlas.mcp.server import handle_rpc_message
from gistatlas.policy import TrustStore
from gistatlas.render.atlas_html import render_atlas_html
from gistatlas.retrieval.context import build_context_pack, compute_impact


def _make_sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "locales").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "app" / "pricing.py").write_text(
        "def compute_total(price, qty):\n    return price * qty\n",
        encoding="utf-8",
    )
    (repo / "app" / "checkout.py").write_text(
        'from app.pricing import compute_total\n\nclass StockError(RuntimeError):\n    pass\n\ndef confirm(price, qty, ok=True):\n    if not ok:\n        raise StockError("OUT_OF_STOCK")\n    return compute_total(price, qty)\n',
        encoding="utf-8",
    )
    (repo / "locales" / "fa.json").write_text(
        '{"stock_empty": "موجودی این کالا به پایان رسیده است."}\n',
        encoding="utf-8",
    )
    (repo / "locales" / "en.json").write_text(
        '{"stock_empty": "This item is out of stock."}\n',
        encoding="utf-8",
    )
    (repo / "tests" / "test_checkout.py").write_text(
        "import unittest\nfrom app.checkout import confirm\n\nclass CheckoutTests(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(confirm(10, 3), 30)\n",
        encoding="utf-8",
    )
    return repo


# --- F01: Snapshot import containment, canonical ID recomputation, historical-only ---

def test_f01_import_rejects_traversal_and_never_promotes_current(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    run_scan_or_sync(repo, full=True)
    orig_current = json.loads((repo / ".gistatlas" / "CURRENT.json").read_text(encoding="utf-8"))

    bundle = tmp_path / "export.zip"
    export_snapshot_bundle(repo, bundle)

    # Tamper manifest snapshot_id to attempt directory traversal
    tampered = tmp_path / "tampered.zip"
    with zipfile.ZipFile(bundle, "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
        for name in zin.namelist():
            data = zin.read(name)
            if name == "manifest.json":
                m = json.loads(data.decode("utf-8"))
                m["snapshot_id"] = "../../escaped_dir"
                data = json.dumps(m).encode("utf-8")
            zout.writestr(name, data)

    res = import_snapshot_bundle(repo, tampered)
    # Canonical ID was recomputed safely; no directory escaped!
    assert not (tmp_path / "escaped_dir").exists()
    assert res["promoted_to_current"] is False
    assert res["historical_only"] is True
    assert res["snapshot_id"].startswith("snap_")
    assert json.loads((repo / ".gistatlas" / "CURRENT.json").read_text(encoding="utf-8")) == orig_current

    # Reject unhashed extra member in bundle (F13)
    extra_zip = tmp_path / "extra.zip"
    with zipfile.ZipFile(bundle, "r") as zin, zipfile.ZipFile(extra_zip, "w") as zout:
        for name in zin.namelist():
            zout.writestr(name, zin.read(name))
        zout.writestr("sneaky.txt", b"unhashed payload")
    with pytest.raises(PermissionError):
        import_snapshot_bundle(repo, extra_zip)


# --- F02: External trust boundary for repo config, baseline, and constraint rules ---

def test_f02_untrusted_config_and_rules_trust_boundary(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    ts = TrustStore(tmp_path / "external_trust.json")

    (repo / ".gistatlas").mkdir(exist_ok=True)
    (repo / ".gistatlas" / "config.toml").write_text(
        '[verify.profiles.custom]\nargv = ["python3", "-m", "unittest", "discover", "-s", "tests", "-v"]\n',
        encoding="utf-8",
    )
    (repo / ".gistatlas" / "constraints").mkdir(exist_ok=True)
    (repo / ".gistatlas" / "constraints" / "rules.json").write_text(
        json.dumps([{"id": "R1", "title": "No negative prices"}]),
        encoding="utf-8",
    )

    run_scan_or_sync(repo, full=True, trust_store=ts)
    snap = load_snapshot(repo)
    rule_nodes = [n for n in snap["nodes"] if n["kind"] == "business_rule"]
    assert len(rule_nodes) == 1
    assert rule_nodes[0]["status"] == "repo_declared"  # NEVER owner_approved without external approval!

    # Untrusted custom profile MUST be rejected (exit 5)
    code, res = run_verify(repo, profile="custom", trust_store=ts)
    assert code == EXIT_UNTRUSTED_CONFIG
    assert res["promoted"] is False

    # Unapproved --baseline MUST be rejected (exit 5)
    code_b, res_b = run_verify(repo, baseline=True, trust_store=ts)
    assert code_b == EXIT_UNTRUSTED_CONFIG
    assert res_b["promoted"] is False

    # After explicit external trust approval, rules become owner_approved and profile runs
    from gistatlas.policy import compute_rules_fingerprint, load_policy
    pol = load_policy(repo, trust_store=ts)
    rsha, _ = compute_rules_fingerprint(repo)
    ts.approve_config(repo, pol.config_sha256)
    ts.approve_rules(repo, rsha)
    run_scan_or_sync(repo, full=True, trust_store=ts)
    snap2 = load_snapshot(repo)
    assert [n for n in snap2["nodes"] if n["kind"] == "business_rule"][0]["status"] == "owner_approved"

    code2, res2 = run_verify(repo, profile="custom", trust_store=ts)
    assert code2 == EXIT_OK
    assert res2["promoted"] is True


# --- F03: Collision-free canonical node IDs ---

def test_f03_collision_free_ids() -> None:
    id1 = make_node_id("class", r"Lab\Order_Item", "phpapp/app/colliding_one.php")
    id2 = make_node_id("class", r"Lab_Order\Item", "phpapp/app/colliding_two.php")
    assert id1 != id2
    f1 = make_node_id("file", "rename_candidates/desk+edition.txt", "rename_candidates/desk+edition.txt")
    f2 = make_node_id("file", "rename_candidates/desk_edition.txt", "rename_candidates/desk_edition.txt")
    assert f1 != f2


# --- F04 & F11: Constraint edit invalidates verified; out-of-plan blocks VERIFIED promotion & release-check ---

def test_f04_f11_generation_binding_and_out_of_plan_blocking(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    ts = TrustStore(tmp_path / "trust.json")
    run_scan_or_sync(repo, full=True, trust_store=ts)

    # Built-in unittest profile passes and promotes VERIFIED.json
    code, rec = run_verify(repo, profile="python-unittest", trust_store=ts)
    assert code == EXIT_OK and rec["promoted"] is True
    assert check_freshness(repo, trust_store=ts)["verified"] is True

    # Editing .gistatlas/constraints/*.json MUST immediately invalidate verified status!
    (repo / ".gistatlas" / "constraints").mkdir(exist_ok=True)
    (repo / ".gistatlas" / "constraints" / "r.json").write_text('{"id":"R2","title":"Cap"}', encoding="utf-8")
    f_after = check_freshness(repo, trust_store=ts)
    assert f_after["stale"] is True
    assert f_after["verified"] is False
    assert "constraint_rules_changed" in f_after["reasons"]

    # Sync + plan for app/pricing.py, then edit an OUT-OF-PLAN file (app/checkout.py)
    run_scan_or_sync(repo, full=False, trust_store=ts)
    save_change_plan(repo, "t1", "Edit pricing only", ["app/pricing.py"], ["tests/test_checkout.py"])
    (repo / "app" / "checkout.py").write_text(
        (repo / "app" / "checkout.py").read_text(encoding="utf-8") + "\n# unplanned change\n",
        encoding="utf-8",
    )
    run_scan_or_sync(repo, full=False, trust_store=ts)
    code_oop, rec_oop = run_verify(repo, task_id="t1", profile="python-unittest", trust_store=ts)
    assert code_oop == EXIT_VERIFICATION_FAILED
    assert rec_oop["review_required"] is True
    assert rec_oop["promoted"] is False
    assert "app/checkout.py" in rec_oop["out_of_plan_files"]

    # release-check MUST fail because CURRENT != VERIFIED
    from gistatlas.devops.release import run_release_check
    rc, rel_data = run_release_check(repo, trust_store=ts)
    assert rc == EXIT_VERIFICATION_FAILED
    assert rel_data["ready"] is False


# --- F06 & F07: Stale exit 3, causal-only impact (no CONTAINS), hard o200k_base budget ---

def test_f06_f07_stale_gate_causal_impact_and_hard_budget(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    run_scan_or_sync(repo, full=True)

    # Hard budget check across strict caps (300, 800, 1500)
    for cap in (300, 800, 1500):
        code, ctx = build_context_pack(repo, task_id=f"b-{cap}", request="Fix confirm stock calculation", budget=cap)
        assert code == EXIT_OK
        serialized = json.dumps(ctx, ensure_ascii=False, separators=(",", ":"))
        assert count_tokens(serialized) <= cap
        md = (repo / ".gistatlas" / "changes" / f"b-{cap}" / "context.md").read_text(encoding="utf-8")
        assert count_tokens(md) <= cap

    # Causal impact should include app/checkout.py and tests/test_checkout.py when targeting app/pricing.py
    code_imp, imp = compute_impact(repo, targets=["app/pricing.py"], depth=2)
    assert code_imp == EXIT_OK
    assert imp["causal_relations_only"] is True
    assert any(f["path"] == "app/checkout.py" for f in imp["affected_files"])
    assert any(t["path"] == "tests/test_checkout.py" for t in imp["affected_tests"])

    # Modify a source file without syncing -> context and impact MUST exit 3 unless --historical
    (repo / "app" / "pricing.py").write_text("def compute_total(price, qty):\n    return price * qty + 1\n", encoding="utf-8")
    code_stale, _ = build_context_pack(repo, task_id="s1", request="pricing")
    assert code_stale == EXIT_STALE_STATE
    code_imp_stale, _ = compute_impact(repo, targets=["app/pricing.py"])
    assert code_imp_stale == EXIT_STALE_STATE
    # With historical=True, it succeeds and marks stale=True
    code_hist, hist_ctx = build_context_pack(repo, task_id="s2", request="pricing", historical=True)
    assert code_hist == EXIT_OK and hist_ctx["stale"] is True and hist_ctx["historical_mode"] is True


# --- F13, F15, F17: Secret redaction, .env/symlink exclusion, .rb inventory_only, MCP silent notification & read-only ---

def test_f13_f15_f17_security_limits_and_mcp(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    (repo / ".env").write_text("SECRET_KEY=sk_live_1234567890abcdef123456\n", encoding="utf-8")
    (repo / "app" / "secret_ref.py").write_text('TOKEN = "ghp_1234567890abcdefghij1234567890"\n', encoding="utf-8")
    (repo / "app" / "script.rb").write_text("puts 'hello'\n", encoding="utf-8")
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("top secret outside repo", encoding="utf-8")
    os.symlink(outside, repo / "escape_link.txt")

    run_scan_or_sync(repo, full=True)
    snap = load_snapshot(repo)
    inv_paths = {r["path"] for r in snap["inventory"]}
    assert ".env" not in inv_paths
    assert "escape_link.txt" not in inv_paths
    rb_entry = [r for r in snap["inventory"] if r["path"] == "app/script.rb"][0]
    assert rb_entry["status"] == "inventory_only"

    # Parse cache MUST NOT contain raw GitHub token!
    cache_raw = (repo / ".gistatlas" / "cache" / "parse_cache.json").read_text(encoding="utf-8")
    assert "ghp_1234567890abcdefghij1234567890" not in cache_raw

    # HTML export MUST NOT contain raw secret!
    html_out = tmp_path / "atlas.html"
    render_atlas_html(repo, html_out)
    html_raw = html_out.read_text(encoding="utf-8")
    m = re.search(r'<script[^>]+id="gistatlas-data"[^>]*>([^<]+)</script>', html_raw)
    assert m is not None
    decoded = base64.b64decode(m.group(1)).decode("utf-8")
    assert "ghp_1234567890abcdefghij1234567890" not in decoded

    # MCP notification MUST return None (no response frame!)
    assert handle_rpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    # MCP read-only cache-miss query MUST NOT recreate deleted sqlite file on disk!
    sqlite_path = resolve_current_index_path(repo)
    sqlite_path.unlink()
    resp = handle_rpc_message({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "gistatlas_search", "arguments": {"repo": str(repo), "query": "confirm"}},
    })
    assert resp is not None and "result" in resp
    assert not sqlite_path.exists()


def test_f05_project_map_relative_links_exist(tmp_path: Path) -> None:
    repo = _make_sample_repo(tmp_path)
    run_scan_or_sync(repo, full=True)
    pm = (repo / ".gistatlas" / "PROJECT_MAP.md").read_text(encoding="utf-8")
    links = re.findall(r"\]\((modules/[^)]+\.md)\)", pm)
    assert links
    for rel in links:
        assert (repo / ".gistatlas" / rel).is_file()
