"""GistAtlas v1.0.0 command-line interface with universal final bounded serialization."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

from gistatlas.constants import (
    DEFAULT_CONTEXT_BUDGET,
    EXIT_ERROR,
    EXIT_INSUFFICIENT_BUDGET,
    EXIT_OK,
    EXIT_POLICY_VIOLATION,
    EXIT_STALE_STATE,
    VERSION,
)
from gistatlas.devops.release import run_release_check
from gistatlas.graph.model import (
    count_tokens,
    count_tokens_safe_upper_bound,
    get_tokenizer_info,
    is_exact_tokenizer_available,
)
from gistatlas.graph.store import (
    export_snapshot_bundle,
    import_snapshot_bundle,
    load_snapshot,
    resolve_current_index_path,
)
from gistatlas.graph.sync import run_scan_or_sync
from gistatlas.index.sqlite_index import query_fts_index
from gistatlas.lifecycle.workflow import (
    check_freshness,
    close_change_plan,
    generate_handoff,
    run_verify,
    save_change_plan,
)
from gistatlas.mcp.server import serve_stdio, _concise_status
from gistatlas.metrics.benchmark import run_benchmark
from gistatlas.policy import TrustStore, compute_rules_fingerprint, load_policy, sha256_bytes
from gistatlas.render.atlas_html import render_atlas_html
from gistatlas.retrieval.context import (
    _render_context_markdown,
    build_context_pack,
    compute_impact,
    expand_context_handle,
    validate_budget_value,
)


def _emit(
    fmt: str,
    status: str,
    data: Any,
    diagnostics: list[str] | None = None,
    *,
    compact: bool = False,
) -> None:
    if fmt == "json":
        payload: dict[str, Any] = {"tool_version": VERSION, "status": status, "data": data}
        if diagnostics:
            payload["diagnostics"] = diagnostics
        if compact:
            print(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
        else:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(data, ensure_ascii=False, indent=2))


def _emit_bounded_cli(
    out_str: str,
    *,
    budget: Any,
    is_error: bool,
) -> None:
    """Universal final bounded serializer for budgeted CLI commands (context, expand).

    Guarantees agent-visible stdout NEVER exceeds `budget` tokens on ANY path (including cold cache,
    invalid budget, corrupt CURRENT.json, or OSError). Over-budget errors are routed strictly to stderr.
    """
    budget_int, b_err = validate_budget_value(budget)
    if b_err is not None or budget_int is None:
        sys.stderr.write(out_str)
        return
    tok_fn = (lambda t: count_tokens(t, strict=True)) if is_exact_tokenizer_available() else count_tokens_safe_upper_bound
    if tok_fn(out_str) <= budget_int:
        sys.stdout.write(out_str)
    else:
        sys.stderr.write(out_str)


def _check_chromium() -> dict[str, Any]:
    # Match the browser override used by the installed browser acceptance tests.
    candidates = [os.environ.get("CHROMIUM_PATH")]
    candidates.extend(shutil.which(cand) for cand in ("chromium", "chromium-browser", "google-chrome"))
    seen: set[str] = set()
    for path in candidates:
        if not path or path in seen:
            continue
        seen.add(path)
        try:
            proc = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=5, check=False)
            if proc.returncode == 0 and proc.stdout.strip():
                return {"available": True, "path": path, "version": proc.stdout.strip()}
        except (OSError, subprocess.TimeoutExpired):
            # An optional browser probe must not abort the entire doctor report.
            continue
    return {"available": False, "path": None, "version": None}


def _check_treesitter() -> dict[str, bool]:
    out: dict[str, bool] = {}
    for mod in ("tree_sitter", "tree_sitter_python", "tree_sitter_javascript", "tree_sitter_typescript", "tree_sitter_php"):
        try:
            __import__(mod)
            out[mod] = True
        except Exception:
            out[mod] = False
    return out


def _run_doctor() -> dict[str, Any]:
    _, tok_name = get_tokenizer_info()
    exact_tok = is_exact_tokenizer_available()
    chromium = _check_chromium()
    ts = _check_treesitter()
    all_ts = all(ts.values())
    tier = "FULL_LOCAL" if (exact_tok and chromium["available"] and all_ts) else ("CORE_LOCAL" if exact_tok else "DEGRADED_LOCAL")
    from importlib.metadata import distribution, PackageNotFoundError
    try:
        package=distribution("gistatlas")
        origin=json.loads(package.read_text("direct_url.json") or "{}")
        wheel_digest=origin.get("archive_info",{}).get("hashes",{}).get("sha256")
        installed=package.version
    except (PackageNotFoundError,ValueError,OSError):
        wheel_digest=installed=None
    return {
        "version": VERSION,
        "installed_version": installed,
        "executable": sys.executable,
        "module": str(Path(__file__).resolve()),
        "installation_archive_sha256": wheel_digest,
        "tokenizer_recovery": None if exact_tok else "Prepare o200k_base in TIKTOKEN_CACHE_DIR using the verified installer.",
        "capability_tier": tier,
        "python": sys.version.split()[0],
        "tokenizer": tok_name,
        "exact_tokenizer_available": exact_tok,
        "chromium": chromium,
        "tree_sitter": ts,
        "tree_sitter_complete": all_ts,
        "git_available": shutil.which("git") is not None,
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gistatlas", description=f"GistAtlas v{VERSION} — Codebase intelligence & bilingual owner atlas")
    p.add_argument("--version", action="version", version=f"gistatlas {VERSION}")
    sub = p.add_subparsers(dest="command", required=True)

    def add_common(sp: argparse.ArgumentParser, with_repo: bool = True) -> None:
        if with_repo:
            sp.add_argument("--repo", type=Path, default=Path("."))
        sp.add_argument("--format", choices=("json", "text"), default="json")
        sp.add_argument("--trust-store", type=Path, default=None)

    sp_init = sub.add_parser("init")
    add_common(sp_init)
    sp_init.add_argument("--full", action="store_true")

    sp_scan = sub.add_parser("scan")
    add_common(sp_scan)
    sp_scan.add_argument("--full", action="store_true")

    sp_sync = sub.add_parser("sync")
    add_common(sp_sync)
    sp_sync.add_argument("--full", action="store_true")

    sp_status = sub.add_parser("status")
    add_common(sp_status)
    sp_status.add_argument("--brief", action="store_true",help="Summarize current state and blockers without full receipts.")
    sp_status.add_argument("--task-id", default=None)

    sp_val = sub.add_parser("validate")
    add_common(sp_val)

    sp_ctx = sub.add_parser("context")
    add_common(sp_ctx)
    sp_ctx.add_argument("--task-id", default="default-task")
    sp_ctx.add_argument("--request", required=True)
    sp_ctx.add_argument("--budget", type=int, default=DEFAULT_CONTEXT_BUDGET)
    sp_ctx.add_argument("--seed", default=None)
    sp_ctx.add_argument("--reuse-stdin",action="store_true",help="Agent view only. Confirm previously delivered full source packets still visible in this session via stdin.")
    sp_ctx.add_argument("--view", choices=("full", "agent", "focus"), default="full")
    sp_ctx.add_argument("--historical", action="store_true")
    sp_ctx.add_argument("--read-only", action="store_true")
    sp_ctx.add_argument("--approximate-budget", action="store_true")

    sp_exp_ctx = sub.add_parser("expand")
    add_common(sp_exp_ctx)
    sp_exp_ctx.add_argument("--handle", required=True)
    sp_exp_ctx.add_argument("--budget", type=int, default=DEFAULT_CONTEXT_BUDGET)
    sp_exp_ctx.add_argument("--approximate-budget", action="store_true")

    sp_imp = sub.add_parser("impact")
    add_common(sp_imp)
    sp_imp.add_argument("--brief",action="store_true",help="Emit lossless [path,hop,reason] rows for agent use.")
    sp_imp.add_argument("--task-id", default=None)
    sp_imp.add_argument("--target", action="append", default=[])
    sp_imp.add_argument("--depth", type=int, default=2)
    sp_imp.add_argument("--historical", action="store_true")
    sp_imp.add_argument("--read-only", action="store_true")

    sp_plan = sub.add_parser("plan")
    add_common(sp_plan)
    sp_plan.add_argument("--task-id", required=True)
    sp_plan.add_argument("--goal", default="")
    sp_plan.add_argument("--path", action="append", dest="paths", default=[])
    sp_plan.add_argument("--test", action="append", dest="tests", default=[])
    sp_plan.add_argument("--close", action="store_true")
    sp_plan.add_argument("--supersede", action="store_true")

    sp_ver = sub.add_parser("verify")
    add_common(sp_ver)
    sp_ver.add_argument("--task-id", default=None)
    sp_ver.add_argument("--profile", default=None)
    sp_ver.add_argument("--baseline", action="store_true")
    sp_ver.add_argument("--exploratory", action="store_true")

    sp_hand = sub.add_parser("handoff")
    add_common(sp_hand)
    sp_hand.add_argument("--task-id", default=None)

    sp_rel = sub.add_parser("release-check")
    add_common(sp_rel)
    sp_rel.add_argument("--task-id", default=None)

    sp_ren = sub.add_parser("render")
    add_common(sp_ren)
    sp_ren.add_argument("--output", type=Path, required=True)
    sp_ren.add_argument("--compare-snapshot", default=None)
    sp_ren.add_argument("--task-id", default=None)
    sp_ren.add_argument("--lang", choices=("en", "fa"), default="en")

    sp_srch = sub.add_parser("search")
    add_common(sp_srch)
    sp_srch.add_argument("--query", required=True)
    sp_srch.add_argument("--limit", type=int, default=20)

    sp_exp = sub.add_parser("export")
    add_common(sp_exp)
    sp_exp.add_argument("--output", type=Path, required=True)
    sp_exp.add_argument("--snapshot-id", default=None)

    sp_impb = sub.add_parser("import")
    add_common(sp_impb)
    sp_impb.add_argument("--bundle", type=Path, required=True)

    sp_trust = sub.add_parser("trust")
    add_common(sp_trust)
    sp_trust.add_argument("action", choices=("approve-config", "approve-rules", "status"))

    sp_doc = sub.add_parser("doctor")
    add_common(sp_doc, with_repo=False)

    sp_bench = sub.add_parser("benchmark")
    add_common(sp_bench, with_repo=False)
    sp_bench.add_argument("--extra-files", type=int, default=80)

    p_mcp = sub.add_parser("mcp")
    p_mcp.add_argument("--root", default=None, help="Bind read-only MCP server to one authorized canonical root")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp":
        return serve_stdio(authorized_root=Path(args.root) if getattr(args, "root", None) else None)

    ts = TrustStore(args.trust_store) if getattr(args, "trust_store", None) else TrustStore()
    fmt = getattr(args, "format", "json")

    try:
        if args.command == "doctor":
            _emit(fmt, "ok", _run_doctor())
            return EXIT_OK

        if args.command == "benchmark":
            _emit(fmt, "ok", run_benchmark(extra_files=args.extra_files))
            return EXIT_OK

        repo = args.repo.resolve(strict=True)
        from gistatlas.security import check_state_tree
        try:
            check_state_tree(repo,getattr(args,"task_id",None))
        except ValueError as error:
            if args.command in ("context","expand"):
                _emit_bounded_cli("policy: "+str(error)+"\n",budget=args.budget,is_error=True)
            else:
                _emit(fmt,"error",{"error":str(error)})
            return EXIT_POLICY_VIOLATION

        if args.command in ("init", "scan"):
            data = run_scan_or_sync(repo, full=True, trust_store=ts)
            _emit(fmt, "ok", data)
            return EXIT_OK

        if args.command == "sync":
            data = run_scan_or_sync(repo, full=bool(args.full), trust_store=ts)
            _emit(fmt, "ok", data)
            return EXIT_OK

        if args.command == "validate":
            snap = load_snapshot(repo)
            snap_dir = snap["snapshot_dir"]
            manifest = snap["manifest"]
            hash_checks = {
                name: sha256_bytes((snap_dir / name).read_bytes()) == expected
                for name, expected in manifest.get("artifacts", {}).items()
            }
            node_ids = {n["id"] for n in snap["nodes"]}
            dangling = [e["id"] for e in snap["edges"] if e["from"] not in node_ids or e["to"] not in node_ids]
            ok = all(hash_checks.values()) and not dangling
            _emit(fmt, "ok" if ok else "error", {"valid": ok, "snapshot_id": manifest["snapshot_id"], "artifact_hashes": hash_checks, "dangling_edges": len(dangling)})
            return EXIT_OK if ok else EXIT_ERROR

        if args.command == "status":
            data = check_freshness(repo, trust_store=ts, task_id=args.task_id)
            _emit(fmt, "ok", _concise_status(data) if args.brief else data, compact=True)
            return EXIT_OK

        if args.command == "context":
            try:
                prior = ""
                if args.reuse_stdin:
                    if args.view != "agent" or args.historical:
                        raise ValueError("--reuse-stdin requires --view agent on a current snapshot")
                    prior = sys.stdin.buffer.read(1048577)
                    if len(prior)>1048576:
                        raise ValueError("Limit the session transcript to 1 MiB")
                    prior = prior.decode("utf-8")
                code, data = build_context_pack(
                    repo,
                    confirmed_text=prior,
                    task_id=args.task_id,
                    request=args.request,
                    budget=args.budget,
                    seed=args.seed,
                    historical=args.historical,
                    read_only=args.read_only,
                    approximate_budget=bool(args.approximate_budget),
                    view=args.view,
                    trust_store=ts,
                )
            except Exception as exc:
                err_out = json.dumps(
                    {"tool_version": VERSION, "status": "error", "data": {"error": str(exc)}},
                    ensure_ascii=False,
                    separators=(",", ":"),
                ) + "\n"
                _emit_bounded_cli(err_out, budget=args.budget, is_error=True)
                return EXIT_ERROR

            if code != EXIT_OK:
                raw_status = str(data.get("status", ""))
                if raw_status in {"invalid_budget", "exact_tokenizer_unavailable", "insufficient_budget"}:
                    err_status = raw_status
                elif code == EXIT_INSUFFICIENT_BUDGET:
                    err_status = "insufficient_budget"
                elif code == EXIT_STALE_STATE:
                    err_status = "stale"
                else:
                    err_status = "error"
                if fmt == "json" and args.view == "full":
                    out_str = json.dumps(
                        {"tool_version": VERSION, "status": err_status, "data": data},
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ) + "\n"
                else:
                    err_msg = data.get("error") or data.get("hint") or err_status
                    out_str = f"{err_status}: {err_msg}\n"
                _emit_bounded_cli(out_str, budget=args.budget, is_error=True)
                return code

            if args.view in ("agent","focus"):
                _emit_bounded_cli(data["agent_text"], budget=args.budget, is_error=False)
                return code
            if fmt == "text":
                md = _render_context_markdown(data).rstrip("\n") + "\n"
                _emit_bounded_cli(md, budget=args.budget, is_error=False)
                return code
            out_str = json.dumps({"tool_version": VERSION, "status": "ok", "data": data}, ensure_ascii=False, separators=(",", ":")) + "\n"
            _emit_bounded_cli(out_str, budget=args.budget, is_error=False)
            return code

        if args.command == "expand":
            try:
                code, data = expand_context_handle(
                    repo,
                    handle_id=args.handle,
                    budget=args.budget,
                    approximate_budget=bool(args.approximate_budget),
                    trust_store=ts,
                )
            except Exception as exc:
                err_out = json.dumps(
                    {"tool_version": VERSION, "status": "error", "data": {"error": str(exc)}},
                    ensure_ascii=False,
                    separators=(",", ":"),
                ) + "\n"
                _emit_bounded_cli(err_out, budget=args.budget, is_error=True)
                return EXIT_ERROR
            if code != EXIT_OK:
                out_str = json.dumps(
                    {"tool_version": VERSION, "status": str(data.get("status", "error")), "data": data},
                    ensure_ascii=False,
                    separators=(",", ":"),
                ) + "\n"
                _emit_bounded_cli(out_str, budget=args.budget, is_error=True)
                return code
            _emit_bounded_cli(data["agent_text"], budget=args.budget, is_error=False)
            return EXIT_OK

        if args.command == "impact":
            code, data = compute_impact(
                repo,
                task_id=args.task_id,
                targets=args.target,
                depth=args.depth,
                historical=args.historical,
                read_only=args.read_only,
                trust_store=ts,
            )
            if args.brief and code == EXIT_OK:
                keys = ["path","hop","reason"]
                data["columns"] = keys
                for target in ("affected_files","affected_tests"):
                    data[target] = [[x[k] for k in keys] for x in data[target]]
            _emit(fmt, "ok" if code == EXIT_OK else "error", data, compact=True)
            return code

        if args.command == "plan":
            if args.close:
                data = close_change_plan(repo, args.task_id, status="closed")
            elif args.supersede:
                data = close_change_plan(repo, args.task_id, status="superseded")
            else:
                if not args.goal:
                    _emit(fmt, "error", {"error": "--goal is required when creating a plan."})
                    return EXIT_ERROR
                data = save_change_plan(repo, args.task_id, args.goal, args.paths, args.tests)
            _emit(fmt, "ok", data)
            return EXIT_OK

        if args.command == "verify":
            code, data = run_verify(
                repo,
                task_id=args.task_id,
                profile=args.profile,
                baseline=args.baseline,
                exploratory=args.exploratory,
                trust_store=ts,
            )
            _emit(fmt, "ok" if code == EXIT_OK else "error", data)
            return code

        if args.command == "handoff":
            data = generate_handoff(repo, task_id=args.task_id)
            _emit(fmt, "ok", data)
            return EXIT_OK

        if args.command == "release-check":
            code, data = run_release_check(repo, trust_store=ts, task_id=args.task_id)
            _emit(fmt, "ok" if code == EXIT_OK else "error", data)
            return code

        if args.command == "render":
            data = render_atlas_html(
                repo,
                args.output,
                compare_snapshot_id=args.compare_snapshot,
                task_id=args.task_id,
                default_lang=args.lang,
                trust_store=ts,
            )
            if data.get("comparison_error"):
                _emit(fmt, "error", data)
                return EXIT_ERROR
            _emit(fmt, "ok", data)
            return EXIT_OK

        if args.command == "search":
            fresh=check_freshness(repo, trust_store=ts)
            if fresh["stale"]:
                _emit(fmt,"stale",{"reasons":fresh["reasons"],"hint":"Run gistatlas sync."})
                return EXIT_STALE_STATE
            snap = load_snapshot(repo)
            db_path = resolve_current_index_path(repo)
            hits = query_fts_index(
                db_path,
                args.query,
                limit=args.limit,
                read_only=True,
                fallback_nodes=snap["nodes"],
                snapshot_id=snap["manifest"]["snapshot_id"],
            )
            _emit(fmt, "ok", {"query": args.query, "results": hits})
            return EXIT_OK

        if args.command == "export":
            data = export_snapshot_bundle(repo, args.output, snapshot_id=args.snapshot_id)
            _emit(fmt, "ok", data)
            return EXIT_OK

        if args.command == "import":
            data = import_snapshot_bundle(repo, args.bundle)
            _emit(fmt, "ok", data)
            return EXIT_OK

        if args.command == "trust":
            policy = load_policy(repo, trust_store=ts)
            rules_sha, rules = compute_rules_fingerprint(repo)
            if args.action == "approve-config":
                if not policy.config_sha256:
                    _emit(fmt, "error", {"error": "No .gistatlas/config.toml found to approve."})
                    return EXIT_ERROR
                ts.approve_config(repo, policy.config_sha256)
                _emit(fmt, "ok", {"approved_config_sha256": policy.config_sha256, "trust_store": str(ts.path)})
                return EXIT_OK
            if args.action == "approve-rules":
                if not rules:
                    _emit(fmt, "error", {"error": "No .gistatlas/constraints/*.json rules found to approve."})
                    return EXIT_ERROR
                ts.approve_rules(repo, rules_sha)
                _emit(fmt, "ok", {"approved_rules_sha256": rules_sha, "trust_store": str(ts.path)})
                return EXIT_OK
            _emit(fmt, "ok", {
                "trust_store": str(ts.path),
                "config_sha256": policy.config_sha256,
                "config_trusted": policy.config_trusted,
                "rules_sha256": rules_sha,
                "rules_trusted": bool(rules) and ts.is_rules_approved(repo, rules_sha),
            })
            return EXIT_OK

    except Exception as exc:
        if getattr(args, "command", None) in ("context", "expand"):
            err_out = json.dumps(
                {"tool_version": VERSION, "status": "error", "data": {"error": str(exc)}},
                ensure_ascii=False,
                separators=(",", ":"),
            ) + "\n"
            _emit_bounded_cli(err_out, budget=getattr(args, "budget", 0), is_error=True)
            return EXIT_ERROR
        _emit(fmt, "error", {"error": str(exc)})
        return EXIT_ERROR

    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
