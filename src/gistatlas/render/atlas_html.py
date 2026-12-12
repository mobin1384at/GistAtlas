"""Workflow B: Editorial, Vibe-Coder-first, 100% offline bilingual (Persian RTL + English LTR) Project Atlas."""

from __future__ import annotations

import base64
import html as html_lib
import hashlib
from collections import Counter, defaultdict
import json
import re
from pathlib import Path
from typing import Any

from gistatlas.constants import CAUSAL_RELATIONS, VERSION
from gistatlas.graph.store import load_snapshot
from gistatlas.lifecycle.workflow import check_freshness
from gistatlas.policy import redact_text, TrustStore, redact_value
from gistatlas.security import assert_no_symlink_chain, validate_safe_id


# --- Layer & plain-language classification helpers (100% grounded in real graph nodes) ---

_LAYER_ORDER = ("entry", "logic", "data", "messages", "tests")


def _classify_layer(node: dict[str, Any]) -> str:
    kind = (node.get("kind") or "").lower()
    path = (node.get("path") or "").lower()
    name = (node.get("name") or "").lower()

    if kind == "test" or "/test" in f"/{path}" or path.startswith("tests/") or name.startswith("test_"):
        return "tests"
    if kind in {"error", "message"} or "/locales/" in f"/{path}" or "/lang/" in f"/{path}":
        return "messages"
    if kind in {"route", "ui_action", "schedule"} or "controller" in path or "handler" in path or "routes" in path or "pages/" in path or "views/" in path:
        return "entry"
    if kind in {"model", "table", "migration", "config"} or "models/" in path or "migrations/" in path or "schema" in path or "database" in path or "config/" in path:
        return "data"
    return "logic"


def _human_feature_key(node: dict[str, Any]) -> str:
    """Derive a clean functional feature group key from a node's real path or qualified name."""
    path = (node.get("path") or "").replace("\\", "/").strip("/")
    if not path:
        qn = (node.get("qualified_name") or "").strip("/")
        if ":" in qn:
            qn = qn.split(":", 1)[1].strip("/")
        parts = [p for p in qn.split("/") if p and not p.startswith("{")]
        return parts[0].lower() if parts else "core"

    parts = [p for p in path.split("/") if p]
    if not parts:
        return "core"

    # Skip generic top-level container folders to surface the real domain/feature name
    skip_roots = {"src", "app", "lib", "pkg", "internal", "backend", "frontend", "server", "client", "http", "controllers", "services", "models", "domain", "modules", "features"}
    if parts[0].lower() in {"tests", "test", "spec", "locales", "lang", "i18n", "config", "migrations", "database", "routes"}:
        stem = Path(parts[-1]).stem.lower()
        for prefix in ("test_", "spec_"):
            if stem.startswith(prefix):
                stem = stem[len(prefix):]
        for suffix in ("_test", "_spec", "test", "controller", "service", "model"):
            if stem.endswith(suffix) and len(stem) > len(suffix) + 1:
                stem = stem[:-len(suffix)].rstrip("_")
        if parts[0].lower() in {"locales", "lang", "i18n"}:
            return "localization"
        if parts[0].lower() in {"config", "migrations", "database"}:
            return "data_config"
        return stem or parts[0].lower()

    idx = 0
    while idx < len(parts) - 1 and parts[idx].lower() in skip_roots:
        idx += 1
    candidate = parts[idx]
    if idx == len(parts) - 1:
        stem = Path(candidate).stem.lower()
        for suffix in ("controller", "service", "handler", "repository", "model", "routes", "router", "schema"):
            if stem.endswith(suffix) and len(stem) > len(suffix) + 1:
                stem = stem[:-len(suffix)].rstrip("_.-")
        return stem or "core"
    return candidate.lower()


def _pretty_title(key: str) -> str:
    return " ".join(part.capitalize() for part in key.replace("-", "_").split("_") if part) or "Core"


def _compute_before_after_diff(before_snap: dict[str, Any], after_snap: dict[str, Any]) -> dict[str, Any]:
    """Compute exact structural AND modified-value diff (messages, business rules, routes, files)."""
    b_inv = {r["path"]: r["sha256"] for r in before_snap["inventory"]}
    a_inv = {r["path"]: r["sha256"] for r in after_snap["inventory"]}

    added_files = sorted(set(a_inv) - set(b_inv))
    removed_files = sorted(set(b_inv) - set(a_inv))
    modified_files = sorted(p for p in (set(a_inv) & set(b_inv)) if a_inv[p] != b_inv[p])

    b_msgs = {n["qualified_name"]: n for n in before_snap["nodes"] if n["kind"] == "message"}
    a_msgs = {n["qualified_name"]: n for n in after_snap["nodes"] if n["kind"] == "message"}
    value_changes: list[dict[str, Any]] = []

    for key in sorted(set(b_msgs) | set(a_msgs)):
        bn = b_msgs.get(key)
        an = a_msgs.get(key)
        b_trans = ((bn or {}).get("properties") or {}).get("translations") or {}
        a_trans = ((an or {}).get("properties") or {}).get("translations") or {}
        b_per = ((bn or {}).get("properties") or {}).get("per_locale") or {}
        a_per = ((an or {}).get("properties") or {}).get("per_locale") or {}
        for loc in sorted(set(b_trans) | set(a_trans)):
            old_v = b_trans.get(loc)
            new_v = a_trans.get(loc)
            if old_v != new_v:
                loc_path = (a_per.get(loc) or b_per.get(loc) or {}).get("path", "")
                value_changes.append({
                    "kind": "message",
                    "key": key,
                    "locale": loc,
                    "path": loc_path,
                    "before": old_v,
                    "after": new_v,
                })

    b_rules = {n["qualified_name"]: n for n in before_snap["nodes"] if n["kind"] == "business_rule"}
    a_rules = {n["qualified_name"]: n for n in after_snap["nodes"] if n["kind"] == "business_rule"}
    for key in sorted(set(b_rules) | set(a_rules)):
        bn = b_rules.get(key)
        an = a_rules.get(key)
        bp = (bn or {}).get("properties") or {}
        ap = (an or {}).get("properties") or {}
        if bp != ap:
            value_changes.append({
                "kind": "business_rule",
                "key": key,
                "locale": "",
                "path": (an or bn or {}).get("path", ""),
                "before": json.dumps(bp, ensure_ascii=False, sort_keys=True) if bn else None,
                "after": json.dumps(ap, ensure_ascii=False, sort_keys=True) if an else None,
            })

    b_routes = {n["qualified_name"] for n in before_snap["nodes"] if n["kind"] == "route"}
    a_routes = {n["qualified_name"] for n in after_snap["nodes"] if n["kind"] == "route"}

    return {
        "before_snapshot_id": before_snap["manifest"]["snapshot_id"],
        "after_snapshot_id": after_snap["manifest"]["snapshot_id"],
        "added_files": added_files,
        "removed_files": removed_files,
        "modified_files": modified_files,
        "added_routes": sorted(a_routes - b_routes),
        "removed_routes": sorted(b_routes - a_routes),
        "value_changes": value_changes,
    }


def _step_narration(role: str, kind: str, relation: str, label: str) -> tuple[str, str]:
    """Return concise plain-language (fa, en) explanation for a single journey step."""
    rel = (relation or "").upper()
    k = (kind or "").lower()
    if role == "entry":
        if k == "route":
            return (
                "کاربر یا کلاینت این مسیر را صدا می‌زند و درخواست وارد سیستم می‌شود.",
                "A user or client calls this endpoint, starting the request.",
            )
        if k == "schedule":
            return (
                "سیستم این کار را به‌صورت خودکار و زمان‌بندی‌شده آغاز می‌کند.",
                "The system triggers this background job on a schedule.",
            )
        return (
            "اقدام کاربر از رابط کاربری این مسیر را شروع می‌کند.",
            "A user action in the interface triggers this workflow.",
        )
    if role == "client":
        return (
            "این بخش از سمت کلاینت یا رابط کاربری، درخواست را به سرور ارسال می‌کند.",
            "This client component sends the request to the backend endpoint.",
        )
    if role == "handler" or rel == "HANDLES":
        return (
            "این پردازشگر درخواست را تحویل می‌گیرد، ورودی‌ها را بررسی می‌کند و مراحل بعدی را هماهنگ می‌کند.",
            "This handler receives the request, validates inputs, and orchestrates the next steps.",
        )
    if rel == "RAISES" or k == "error":
        return (
            "اگر شرطی برقرار نباشد یا مشکلی پیش بیاید، سیستم این خطای مشخص را متوقف و ثبت می‌کند.",
            "If a check fails or an error occurs, the system raises this specific exception.",
        )
    if rel == "MAPS_ERROR_TO" or k == "message":
        return (
            "خطای فنی به این پیام خوانا تبدیل می‌شود تا کاربر دقیقاً بداند چه اتفاقی افتاده است.",
            "The internal error is translated into this user-facing message.",
        )
    if rel in {"WRITES", "MUTATES"} or k in {"table", "model"}:
        return (
            "اطلاعات این عملیات در لایهٔ داده خوانده یا ذخیره می‌شود.",
            "Data for this operation is read from or persisted to storage.",
        )
    if rel in {"EMITS", "PUBLISHES"}:
        return (
            "یک رویداد یا پیام جانبی (مانند اعلان یا صف پس‌زمینه) منتشر می‌شود.",
            "A side-effect event or notification is emitted.",
        )
    return (
        "منطق تخصصی برنامه در این بخش اجرا می‌شود تا محاسبه یا تصمیم اصلی انجام گیرد.",
        "Core business logic runs here to compute results or enforce rules.",
    )


def _extract_journeys(nodes: list[dict[str, Any]], edges: list[dict[str, Any]], evidence_by_id: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    evidence_by_id = evidence_by_id or {}
    """Build concrete step-by-step user journeys with plain-language narration for every step."""
    nodes_by_id = {n["id"]: n for n in nodes}
    out_edges: dict[str, list[tuple[str, str]]] = defaultdict(list)
    in_edges: dict[str, list[tuple[str, str]]] = defaultdict(list)

    for e in edges:
        et = e.get("type", "")
        if et not in CAUSAL_RELATIONS:
            continue
        out_edges[e["from"]].append((e["to"], et))
        in_edges[e["to"]].append((e["from"], et))

    entry_nodes = [n for n in nodes if n["kind"] in {"route", "ui_action", "schedule"}]
    journeys: list[dict[str, Any]] = []

    for entry in entry_nodes[:24]:
        n_fa, n_en = _step_narration("entry", entry["kind"], "START", entry["name"])
        entry_step: dict[str, Any] = {
            "id": entry["id"],
            "role": "entry",
            "kind": entry["kind"],
            "layer": _classify_layer(entry),
            "label": entry["name"],
            "qualified_name": entry["qualified_name"],
            "path": entry.get("path", ""),
            "line": entry.get("start_line", 1),
            "relation": "START",
            "narration_fa": n_fa,
            "narration_en": n_en,
        }
        seen = {entry["id"]}
        client_steps: list[dict[str, Any]] = []
        handler_steps: list[dict[str, Any]] = []
        frontier: list[tuple[str, str]] = []
        for src_id, rel in in_edges.get(entry["id"], []):
            if rel in {"HANDLES", "INVOKES"} and src_id not in seen:
                seen.add(src_id)
                nd = nodes_by_id[src_id]
                role = "client" if rel == "INVOKES" else "handler"
                s_fa, s_en = _step_narration(role, nd["kind"], rel, nd["name"])
                step_rec = {
                    "id": nd["id"],
                    "role": role,
                    "kind": nd["kind"],
                    "layer": _classify_layer(nd),
                    "label": nd["name"],
                    "qualified_name": nd["qualified_name"],
                    "path": nd.get("path", ""),
                    "line": nd.get("start_line", 1),
                    "relation": rel,
                    "narration_fa": s_fa,
                    "narration_en": s_en,
                }
                if rel == "INVOKES":
                    client_steps.append(step_rec)
                else:
                    handler_steps.append(step_rec)
                    frontier.append((src_id, rel))
        # Strict chronological execution order: client trigger -> HTTP/entry route -> server handler -> downstream
        steps: list[dict[str, Any]] = client_steps + [entry_step] + handler_steps

        error_step_ids: list[str] = []
        has_msg = False
        for _hop in range(2):
            next_frontier: list[tuple[str, str]] = []
            for cur_id, _ in frontier:
                for dst_id, rel in out_edges.get(cur_id, []):
                    if dst_id in seen or dst_id not in nodes_by_id:
                        continue
                    seen.add(dst_id)
                    nd = nodes_by_id[dst_id]
                    if nd["kind"] == "error" or rel in {"RAISES", "CATCHES"}:
                        if nd["kind"] == "error" and nd["id"] not in error_step_ids:
                            error_step_ids.append(nd["id"])
                        # Continue discovering mapped messages for branch-split without polluting linear happy-path steps
                        next_frontier.append((dst_id, rel))
                        continue
                    if nd["kind"] == "message" or rel == "MAPS_ERROR_TO":
                        has_msg = True
                        continue
                    s_fa, s_en = _step_narration("downstream", nd["kind"], rel, nd["name"])
                    steps.append({
                        "id": nd["id"],
                        "role": "downstream",
                        "kind": nd["kind"],
                        "layer": _classify_layer(nd),
                        "label": nd["name"],
                        "qualified_name": nd["qualified_name"],
                        "path": nd.get("path", ""),
                        "line": nd.get("start_line", 1),
                        "relation": rel,
                        "narration_fa": s_fa,
                        "narration_en": s_en,
                    })
                    if len(steps) < 12:
                        next_frontier.append((dst_id, rel))
            frontier = next_frontier

        has_error = bool(error_step_ids)
        summary_fa = (
            f"این مسیر شامل {len(steps)} گام اصلی است"
            + (" و شاخهٔ واگرای خطا و پیام کاربری آن به‌صورت جداگانه در بخش شاخه‌ها ردیابی شده است." if (has_error or has_msg) else " و از نقطهٔ ورود تا اجرای منطق اصلی ردیابی شده است.")
        )
        summary_en = (
            f"This flow spans {len(steps)} core steps"
            + (" with diverging success and error branches mapped below." if (has_error or has_msg) else " from initial trigger through core execution.")
        )
        guard_cond = ""
        success_status = None
        # Resolve handler explicitly via HANDLES edge (never mistake a client function for the server handler!)
        handled_ids = {
            ed["from"] for ed in edges if ed.get("type") == "HANDLES" and ed.get("to") == entry["id"]
        } | {
            ed["to"] for ed in edges if ed.get("type") == "HANDLES" and ed.get("from") == entry["id"]
        }
        handler_step = next((st for st in steps if st["id"] in handled_ids), None) if len(handled_ids) == 1 else None
        success_ret_val = ""
        success_source = None
        if handler_step:
            handler = nodes_by_id[handler_step["id"]]
            hp = handler.get("properties") or {}
            success_status = hp.get("success_http_status")
            source = handler
            if hp.get("success_callee"):
                targets = {nid for nid, rel in out_edges.get(handler["id"], [])
                           if rel == "CALLS" and nodes_by_id.get(nid, {}).get("name") == hp["success_callee"]}
                if len(targets) == 1:
                    source = nodes_by_id[next(iter(targets))]
            props = source.get("properties") or {}
            guard_cond = props.get("guard_condition") or hp.get("guard_condition") or ""
            if success_status and props.get("success_return_value"):
                success_ret_val = str(props["success_return_value"])
                success_source = {"id": source["id"], "path": source.get("path", ""),
                                  "line": props.get("success_line", source.get("start_line"))}

        open_tests: list[dict[str, Any]] = []
        seen_open_tids: set[str] = set()
        verify_targets = {handler_step["id"]} if handler_step is not None else set()
        for ed in edges:
            if ed.get("type") == "VERIFIES" and ed.get("to") in verify_targets and ed.get("from") in nodes_by_id:
                tnd = nodes_by_id[ed["from"]]
                if tnd["id"] in seen_open_tids:
                    continue
                t_statuses = [int(x) for x in ((tnd.get("properties") or {}).get("asserted_statuses") or []) if str(x).isdigit()]
                if success_status is not None and success_status in t_statuses:
                    seen_open_tids.add(tnd["id"])
                    open_tests.append({
                        "id": tnd["id"],
                        "name": tnd["name"],
                        "path": tnd.get("path", ""),
                        "line": tnd.get("start_line", 1),
                        "evidence_level": "branch_specific",
                    })
        journeys.append({
            "id": entry["id"],
            "title": entry["name"],
            "qualified_name": entry["qualified_name"],
            "kind": entry["kind"],
            "feature": _human_feature_key(entry),
            "summary_fa": summary_fa,
            "summary_en": summary_en,
            "guard_condition": guard_cond,
            "success_http_status": success_status,
            "success_return_value": success_ret_val,
            "success_source": success_source,
            "open_tests": open_tests,
            "error_step_ids": error_step_ids,
            "steps": steps,
        })
    return journeys


def _extract_error_catalog(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    evidence_by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build exact Error -> Message catalog separating internal diagnostics from per-locale user messages."""
    nodes_by_id = {n["id"]: n for n in nodes}
    error_nodes = [n for n in nodes if n["kind"] == "error"]
    msg_nodes = [n for n in nodes if n["kind"] == "message"]

    raised_by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    caught_by: dict[str, list[dict[str, Any]]] = defaultdict(list)
    mapped_msgs: dict[str, list[str]] = defaultdict(list)
    err_http_status: dict[str, int] = {}
    verified_by: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for e in edges:
        et = e.get("type", "")
        if et == "RAISES" and e["to"] in nodes_by_id and e["from"] in nodes_by_id:
            s = nodes_by_id[e["from"]]
            raised_by[e["to"]].append({"id": s["id"], "name": s["name"], "qualified_name": s["qualified_name"], "path": s.get("path", ""), "line": s.get("start_line", 1)})
        elif et == "CATCHES" and e["to"] in nodes_by_id and e["from"] in nodes_by_id:
            s = nodes_by_id[e["from"]]
            caught_by[e["to"]].append({"id": s["id"], "name": s["name"], "qualified_name": s["qualified_name"], "path": s.get("path", ""), "line": s.get("start_line", 1)})
        elif et == "MAPS_ERROR_TO" and e["from"] in nodes_by_id and e["to"] in nodes_by_id:
            if e["to"] not in mapped_msgs[e["from"]]:
                mapped_msgs[e["from"]].append(e["to"])
            st = (e.get("properties") or {}).get("http_status")
            if isinstance(st, int):
                err_http_status[e["from"]] = st
        elif et == "VERIFIES" and e["from"] in nodes_by_id and e["to"] in nodes_by_id:
            t_nd = nodes_by_id[e["from"]]
            verified_by[e["to"]].append({"id": t_nd["id"], "name": t_nd["name"], "path": t_nd.get("path", ""), "line": t_nd.get("start_line", 1)})

    catalog: list[dict[str, Any]] = []
    seen_msg_ids: set[str] = set()

    for err in error_nodes:
        eid = err["id"]
        eprops = err.get("properties") or {}
        evs = [evidence_by_id[k] for k in err.get("evidence_ids", []) if k in evidence_by_id]
        diag = eprops.get("diagnostic") or (evs[0]["excerpt"] if evs else "")
        http_status = eprops.get("http_status") or err_http_status.get(eid)
        msg_entries = []
        for mid in mapped_msgs.get(eid, []):
            seen_msg_ids.add(mid)
            mn = nodes_by_id[mid]
            props = mn.get("properties") or {}
            msg_entries.append({
                "id": mn["id"],
                "key": mn["name"],
                "qualified_name": mn["qualified_name"],
                "translations": props.get("translations") or {},
                "per_locale": props.get("per_locale") or {},
            })
        branch_specific_tests: list[dict[str, Any]] = []
        association_tests: list[dict[str, Any]] = []
        seen_t: set[str] = set()
        msg_keys = {m["key"] for m in msg_entries}
        msg_texts = {
            str(v)
            for m in msg_entries
            for v in (m.get("translations") or {}).values()
            if isinstance(v, str) and len(v) >= 4
        }
        for src_item in caught_by.get(eid, []) + raised_by.get(eid, []):
            for t_item in verified_by.get(src_item["id"], []):
                if t_item["id"] in seen_t:
                    continue
                seen_t.add(t_item["id"])
                t_nd = nodes_by_id.get(t_item["id"]) or {}
                t_props = t_nd.get("properties") or {}
                statuses = set(t_props.get("asserted_statuses") or [])
                syms = set(t_props.get("asserted_symbols") or [])
                tname_low = (t_item.get("name") or "").lower()
                is_branch_specific = False
                if http_status is not None and http_status in statuses:
                    is_branch_specific = True
                elif err["name"] in syms or any(k in syms for k in msg_keys):
                    is_branch_specific = True
                elif any(mt in s or s in mt for mt in msg_texts for s in syms if len(s) >= 4):
                    is_branch_specific = True
                elif err["name"].lower() in tname_low or (http_status is not None and str(http_status) in tname_low):
                    is_branch_specific = True
                enriched_t = {
                    **t_item,
                    "evidence_level": "branch_specific" if is_branch_specific else "association_only",
                    "asserted_statuses": sorted(statuses),
                }
                if is_branch_specific:
                    branch_specific_tests.append(enriched_t)
                else:
                    association_tests.append(enriched_t)

        catalog.append({
            "id": eid,
            "kind": "error",
            "name": err["name"],
            "qualified_name": err["qualified_name"],
            "http_status": http_status,
            "internal_diagnostic": redact_text(diag) if diag else "",
            "raised_by": raised_by.get(eid, []),
            "caught_by": caught_by.get(eid, []),
            "linked_tests": branch_specific_tests,
            "branch_specific_tests": branch_specific_tests,
            "association_tests": association_tests,
            "messages": msg_entries,
        })

    for mn in msg_nodes:
        if mn["id"] in seen_msg_ids:
            continue
        props = mn.get("properties") or {}
        catalog.append({
            "id": mn["id"],
            "kind": "message",
            "name": mn["name"],
            "qualified_name": mn["qualified_name"],
            "internal_diagnostic": "",
            "raised_by": [],
            "caught_by": [],
            "messages": [{
                "id": mn["id"],
                "key": mn["name"],
                "qualified_name": mn["qualified_name"],
                "translations": props.get("translations") or {},
                "per_locale": props.get("per_locale") or {},
            }],
        })

    return catalog


def _build_vibe_intelligence(
    repo_name: str,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    coverage: dict[str, Any],
    fresh: dict[str, Any],
) -> dict[str, Any]:
    """Synthesize 100% evidence-backed plain-language layers, feature guides, project story, and glossary."""
    real_nodes = [n for n in nodes if n.get("kind") != "repository"]
    nodes_by_id = {n["id"]: n for n in real_nodes}

    layer_of = {n["id"]: _classify_layer(n) for n in real_nodes}
    layer_nodes: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for n in real_nodes:
        layer_nodes[layer_of[n["id"]]].append(n)

    # Cross-layer connections derived from real edges
    layer_links: dict[str, Counter[str]] = defaultdict(Counter)
    in_neighbors: dict[str, list[dict[str, Any]]] = defaultdict(list)
    out_neighbors: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for e in edges:
        src = nodes_by_id.get(e["from"])
        dst = nodes_by_id.get(e["to"])
        if not src or not dst:
            continue
        sl, dl = layer_of[src["id"]], layer_of[dst["id"]]
        if sl != dl:
            layer_links[sl][dl] += 1
        if e.get("type") in CAUSAL_RELATIONS:
            out_neighbors[src["id"]].append({"id": dst["id"], "name": dst["name"], "path": dst.get("path", ""), "kind": dst["kind"], "rel": e["type"]})
            in_neighbors[dst["id"]].append({"id": src["id"], "name": src["name"], "path": src.get("path", ""), "kind": src["kind"], "rel": e["type"]})

    layer_meta = {
        "entry": {
            "title_fa": "درگاه‌های ورود و رابط کاربری",
            "title_en": "Entrypoints & User Actions",
            "desc_fa": "نقطهٔ تماس کاربر و کلاینت با سیستم؛ مسیرهای API، دکمه‌ها و کارهای زمان‌بندی‌شده از اینجا آغاز می‌شوند.",
            "desc_en": "Where users and external clients reach the app: HTTP routes, UI actions, controllers, and scheduled triggers.",
        },
        "logic": {
            "title_fa": "مغز و منطق اصلی برنامه",
            "title_en": "Core Business Logic & Rules",
            "desc_fa": "محاسبات اصلی، تصمیم‌گیری‌ها و قوانین کسب‌وکار که رفتار واقعی محصول شما را می‌سازند.",
            "desc_en": "The core calculations, workflows, services, and business rules that define how your product behaves.",
        },
        "data": {
            "title_fa": "داده‌ها، مدل‌ها و تنظیمات",
            "title_en": "Data, Models & Config",
            "desc_fa": "ساختار ذخیره‌سازی اطلاعات، مدل‌های پایگاه‌داده و پیکربندی‌هایی که وضعیت برنامه را نگه می‌دارند.",
            "desc_en": "Database models, tables, migrations, and configuration structures that persist application state.",
        },
        "messages": {
            "title_fa": "خطاها و پیام‌های کاربر",
            "title_en": "Errors & User Messages",
            "desc_fa": "مدیریت شرایط غیرمنتظره و تبدیل خطاهای فنی به پیام‌های شفاف و چندزبانه برای کاربر نهایی.",
            "desc_en": "Exception handling and localized user-facing messages that explain problems clearly.",
        },
        "tests": {
            "title_fa": "آزمون‌ها و تضمین کیفیت",
            "title_en": "Automated Tests & Verification",
            "desc_fa": "تست‌های خودکاری که پیش از انتشار بررسی می‌کنند تغییرات جدید بخش دیگری را خراب نکرده باشد.",
            "desc_en": "Automated test suites that verify new changes do not break existing product behavior.",
        },
    }

    architecture_layers = []
    for lid in _LAYER_ORDER:
        lnodes = layer_nodes.get(lid, [])
        files = sorted({n["path"] for n in lnodes if n.get("path")})
        talks_to = [tgt for tgt, _cnt in layer_links[lid].most_common(3)]
        architecture_layers.append({
            "id": lid,
            "title_fa": layer_meta[lid]["title_fa"],
            "title_en": layer_meta[lid]["title_en"],
            "desc_fa": layer_meta[lid]["desc_fa"],
            "desc_en": layer_meta[lid]["desc_en"],
            "node_count": len(lnodes),
            "file_count": len(files),
            "sample_files": files[:4],
            "talks_to": talks_to,
        })

    # Feature Guides: cluster real nodes into human-understandable product features
    feat_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for n in real_nodes:
        fkey = _human_feature_key(n)
        feat_buckets[fkey].append(n)

    feature_guides: list[dict[str, Any]] = []
    for fkey, fnodes in sorted(feat_buckets.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        if len(feature_guides) >= 12:
            break
        files = sorted({n["path"] for n in fnodes if n.get("path") and _classify_layer(n) != "tests"})
        test_files = sorted({n["path"] for n in fnodes if n.get("path") and _classify_layer(n) == "tests"})
        routes = [n for n in fnodes if n["kind"] in {"route", "ui_action", "schedule"}]
        logic_syms = [n for n in fnodes if n["kind"] in {"function", "method", "class"} and _classify_layer(n) in {"logic", "entry"}]
        rules = [n for n in fnodes if n["kind"] == "business_rule"]
        errors = [n for n in fnodes if n["kind"] == "error"]
        messages = [n for n in fnodes if n["kind"] == "message"]

        # Find real downstream blast radius (external files that call/depend on nodes in this feature)
        fnode_ids = {n["id"] for n in fnodes}
        blast_files: set[str] = set()
        linked_tests: set[str] = set(test_files)
        for n in fnodes:
            for caller in in_neighbors.get(n["id"], []):
                if caller["id"] not in fnode_ids and caller.get("path"):
                    if _classify_layer(nodes_by_id[caller["id"]]) == "tests":
                        linked_tests.add(caller["path"])
                    else:
                        blast_files.add(caller["path"])

        title = _pretty_title(fkey)
        parts_fa = []
        parts_en = []
        if routes:
            parts_fa.append(f"{len(routes)} نقطهٔ ورود کاربر/API دارد")
            parts_en.append(f"exposes {len(routes)} user/API entrypoint(s)")
        if logic_syms:
            parts_fa.append(f"{len(logic_syms)} تابع یا کلاس اصلی را اجرا می‌کند")
            parts_en.append(f"runs {len(logic_syms)} core function(s)/class(es)")
        if rules:
            parts_fa.append(f"{len(rules)} قانون کسب‌وکار را اعمال می‌کند")
            parts_en.append(f"enforces {len(rules)} business rule(s)")
        if errors or messages:
            parts_fa.append(f"{len(errors)} خطا و {len(messages)} پیام کاربری را مدیریت می‌کند")
            parts_en.append(f"handles {len(errors)} error(s) and {len(messages)} user message(s)")
        if not parts_fa:
            parts_fa.append(f"شامل {len(files) or len(fnodes)} فایل/جزء مرتبط در این بخش است")
            parts_en.append(f"contains {len(files) or len(fnodes)} related file(s)/component(s)")

        summary_fa = f"بخش «{title}» " + "، ".join(parts_fa) + "."
        summary_en = f"The {title} feature " + ", ".join(parts_en) + "."

        primary_file_list = ", ".join(files[:4]) if files else ", ".join(n["name"] for n in fnodes[:3])
        blast_list = ", ".join(sorted(blast_files)[:4])
        test_list = ", ".join(sorted(linked_tests)[:4])

        prompt_fa = (
            f"می‌خواهم بخش «{title}» را در پروژه {repo_name} تغییر دهم. "
            f"ابتدا فایل‌های اصلی ({primary_file_list}) را بررسی کن. "
            + (f"مراقب باش این فایل‌های وابسته خراب نشوند: {blast_list}. " if blast_list else "")
            + (f"پس از تغییر، حتماً این تست‌ها را اجرا کن: {test_list}." if test_list else "پس از تغییر، یک تست برای بررسی صحت رفتار اضافه و اجرا کن.")
        )
        prompt_en = (
            f"I want to update the {title} feature in {repo_name}. "
            f"Start by inspecting these primary files: {primary_file_list}. "
            + (f"Check these dependent files to avoid regressions: {blast_list}. " if blast_list else "")
            + (f"Run these tests after editing: {test_list}." if test_list else "Add and run a test verifying the updated behavior.")
        )

        feature_guides.append({
            "key": fkey,
            "title": title,
            "summary_fa": summary_fa,
            "summary_en": summary_en,
            "files": files[:8],
            "routes": [{"id": r["id"], "name": r["name"], "path": r.get("path", "")} for r in routes[:6]],
            "symbols": [{"id": s["id"], "name": s["name"], "kind": s["kind"], "path": s.get("path", "")} for s in logic_syms[:8]],
            "rules": [{"id": r["id"], "name": r["name"], "status": r.get("status", "")} for r in rules[:6]],
            "errors": [{"id": e["id"], "name": e["name"]} for e in errors[:6]],
            "blast_files": sorted(blast_files)[:8],
            "linked_tests": sorted(linked_tests)[:6],
            "prompt_fa": prompt_fa,
            "prompt_en": prompt_en,
            "node_count": len(fnodes),
        })

    # Project Story (Executive Plain-Language Summary)
    langs = sorted({n.get("language", "") for n in real_nodes if n.get("language") and n.get("language") not in {"json", "yaml", "toml", "markdown", "unknown"}})
    lang_str = " / ".join(l.upper() if len(l) <= 3 else l.capitalize() for l in langs[:5]) or "Multi-file"
    total_files = coverage.get("total_files", 0)
    routes_n = len([n for n in real_nodes if n["kind"] in {"route", "ui_action", "schedule"}])
    errors_n = len([n for n in real_nodes if n["kind"] == "error"])
    msgs_n = len([n for n in real_nodes if n["kind"] == "message"])
    tests_n = len(layer_nodes.get("tests", []))

    story_fa = (
        f"پروژهٔ «{repo_name}» از {total_files} فایل ({lang_str}) تشکیل شده و در {len(feature_guides)} بخش کارکردی اصلی دسته‌بندی شده است. "
        f"در این نسخه {routes_n} نقطهٔ ورود، {errors_n} خطای تعریف‌شده، {msgs_n} پیام کاربری و {tests_n} جزء آزمون شناسایی شده است. "
        + ("وضعیت فعلی پروژه با آخرین آزمون‌ها تایید شده و آمادهٔ بررسی یا توسعه است." if fresh.get("verified") else "پیش از انتشار نهایی، اجرای آزمون‌های تایید (Verify) پیشنهاد می‌شود.")
    )
    story_en = (
        f"{repo_name} spans {total_files} indexed files ({lang_str}) organized into {len(feature_guides)} functional feature areas. "
        f"This snapshot maps {routes_n} user/API entrypoints, {errors_n} exception classes, {msgs_n} localized user messages, and {tests_n} test components. "
        + ("The latest snapshot is verified against passing tests." if fresh.get("verified") else "Run verification tests before releasing changes.")
    )

    # Contextual Vibe-Coder Glossary (only concepts relevant to this snapshot)
    glossary = [
        {
            "term_fa": "نقطهٔ ورود (Entrypoint / Route)",
            "term_en": "Entrypoint / Route",
            "def_fa": "آدرس یا دکمه‌ای که کاربر از طریق آن به برنامه دستور می‌دهد؛ مثل ثبت سفارش یا ورود به حساب.",
            "def_en": "The URL, button action, or scheduled trigger where a user request enters your application.",
        },
        {
            "term_fa": "منطق اصلی (Business Logic)",
            "term_en": "Business Logic",
            "def_fa": "کدهایی که محاسبات، تخفیف‌ها، بررسی موجودی و قوانین واقعی کسب‌وکار شما را اجرا می‌کنند.",
            "def_en": "The code that performs calculations, enforces rules, and decides what happens for each request.",
        },
        {
            "term_fa": "شعاع اثر تغییر (Blast Radius)",
            "term_en": "Blast Radius (Impact)",
            "def_fa": "فهرست فایل‌ها و بخش‌هایی که به یک فایل وابسته‌اند؛ اگر آن فایل را تغییر دهید، این بخش‌ها هم باید بررسی شوند.",
            "def_en": "The exact downstream files and tests connected to a component that could be affected when you edit it.",
        },
        {
            "term_fa": "خطای داخلی در برابر پیام کاربر",
            "term_en": "Internal Error vs User Message",
            "def_fa": "خطای داخلی برای برنامه‌نویس و عیب‌یابی است، اما پیام کاربر همان متن ساده و فارسی/انگلیسی است که روی صفحه نمایش داده می‌شود.",
            "def_en": "Internal diagnostics help developers debug, while localized user messages are the exact text your customers see.",
        },
        {
            "term_fa": "رسید تایید (Verification Receipt)",
            "term_en": "Verification Receipt",
            "def_fa": "سند خودکار که ثابت می‌کند آخرین نسخهٔ کد شما واقعاً تست‌های خودکار را با موفقیت پشت سر گذاشته است.",
            "def_en": "An automated proof tied to the exact snapshot hash showing whether tests passed without out-of-plan edits.",
        },
    ]

    return {
        "project_story": {
            "languages": langs,
            "summary_fa": story_fa,
            "summary_en": story_en,
        },
        "architecture_layers": architecture_layers,
        "feature_guides": feature_guides,
        "glossary": glossary,
        "in_neighbors": in_neighbors,
        "out_neighbors": out_neighbors,
        "layer_of": layer_of,
    }


def _node_role_text(node: dict[str, Any], in_count: int, out_count: int) -> tuple[str, str]:
    kind = (node.get("kind") or "").lower()
    mapping = {
        "route": (
            "نقطهٔ ورود API یا مسیر وب است که درخواست کاربر را دریافت می‌کند.",
            "An API or web entrypoint that receives incoming user requests.",
        ),
        "ui_action": (
            "اقدام رابط کاربری است که تعامل کاربر را به سیستم منتقل می‌کند.",
            "A user-interface action that triggers backend or client behavior.",
        ),
        "schedule": (
            "کار زمان‌بندی‌شده‌ای است که به‌صورت خودکار در بازه‌های مشخص اجرا می‌شود.",
            "A scheduled background job that runs automatically.",
        ),
        "function": (
            "یک تابع اجرایی است که بخش مشخصی از منطق یا محاسبات برنامه را انجام می‌دهد.",
            "An executable function carrying out a specific piece of application logic.",
        ),
        "method": (
            "یکی از عملیات‌های داخلی یک کلاس یا سرویس است.",
            "An operation belonging to a class or service.",
        ),
        "class": (
            "یک ساختار/سرویس اصلی است که داده‌ها و عملیات مرتبط را کنار هم نگه می‌دارد.",
            "A core class or service grouping related data and operations.",
        ),
        "file": (
            "فایل منبع کد که مجموعه‌ای از توابع و تنظیمات مرتبط را در خود جای داده است.",
            "A source file organizing related functions, classes, or settings.",
        ),
        "error": (
            "یک نوع خطای تعریف‌شده است که هنگام بروز مشکل مشخص در سیستم فعال می‌شود.",
            "A defined exception type raised when a specific failure condition occurs.",
        ),
        "message": (
            "متن پیام نمایش‌داده‌شده به کاربر در زبان‌های مختلف (بومی‌سازی‌شده).",
            "A localized user-facing message displayed in the interface.",
        ),
        "business_rule": (
            "قانون کسب‌وکار که محدودیت یا شرط حیاتی محصول شما را مشخص می‌کند.",
            "A business rule specifying a critical product constraint.",
        ),
        "test": (
            "آزمون خودکار برای اطمینان از سالم ماندن رفتار برنامه پس از تغییرات.",
            "An automated test verifying that product behavior remains intact.",
        ),
    }
    base_fa, base_en = mapping.get(
        kind,
        ("یکی از اجزای ساختاری پروژه در نقشهٔ سیستم است.", "A structural component tracked in the project graph."),
    )
    extra_fa = f" ({in_count} بخش به آن وابسته‌اند و خود به {out_count} بخش دیگر متصل است.)" if (in_count or out_count) else ""
    extra_en = f" ({in_count} incoming caller(s), {out_count} outgoing dependency(ies).)" if (in_count or out_count) else ""
    return base_fa + extra_fa, base_en + extra_en


def build_atlas_dataset(
    repo: Path,
    *,
    compare_snapshot_id: str | None = None,
    task_id: str | None = None,
    trust_store: TrustStore | None = None,
) -> dict[str, Any]:
    """Assemble redacted, self-contained JSON dataset for the Vibe-Coder bilingual v2 Owner Atlas."""
    repo_real = repo.resolve()
    atlas_dir = repo_real / ".gistatlas"
    snap = load_snapshot(repo_real)
    manifest = snap["manifest"]
    nodes = snap["nodes"]
    edges = snap["edges"]
    evidence = snap["evidence"]
    unresolved = snap["unresolved"]
    fresh = check_freshness(repo_real, trust_store=trust_store, task_id=task_id)
    coverage = manifest.get("coverage", {})
    repo_name = manifest.get("repo_name", repo_real.name)

    evidence_by_id = {e["id"]: e for e in evidence}
    vibe = _build_vibe_intelligence(repo_name, nodes, edges, coverage, fresh)

    degree: Counter[str] = Counter()
    for e in edges:
        degree[e["from"]] += 1
        degree[e["to"]] += 1

    # Compute exact full incoming call-site counts and outgoing dependency counts per node (never sliced to [:6])
    call_in_sources: dict[str, set[str]] = defaultdict(set)
    out_dep_targets: dict[str, set[str]] = defaultdict(set)
    for e in edges:
        et = e.get("type", "")
        if et in {"CALLS", "INVOKES", "HANDLES"}:
            call_in_sources[e["to"]].add(e["from"])
        if et != "CONTAINS":
            out_dep_targets[e["from"]].add(e["to"])

    compact_nodes = []
    for n in nodes:
        nid = n["id"]
        evs = [evidence_by_id[k] for k in n.get("evidence_ids", [])[:3] if k in evidence_by_id]
        in_full = vibe["in_neighbors"].get(nid, [])
        out_full = vibe["out_neighbors"].get(nid, [])
        in_nb = in_full[:6]
        out_nb = out_full[:6]
        true_in_count = len(call_in_sources.get(nid, ())) if call_in_sources.get(nid) else len(in_full)
        true_out_count = len(out_dep_targets.get(nid, ())) if out_dep_targets.get(nid) else len(out_full)
        role_fa, role_en = _node_role_text(n, true_in_count, true_out_count)
        compact_nodes.append({
            "id": nid,
            "kind": n["kind"],
            "layer": vibe["layer_of"].get(nid, "logic"),
            "feature": _human_feature_key(n),
            "name": n["name"],
            "qualified_name": n["qualified_name"],
            "path": n.get("path", ""),
            "language": n.get("language", ""),
            "start_line": n.get("start_line", 1),
            "end_line": n.get("end_line", 1),
            "status": n.get("status", "static_confirmed"),
            "degree": degree[nid],
            "total_called_by": true_in_count,
            "total_depends_on": true_out_count,
            "role_fa": role_fa,
            "role_en": role_en,
            "called_by": in_nb,
            "depends_on": out_nb,
            "properties": n.get("properties", {}),
            "evidence": [
                {"path": ev["path"], "start_line": ev["start_line"], "end_line": ev["end_line"], "claim": ev["claim"], "excerpt": ev.get("excerpt", "")}
                for ev in evs
            ],
        })

    compact_edges = []
    for e in edges:
        site_lines: list[int] = []
        for ev_id in e.get("evidence_ids") or []:
            ev_obj = evidence_by_id.get(ev_id)
            if ev_obj and ev_obj.get("start_line"):
                ln = int(ev_obj["start_line"])
                if ln not in site_lines:
                    site_lines.append(ln)
        edge_line = e.get("start_line") or (e.get("properties") or {}).get("line")
        if edge_line:
            ln0 = int(edge_line)
            if ln0 not in site_lines:
                site_lines.insert(0, ln0)
        site_lines.sort()
        ce: dict[str, Any] = {"from": e["from"], "to": e["to"], "type": e["type"], "status": e.get("status", "static_confirmed")}
        if site_lines:
            ce["line"] = site_lines[0]
            ce["sites"] = site_lines
            ce["site_count"] = len(site_lines)
        compact_edges.append(ce)

    # Single authoritative evaluated verification receipt from check_freshness (V-C)
    # Preserve the authoritative evidence used by this view. Never export
    # runner argv, local checkout paths, test logs or command environment.
    active = fresh.get("active_receipt")
    ver_receipt = None
    if active:
        display_fields = ("snapshot_id", "generation_id", "profile", "passed",
                          "diff_review_status", "promoted", "duration_ms",
                          "required_tests_satisfied", "candidate_mutated_during_run")
        ver_receipt = {key: active[key] for key in display_fields if key in active}

    impact_pack = None
    impact_stale_notice = None
    if task_id:
        validate_safe_id(task_id, "task_id")
        cdir = assert_no_symlink_chain(atlas_dir, atlas_dir / "changes" / task_id)
        latest_att_path = cdir / "LATEST_ATTEMPT.json"
        # Only a committed, current attempt is authoritative. Reject loose
        # compatibility copies and never synthesize an impact from a test list.
        try:
            def read_bound(rel):
                return assert_no_symlink_chain(cdir,cdir/rel).read_bytes()
            latest=json.loads(read_bound("LATEST_ATTEMPT.json"))
            seq=json.loads(read_bound(".attempt_seq.json"))
            aid=validate_safe_id(latest["attempt_id"],"attempt_id")
            prefix=f"attempts/{aid}/"
            def matches(row):
                return row.get("attempt_id")==aid and row.get("task_id")==task_id and row.get("snapshot_id")==manifest["snapshot_id"]
            if (not latest["current_pack_valid"] or not matches(latest) or fresh["stale"]
                    or latest["attempt_seq"]!=seq["latest_seq"]
                    or latest.get("context_json")!=prefix+"context.json"):
                raise ValueError("stale")
            ctx=read_bound(prefix+"context.json")
            if not matches(json.loads(ctx)) or hashlib.sha256(ctx).hexdigest()!=latest.get("context_sha256"):
                raise ValueError("context mismatch")
            if latest.get("impact_path")!=prefix+"impact.json":
                raise ValueError("missing")
            raw=read_bound(prefix+"impact.json")
            impact=json.loads(raw)
            if (not matches(impact) or impact.get("generation_id")!=manifest["generation_id"]
                    or hashlib.sha256(raw).hexdigest()!=latest.get("impact_sha256")):
                raise ValueError("impact mismatch")
            impact_pack=impact
        except (OSError,ValueError,TypeError,KeyError,AttributeError):
            impact_stale_notice="No matching current impact. Refresh context and run impact for this task."

    comparison = None
    comparison_error = None
    if compare_snapshot_id:
        try:
            before_snap = load_snapshot(repo_real, compare_snapshot_id)
            comparison = _compute_before_after_diff(before_snap, snap)
        except Exception as exc:
            comparison_error = f"Unable to load comparison snapshot '{compare_snapshot_id}': {exc}"

    dataset = {
        "tool_version": VERSION,
        "repo_name": repo_name,
        "snapshot_id": manifest.get("snapshot_id", ""),
        "generation_id": manifest.get("generation_id", ""),
        "created_at": manifest.get("created_at", ""),
        "verification_state": fresh["verification_state"],
        "verified": fresh["verified"],
        "stale": fresh["stale"],
        "coverage": coverage,
        "project_story": vibe["project_story"],
        "architecture_layers": vibe["architecture_layers"],
        "feature_guides": vibe["feature_guides"],
        "glossary": vibe["glossary"],
        "verification_receipt": ver_receipt,
        "nodes": compact_nodes,
        "edges": compact_edges,
        "unresolved": unresolved[:200],
        "journeys": _extract_journeys(nodes, edges, evidence_by_id),
        "error_catalog": _extract_error_catalog(nodes, edges, evidence_by_id),
        "impact_pack": impact_pack,
        "impact_stale_notice": impact_stale_notice,
        "comparison": comparison,
        "comparison_error": comparison_error,
    }
    return redact_value(dataset)


def render_atlas_html(
    repo: Path,
    output_path: Path,
    *,
    compare_snapshot_id: str | None = None,
    task_id: str | None = None,
    default_lang: str = "en",
    trust_store: TrustStore | None = None,
) -> dict[str, Any]:
    """Render the self-contained, offline bilingual (FA RTL + EN LTR) Vibe-Coder Owner Atlas HTML."""
    dataset = build_atlas_dataset(
        repo,
        compare_snapshot_id=compare_snapshot_id,
        task_id=task_id,
        trust_store=trust_store,
    )
    b64_payload = base64.b64encode(
        json.dumps(dataset, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")

    init_lang = "fa" if default_lang == "fa" else "en"
    init_dir = "rtl" if init_lang == "fa" else "ltr"
    repo_title = dataset["repo_name"]

    html = (
        _ATLAS_TEMPLATE
        .replace("__INIT_LANG__", init_lang)
        .replace("__INIT_DIR__", init_dir)
        .replace("__REPO_TITLE__", html_lib.escape(repo_title,quote=True))
        .replace("__B64_PAYLOAD__", b64_payload)
    )

    output_path = output_path.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html, encoding="utf-8")
    return {
        "output_path": str(output_path),
        "bytes": output_path.stat().st_size,
        "snapshot_id": dataset["snapshot_id"],
        "verification_state": dataset["verification_state"],
        "node_count": len(dataset["nodes"]),
        "edge_count": len(dataset["edges"]),
        "comparison_error": dataset["comparison_error"],
    }


_ATLAS_TEMPLATE = r"""<!DOCTYPE html>
<html lang="__INIT_LANG__" dir="__INIT_DIR__">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GistAtlas — __REPO_TITLE__</title>
<style>
:root {
  /* Editorial Warm Paper & Deep Ink OKLCH System */
  --bg-canvas: oklch(0.978 0.006 82);
  --bg-surface: oklch(0.996 0.002 82);
  --bg-subtle: oklch(0.952 0.009 80);
  --bg-elevated: oklch(0.999 0.001 82);

  --text-primary: oklch(0.205 0.014 55);
  --text-secondary: oklch(0.425 0.014 55);
  --text-tertiary: oklch(0.515 0.012 55);

  --border-subtle: oklch(0.885 0.012 78);
  --border-strong: oklch(0.785 0.016 75);

  --accent-primary: oklch(0.455 0.095 182);
  --accent-primary-hover: oklch(0.395 0.095 182);
  --accent-soft: oklch(0.942 0.028 182);
  --accent-border: oklch(0.785 0.065 182);

  --layer-entry: oklch(0.455 0.095 182);
  --layer-entry-soft: oklch(0.942 0.028 182);
  --layer-logic: oklch(0.505 0.125 52);
  --layer-logic-soft: oklch(0.955 0.036 68);
  --layer-data: oklch(0.445 0.095 245);
  --layer-data-soft: oklch(0.945 0.026 245);
  --layer-messages: oklch(0.485 0.145 25);
  --layer-messages-soft: oklch(0.952 0.032 25);
  --layer-tests: oklch(0.435 0.115 152);
  --layer-tests-soft: oklch(0.945 0.036 152);

  --status-ok: oklch(0.425 0.115 152);
  --status-ok-soft: oklch(0.945 0.038 152);
  --status-ok-border: oklch(0.795 0.085 152);
  --status-warn: oklch(0.485 0.135 62);
  --status-warn-soft: oklch(0.955 0.048 82);
  --status-warn-border: oklch(0.825 0.095 75);
  --status-danger: oklch(0.465 0.155 25);
  --status-danger-soft: oklch(0.952 0.032 25);
  --status-danger-border: oklch(0.805 0.095 25);

  --radius-sm: 8px;
  --radius-md: 12px;
  --radius-lg: 16px;
  --shadow-sm: 0 1px 2px oklch(0.22 0.015 55 / 0.05);
  --shadow-md: 0 6px 18px oklch(0.22 0.015 55 / 0.06);

  --ease-out: cubic-bezier(0.22, 1, 0.36, 1);
  --dur-fast: 140ms;
  --dur-med: 200ms;

  --font-ui: "Vazirmatn", "IRANSansX", "IRANSans", system-ui, -apple-system, "Segoe UI", Tahoma, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}

* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--bg-canvas);
  color: var(--text-primary);
  font-family: var(--font-ui);
  line-height: 1.65;
  letter-spacing: 0;
  overflow-x: hidden;
  -webkit-font-smoothing: antialiased;
}

button, select, input {
  font-family: inherit;
  font-size: 0.9rem;
  color: var(--text-primary);
  letter-spacing: 0;
}

button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-height: 36px;
  cursor: pointer;
  border: 1px solid var(--border-strong);
  background: var(--bg-surface);
  border-radius: var(--radius-sm);
  padding-block: 6px;
  padding-inline: 12px;
  font-weight: 500;
  transition: transform var(--dur-fast) var(--ease-out), background-color var(--dur-fast) var(--ease-out), border-color var(--dur-fast) var(--ease-out);
}
button:hover { background: var(--bg-subtle); border-color: var(--accent-primary); }
button:active { transform: scale(0.985); }
button:focus-visible, select:focus-visible, input:focus-visible, [tabindex]:focus-visible {
  outline: 3px solid var(--accent-primary);
  outline-offset: 2px;
}
button[aria-pressed="true"], button[aria-selected="true"] {
  background: var(--accent-primary);
  color: var(--bg-surface);
  border-color: var(--accent-primary);
  font-weight: 600;
}
button[aria-pressed="true"]:hover, button[aria-selected="true"]:hover {
  background: var(--accent-primary-hover);
}

.btn-soft {
  background: var(--accent-soft);
  color: var(--accent-primary);
  border-color: var(--accent-border);
  font-weight: 600;
}
.btn-soft:hover {
  background: var(--accent-primary);
  color: var(--bg-surface);
}

.icon {
  width: 17px;
  height: 17px;
  flex: 0 0 auto;
  stroke: currentColor;
  stroke-width: 1.6;
  fill: none;
  stroke-linecap: round;
  stroke-linejoin: round;
}

.mono {
  font-family: var(--font-mono);
  font-size: 0.82rem;
  direction: ltr;
  unicode-bidi: isolate;
}
.num { font-variant-numeric: tabular-nums; }

/* Sticky Editorial Masthead */
.topbar {
  position: sticky;
  top: 0;
  z-index: 30;
  background: oklch(0.978 0.006 82 / 0.94);
  backdrop-filter: blur(10px);
  border-bottom: 1px solid var(--border-subtle);
  padding-block: 10px;
  padding-inline: 16px;
}
.topbar-inner {
  max-width: 1320px;
  margin-inline: auto;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}
.brand-mark {
  width: 32px;
  height: 32px;
  border-radius: 9px;
  background: var(--accent-primary);
  color: var(--bg-surface);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 0 0 auto;
}
.brand-title {
  font-size: 1.05rem;
  font-weight: 700;
  margin: 0;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.segmented {
  display: inline-flex;
  background: var(--bg-subtle);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-sm);
  padding: 2px;
  gap: 2px;
}
.segmented button {
  border: 0;
  background: transparent;
  min-height: 32px;
  padding-inline: 10px;
  font-size: 0.84rem;
}
.segmented button[aria-pressed="true"] {
  background: var(--accent-primary);
  color: var(--bg-surface);
}

.dest-nav {
  max-width: 1320px;
  margin-inline: auto;
  margin-top: 8px;
  display: flex;
  gap: 6px;
  overflow-x: auto;
  padding-bottom: 2px;
  scrollbar-width: thin;
}
.dest-nav button {
  flex: 0 0 auto;
  border-radius: 999px;
  padding-inline: 14px;
  font-size: 0.88rem;
  border-color: var(--border-subtle);
}

/* Badges */
.badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 0.77rem;
  font-weight: 600;
  padding-block: 3px;
  padding-inline: 9px;
  border-radius: 999px;
  border: 1px solid transparent;
  white-space: nowrap;
}
.badge-ok { background: var(--status-ok-soft); color: var(--status-ok); border-color: var(--status-ok-border); }
.badge-warn { background: var(--status-warn-soft); color: var(--status-warn); border-color: var(--status-warn-border); }
.badge-danger { background: var(--status-danger-soft); color: var(--status-danger); border-color: var(--status-danger-border); }
.badge-neutral { background: var(--bg-subtle); color: var(--text-secondary); border-color: var(--border-subtle); }
.badge-accent { background: var(--accent-soft); color: var(--accent-primary); border-color: var(--accent-border); }

/* Main Editorial Layout */
.main-wrap {
  max-width: 1320px;
  margin-inline: auto;
  padding-block: 16px 40px;
  padding-inline: 16px;
  display: grid;
  grid-template-columns: minmax(0, 1fr) 356px;
  gap: 18px;
  align-items: start;
}
.main-col { min-width: 0; }

.card {
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-lg);
  padding: 18px;
  box-shadow: var(--shadow-sm);
  margin-bottom: 16px;
}
.card-hero {
  background: linear-gradient(135deg, var(--bg-surface) 0%, var(--bg-subtle) 100%);
  border-inline-start: 4px solid var(--accent-primary);
}
.card h2 {
  margin: 0 0 6px;
  font-size: 1.2rem;
  font-weight: 700;
  display: flex;
  align-items: center;
  gap: 8px;
}
.card h3 {
  margin: 0 0 8px;
  font-size: 1.02rem;
  font-weight: 700;
  display: flex;
  align-items: center;
  gap: 7px;
}
.muted { color: var(--text-secondary); font-size: 0.9rem; margin: 0; }
.caption { color: var(--text-tertiary); font-size: 0.82rem; margin: 0; }

/* Story & KPI Strip */
.story-lead {
  font-size: 0.98rem;
  color: var(--text-primary);
  margin: 8px 0 14px;
  line-height: 1.75;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(128px, 1fr));
  gap: 10px;
  margin: 12px 0;
}
.kpi {
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 11px 12px;
}
.kpi .val {
  font-size: 1.35rem;
  font-weight: 700;
  display: block;
  color: var(--text-primary);
  line-height: 1.25;
}
.kpi .lbl { font-size: 0.8rem; color: var(--text-secondary); }

/* Architecture Layer Blueprint */
.layer-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(215px, 1fr));
  gap: 12px;
  margin-top: 12px;
}
.layer-card {
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-top: 3px solid var(--accent-primary);
  border-radius: var(--radius-md);
  padding: 13px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.layer-card[data-layer="entry"] { border-top-color: var(--layer-entry); }
.layer-card[data-layer="logic"] { border-top-color: var(--layer-logic); }
.layer-card[data-layer="data"] { border-top-color: var(--layer-data); }
.layer-card[data-layer="messages"] { border-top-color: var(--layer-messages); }
.layer-card[data-layer="tests"] { border-top-color: var(--layer-tests); }
.layer-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.layer-title { font-weight: 700; font-size: 0.93rem; }
.layer-desc { font-size: 0.84rem; color: var(--text-secondary); margin: 0; line-height: 1.55; }
.layer-files { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 4px; }
.file-pill {
  font-family: var(--font-mono);
  font-size: 0.74rem;
  background: var(--bg-subtle);
  border: 1px solid var(--border-subtle);
  border-radius: 6px;
  padding: 2px 6px;
  color: var(--text-secondary);
  direction: ltr;
  unicode-bidi: isolate;
}

/* Feature Guide Cards */
.feature-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
  gap: 14px;
  margin-top: 12px;
}
.feature-card {
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 15px;
  display: flex;
  flex-direction: column;
  gap: 10px;
  transition: border-color var(--dur-fast) var(--ease-out), box-shadow var(--dur-fast) var(--ease-out);
}
.feature-card:hover {
  border-color: var(--accent-border);
  box-shadow: var(--shadow-md);
}
.feature-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.feature-name { font-size: 1rem; font-weight: 700; margin: 0; }
.feature-summary { font-size: 0.88rem; color: var(--text-secondary); margin: 0; line-height: 1.6; }
.feature-meta-block {
  background: var(--bg-subtle);
  border-radius: var(--radius-sm);
  padding: 10px 12px;
  font-size: 0.84rem;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.chip-row { display: flex; flex-wrap: wrap; gap: 6px; }
.node-chip {
  min-height: 30px;
  padding-block: 4px;
  padding-inline: 9px;
  font-size: 0.8rem;
  border-radius: 7px;
  border-color: var(--border-subtle);
}
.prompt-box {
  background: var(--accent-soft);
  border: 1px solid var(--accent-border);
  border-radius: var(--radius-sm);
  padding: 10px 12px;
  font-size: 0.83rem;
  color: var(--text-primary);
  line-height: 1.55;
}
.prompt-actions {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: 8px;
  flex-wrap: wrap;
}

/* Glossary Drawer / Grid */
.glossary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
  gap: 10px;
  margin-top: 10px;
}
.glossary-item {
  background: var(--bg-subtle);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-sm);
  padding: 10px 12px;
}
.glossary-item strong { display: block; font-size: 0.88rem; margin-bottom: 4px; color: var(--accent-primary); }
.glossary-item p { margin: 0; font-size: 0.83rem; color: var(--text-secondary); line-height: 1.55; }

/* Journeys — Numbered Story Flow */
.journey-list { display: flex; flex-direction: column; gap: 16px; }
.journey-card {
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 16px;
  background: var(--bg-surface);
}
.journey-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 6px;
}
.journey-steps {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-top: 12px;
  position: relative;
}
.step-row {
  display: grid;
  grid-template-columns: 34px minmax(0, 1fr);
  gap: 10px;
  align-items: start;
}
.step-num {
  width: 32px;
  height: 32px;
  border-radius: 999px;
  background: var(--accent-soft);
  color: var(--accent-primary);
  border: 1px solid var(--accent-border);
  font-weight: 700;
  font-size: 0.85rem;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}
.step-chip {
  width: 100%;
  justify-content: space-between;
  align-items: flex-start;
  flex-direction: column;
  text-align: start;
  padding: 10px 12px;
  border-radius: var(--radius-sm);
  background: var(--bg-subtle);
  border: 1px solid var(--border-subtle);
  gap: 4px;
}
.step-chip:hover { background: var(--bg-surface); border-color: var(--accent-primary); }
.step-chip-top {
  width: 100%;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}
.step-narration { font-size: 0.85rem; color: var(--text-secondary); font-weight: 400; line-height: 1.55; }

/* System Map & Toolbar */
.toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 12px;
}
.toolbar input[type="search"], .toolbar select {
  min-height: 36px;
  padding-block: 6px;
  padding-inline: 10px;
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  background: var(--bg-surface);
}
.toolbar input[type="search"] { flex: 1 1 200px; min-width: 150px; }

.legend-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 10px;
  font-size: 0.8rem;
  color: var(--text-secondary);
}
.legend-item { display: inline-flex; align-items: center; gap: 6px; }
.legend-dot { width: 10px; height: 10px; border-radius: 3px; display: inline-block; }

.ev-link-btn {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 4px 9px; border-radius: 999px;
  border: 1px solid var(--border); background: var(--surface);
  color: var(--ink); font-size: 0.78rem; cursor: pointer;
  transition: border-color 0.15s ease, background 0.15s ease;
}
.ev-link-btn:hover, .ev-link-btn:focus-visible {
  border-color: var(--accent); background: var(--accent-soft); outline: 2px solid var(--accent); outline-offset: 1px;
}
.ev-link-btn.is-selected, .step-chip.is-selected {
  border-color: var(--accent); background: var(--accent-soft); box-shadow: 0 0 0 2px color-mix(in oklch, var(--accent) 25%, transparent);
}
.branch-split {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(min(260px, 100%), 1fr));
  gap: 12px; margin-top: 12px;
}
.locale-fallback-notice {
  margin-top: 8px;
  padding: 6px 10px;
  border-radius: 10px;
  font-size: 0.78rem;
  font-weight: 600;
  background: var(--status-warn-soft, #fef3c7);
  color: var(--status-warn, #92400e);
  border: 1px solid var(--status-warn-border, #f59e0b);
}
.branch-card {
  border: 1px solid var(--border); border-radius: 12px; padding: 12px 14px;
  background: var(--surface);
}
.branch-card.branch-ok { border-inline-start: 4px solid var(--ok); }
.branch-card.branch-err { border-inline-start: 4px solid var(--danger); }
.branch-meta { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin-top: 8px; }
.cosmos-stage {
  position: relative; width: 100%; height: 480px; border-radius: 14px; overflow: hidden;
  background: radial-gradient(circle at 50% 42%, #151e36 0%, #0b1020 68%, #060913 100%);
  border: 1px solid rgba(148, 163, 184, 0.22);
  box-shadow: inset 0 0 40px rgba(0, 0, 0, 0.45);
  touch-action: none;
}
.cosmos-stage canvas { display: block; width: 100%; height: 100%; cursor: grab; }
.cosmos-stage canvas:active { cursor: grabbing; }
.cosmos-hud {
  position: absolute; inset-block-end: 10px; inset-inline-start: 12px;
  padding: 5px 10px; border-radius: 999px;
  background: rgba(11, 16, 32, 0.78); color: #e2e8f0;
  border: 1px solid rgba(148, 163, 184, 0.25); font-size: 0.75rem; pointer-events: none;
}
.cosmos-tooltip {
  position: absolute; display: none; pointer-events: none; z-index: 4;
  max-width: 260px; padding: 8px 10px; border-radius: 10px;
  background: rgba(15, 23, 42, 0.94); color: #f8fafc;
  border: 1px solid rgba(148, 163, 184, 0.35); font-size: 0.78rem;
  box-shadow: 0 10px 24px rgba(0, 0, 0, 0.4);
}
.orb-chip-strip {
  display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; max-height: 112px; overflow-y: auto;
  padding: 4px 2px;
}
.svg-stage {
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  background: var(--bg-elevated);
  overflow: hidden;
  position: relative;
  min-height: 360px;
}
#atlas-svg { width: 100%; height: 430px; display: block; touch-action: pan-x pan-y; }

.data-table { width: 100%; border-collapse: collapse; font-size: 0.87rem; }
.data-table th, .data-table td {
  border-bottom: 1px solid var(--border-subtle);
  padding: 9px 10px;
  text-align: start;
  vertical-align: top;
}
.data-table th { background: var(--bg-subtle); font-weight: 700; color: var(--text-primary); }
.data-table tbody tr { cursor: pointer; }
.data-table tbody tr:hover { background: var(--accent-soft); }

/* Inspector Sidebar */
.detail-panel {
  position: sticky;
  top: 112px;
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-lg);
  padding: 16px;
  box-shadow: var(--shadow-sm);
}
.detail-section {
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--border-subtle);
}
.detail-section h4 {
  margin: 0 0 6px;
  font-size: 0.85rem;
  color: var(--text-secondary);
  font-weight: 700;
}
.detail-list {
  margin: 0;
  padding-inline-start: 18px;
  font-size: 0.84rem;
  display: flex;
  flex-direction: column;
  gap: 5px;
}

/* Errors Split View */
.error-scenario-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(210px, 100%), 1fr));
  gap: 8px;
  margin-bottom: 14px;
}
.scenario-btn {
  width: 100%;
  justify-content: space-between;
  text-align: start;
  padding: 10px 12px;
  border-radius: var(--radius-sm);
}
.sim-split {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 12px;
  margin-top: 10px;
}
.sim-pane {
  background: var(--bg-surface);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 13px;
}
.sim-pane-user {
  border-inline-start: 4px solid var(--accent-primary);
}
.sim-pane-tech {
  border-inline-start: 4px solid var(--status-danger);
}
.sim-box {
  background: var(--bg-subtle);
  border: 1px solid var(--border-subtle);
  border-radius: var(--radius-md);
  padding: 14px;
  margin-top: 10px;
}
.sim-tag {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 0.74rem;
  font-weight: 700;
  padding: 3px 9px;
  border-radius: 6px;
  background: var(--status-warn-soft);
  color: var(--status-warn);
  border: 1px solid var(--status-warn-border);
  margin-bottom: 8px;
}

/* Diff & Banners */
.diff-box {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
  margin-top: 8px;
}
.diff-before {
  background: var(--status-danger-soft);
  border: 1px solid var(--status-danger-border);
  border-radius: var(--radius-sm);
  padding: 10px 12px;
}
.diff-after {
  background: var(--status-ok-soft);
  border: 1px solid var(--status-ok-border);
  border-radius: var(--radius-sm);
  padding: 10px 12px;
}
.error-banner {
  background: var(--status-danger-soft);
  color: var(--status-danger);
  border: 1px solid var(--status-danger-border);
  border-radius: var(--radius-md);
  padding: 11px 14px;
  margin-bottom: 14px;
  font-weight: 600;
}
.empty-state {
  padding: 28px 16px;
  text-align: center;
  color: var(--text-secondary);
  border: 1px dashed var(--border-strong);
  border-radius: var(--radius-md);
  background: var(--bg-subtle);
}

/* Responsive Breakpoints (Tablet + Mobile 390px + 320px) */
@media (max-width: 980px) {
  .main-wrap { grid-template-columns: 1fr; }
  .detail-panel { position: static; }
}
@media (max-width: 680px) {
  .sim-split, .diff-box { grid-template-columns: 1fr; }
  .feature-grid { grid-template-columns: 1fr; }
}
@media (max-width: 520px) {
  .topbar { padding-block: 8px; padding-inline: 10px; }
  .topbar-inner { gap: 6px; }
  .brand-mark { width: 28px; height: 28px; }
  .brand-title { font-size: 0.96rem; }
  .controls button, .dest-nav button { min-height: 40px; padding-inline: 10px; font-size: 0.82rem; }
  .main-wrap { padding-block: 10px 28px; padding-inline: 10px; gap: 12px; }
  .card { padding: 13px; border-radius: var(--radius-md); }
  #atlas-svg { height: 300px; }
}

/* Accessibility Media Queries (Mandatory) */
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
    scroll-behavior: auto !important;
  }
}
@media (prefers-reduced-transparency: reduce) {
  .topbar {
    background: var(--bg-canvas);
    backdrop-filter: none;
  }
}
@media (prefers-contrast: more) {
  :root {
    --border-subtle: oklch(0.55 0.015 55);
    --border-strong: oklch(0.35 0.015 55);
  }
  button:focus-visible, select:focus-visible, input:focus-visible {
    outline-width: 4px;
  }
}

:root { --ink:var(--text-primary); --border:var(--border-subtle); --accent:var(--accent-primary); --ink-muted:var(--text-secondary); }
  .branch-card.branch-ok {background:#f2f8f0;border-inline-start:4px solid #277555}
  .branch-card.branch-err {background:#fff6ef;border-inline-start:4px solid #ba532a}
  .step-chip.is-selected,.ev-link-btn.is-selected{background:#174f43;color:#fff}
  button.is-selected *{color:inherit}
  button.is-selected .badge{background:#174f43;color:white}
  .cosmos-stage {background:#102c2b}
  .cosmos-hud,.cosmos-tooltip{background:#152e32;color:white}
  .hub-summary-card {
    margin-top: 12px;
    padding: 12px 14px;
  }
  .hub-module-list {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 8px;
  }
  .hub-module-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 0.78rem;
    background: rgba(15, 118, 110, 0.10);
    border: 1px solid rgba(15, 118, 110, 0.24);
    color: var(--ink);
  }
  .detail-heading-focus:focus {
    outline: 2px solid #0f766e;
    outline-offset: 4px;
    border-radius: 6px;
  }
  @media (prefers-reduced-transparency: reduce) {
    header.topbar, .card, .card-hero, aside.detail-drawer, .detail-panel, .journey-card,
    .feature-card, .layer-card, .glossary-card, .sim-box, .sim-pane, .branch-card,
    .step-chip, .hub-summary-card, button, .nav-btn, .ev-link-btn, .node-chip, .scenario-btn,
    input[type="search"], select, .cosmos-hud, .cosmos-tooltip {
      backdrop-filter: none !important;
      -webkit-backdrop-filter: none !important;
    }
    header.topbar, .card, .card-hero, aside.detail-drawer, .detail-panel, .journey-card,
    .feature-card, .layer-card, .glossary-card, .sim-box, .sim-pane, .branch-card,
    .step-chip, .hub-summary-card, button, .nav-btn, .ev-link-btn, .node-chip, .scenario-btn,
    input[type="search"], select {
      background: #ffffff !important;
      border-color: #cbd5e1 !important;
    }
    .cosmos-hud, .cosmos-tooltip {
      background: #0f172a !important;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
      transition-duration: 0.001ms !important;
      animation-duration: 0.001ms !important;
    }
  }


  .hub-module-pill {
    cursor: pointer;
    border: 1px solid rgba(15, 23, 42, 0.14);
    background: rgba(255, 255, 255, 0.72);
    color: var(--ink);
    font: inherit;
    font-size: 0.76rem;
    padding: 4px 10px;
    border-radius: 999px;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    transition: background 150ms ease, border-color 150ms ease, color 150ms ease;
  }
  .hub-module-pill:hover {
    background: rgba(255, 255, 255, 0.96);
    border-color: var(--accent);
  }
  .hub-module-pill.is-expanded,
  .hub-module-pill[aria-expanded="true"] {
    background: var(--accent);
    color: #ffffff;
    border-color: var(--accent);
  }
  .hub-folder-panel {
    margin-top: 10px;
    padding: 10px 12px;
    border-radius: 12px;
    background: rgba(255, 255, 255, 0.78);
    border: 1px solid rgba(15, 23, 42, 0.12);
    max-height: 220px;
    overflow-y: auto;
  }
  .hub-member-list {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-top: 8px;
  }
  .hub-member-btn {
    cursor: pointer;
    font-size: 0.75rem;
    padding: 4px 9px;
    border-radius: 8px;
    border: 1px solid rgba(15, 23, 42, 0.14);
    background: rgba(255, 255, 255, 0.9);
    color: var(--ink);
  }
  .hub-member-btn:hover {
    border-color: var(--accent);
    background: #ffffff;
  }
  .hub-counts-row {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    align-items: center;
  }
  .main-wrap > *, .card, .branch-card, .sim-pane, .hub-summary-card, .journey-card, .feature-card {
    min-width: 0;
    max-width: 100%;
    overflow-wrap: anywhere;
  }
  .hub-member-btn, .ev-link-btn, .hub-module-pill {
    max-width: 100%;
    overflow-wrap: anywhere;
    word-break: break-word;
    text-align: start;
  }
  @media (max-width: 420px) {
    .toolbar { flex-wrap: wrap; }
    .toolbar input[type="search"], .toolbar select { max-width: 100%; min-width: 0; flex: 1 1 100%; }
    .cosmos-hud { inset-inline-end: 10px; font-size: 0.70rem; }
  }

button[hidden]{display:none!important}
#detail-panel,#main-content{scroll-margin-top:140px}
/* Compact editorial view with a linked, keyboard-accessible route. */
:root{--bg-canvas:#f5f5f0;--bg-surface:#fff;--text-primary:#122e2a;--text-secondary:#3c514e;--text-tertiary:#50645f;--accent-primary:#006354;--accent-primary-hover:#004b40;--radius-sm:6px;--radius-md:8px;--radius-lg:12px;--shadow-sm:none;--shadow-md:none}
:lang(fa) body {font-family:Tahoma,"Segoe UI",Arial,sans-serif;line-height:1.88}
.card,.card-hero,.topbar,.journey-card,.detail-panel{box-shadow:none;background:#fff}
.card-hero{border-inline-start:1px solid var(--border-subtle)}
.dest-nav button,.badge,.file-pill{border-radius:6px}
.dest-nav button:not([aria-selected=true]){background:transparent;border-color:transparent}
.dest-nav button:hover{border-color:var(--accent-primary)}
.dest-nav button[aria-selected=true]{background:#123b35;color:#fff}
.brand-mark{background:#153d36;color:#dcf5a9}
.brand-title{unicode-bidi:isolate}
:focus-visible{outline:3px solid #c85a08!important;outline-offset:3px}
.trace-panel{background:#123b35;color:#fff;padding:clamp(16px,2.6vw,32px);border-radius:12px;margin-bottom:16px;overflow-wrap:anywhere}
.trace-label,.trace-footer{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px;font-size:.86rem;color:#c7ded6}
.trace-label span:first-child{color:#d1f6a5;font-weight:700}
.trace-label span:first-child:before{content:"";display:inline-block;width:.53rem;height:.53rem;background:currentColor;border-radius:50%;margin-inline-end:.6rem}
.trace-panel h2{font-size:clamp(1.25rem,2.35vw,2rem);font-weight:600;line-height:1.4;margin:8px 0 22px;text-align:match-parent;color:#fff}
.trace-rail,.outcomes{display:flex;align-items:stretch;gap:22px;position:relative}
.trace-panel button{color:#fff;background:#1c4c43;box-shadow:none;border:1px solid #598478;position:relative;min-width:0;white-space:normal;text-align:start;flex:1 1 0;display:flex;flex-direction:column;align-items:start;justify-content:center;gap:7px;padding:13px 12px;border-radius:8px;overflow:visible;min-height:44px}
.trace-panel button bdi,.trace-panel button span{font-size:.89rem;line-height:1.55;white-space:normal;overflow-wrap:anywhere;max-width:100%;min-width:0}
.trace-panel button bdi{font-family:ui-monospace,consolas,monospace;font-weight:400;color:#def3eb;font-size:.79rem}
.trace-panel button i{display:inline-block;font-style:normal;color:#d1f6a5;margin-inline-end:4px}
.trace-rail.linked button+button:before{content:"";position:absolute;inset-inline-start:-23px;top:50%;width:22px;border-top:1px solid #c5dcd5}
.trace-rail.linked button+button:after{content:"";position:absolute;inset-inline-start:-9px;top:calc(50% - 3px);height:6px;width:6px;border-top:1px solid #c5dcd5;border-inline-end:1px solid #c5dcd5;transform:rotate(45deg)}
[dir=rtl] .trace-rail.linked button+button:after{transform:rotate(-45deg)}
.outcomes{margin-top:26px;gap:12px}
.outcomes:before{content:"";position:absolute;left:25%;right:25%;top:-13px;height:13px;border:1px solid #73978e;border-bottom:0;border-radius:6px 6px 0 0}
.outcomes:after{content:"";position:absolute;left:50%;top:-26px;height:13px;border-inline-start:1px solid #73978e}
.outcomes button{background:#092e28;border-color:transparent;flex-direction:row;align-items:center;justify-content:flex-start;flex-wrap:wrap;gap:8px 14px}
.outcomes button bdi{font-weight:700;letter-spacing:.02em;color:#d1f6a5}
.outcomes button.no bdi{color:#ffb48e}
.trace-panel button:hover,.trace-panel button:focus-visible{background:#295d50;border-color:#c9ef9c;color:white}
.trace-footer{margin-top:14px}
.trace-panel #trace-go{display:inline-flex;flex:0 1 auto;flex-direction:row;background:transparent;border:0;color:#d1f6a5;padding:4px 0;align-items:center;min-height:36px}
.trace-panel #trace-go:hover{text-decoration:underline}
.kpi-grid{gap:0;border-block:1px solid var(--border-subtle)}
.kpi-grid .kpi{background:none;border:0;box-shadow:none;border-radius:0}
.kpi-grid .kpi .val{color:var(--text-primary)}
.detail-panel{border-top:3px solid #236550}
@media(min-width:1150px){
 .journey-steps{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(175px,100%),1fr));gap:18px;align-items:stretch}
 .journey-steps .step-row{position:relative;display:flex;flex-direction:column;align-items:stretch;min-width:0;gap:8px}
 .step-row:before{display:none}
 .step-row:not(:last-child):after{content:"";height:1px;position:absolute;top:14px;inset-inline-start:34px;width:calc(100% - 20px);background:#90aba3}
 .step-chip{height:100%;justify-content:start;min-width:0;text-align:start}
 .step-chip-top{flex-wrap:wrap}
 .step-chip strong,.step-chip .caption{min-width:0;overflow-wrap:anywhere}
}
@media(max-width:1199px) and (min-width:721px){
 .trace-rail{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
 .trace-rail.linked button+button:before,.trace-rail.linked button+button:after{display:none}
}
@media(max-width:720px){
 .trace-rail,.outcomes{flex-direction:column;gap:12px}
 .trace-panel button{flex:1 1 auto;flex-direction:row;align-items:center;justify-content:space-between;flex-wrap:wrap;padding:10px;gap:4px}
 .trace-rail.linked button+button:before{top:-13px;inset-inline-start:17px;width:1px;height:12px;border:0;border-inline-start:1px solid #a3c2ba}
 .trace-rail.linked button+button:after,.outcomes:before,.outcomes:after{display:none}
 .outcomes{margin-top:15px;padding-top:15px;border-top:1px solid #658b81}
 .trace-label,.trace-footer{font-size:.8rem}
 .trace-panel h2{margin-bottom:14px}
 .trace-footer{margin-top:10px}
 .topbar{position:static}
 .brand{flex-wrap:wrap;width:100%}
 .brand-title{max-width:100%}
 .dest-nav{display:flex;flex-wrap:wrap;gap:3px}
 .dest-nav button{max-width:100%;white-space:normal;padding-inline:8px}
}
@media print{.trace-panel,.trace-panel *{background:white!important;color:#172e28!important;border-color:#888!important}.trace-panel{break-inside:avoid}}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <span class="brand-mark" aria-hidden="true">
        <svg class="icon" viewBox="0 0 24 24"><path d="M12 2L3 7l9 5 9-5-9-5z"/><path d="M3 12l9 5 9-5"/><path d="M3 17l9 5 9-5"/></svg>
      </span>
      <h1 class="brand-title" id="ui-title">__REPO_TITLE__</h1>
      <span class="badge badge-warn" id="ui-verify-badge"></span>
    </div>
    <div class="controls" role="group" aria-label="Atlas controls">
      <div class="segmented" role="group" aria-label="View mode">
        <button type="button" id="mode-owner" aria-pressed="true"></button>
        <button type="button" id="mode-dev" aria-pressed="false"></button>
      </div>
      <button type="button" id="lang-toggle" aria-pressed="false"></button>
    </div>
  </div>
  <nav class="dest-nav" id="dest-nav" role="tablist" aria-label="Atlas destinations"></nav>
</header>

<main class="main-wrap">
  <section class="main-col" id="main-content" aria-live="polite"></section>
  <aside class="detail-panel" id="detail-panel" aria-label="Selected item details">
    <h3 id="detail-heading" tabindex="-1" class="detail-heading-focus"></h3>
    <button id="back-to-trace" type="button" hidden></button>
    <div id="detail-body" class="muted"></div>
  </aside>
</main>

<script id="gistatlas-data" type="application/json+base64">__B64_PAYLOAD__</script>
<script>
(function () {
  "use strict";

  const ICONS = {
    overview: '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>',
    journeys: '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="5" cy="6" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M7.5 6h6a3.5 3.5 0 0 1 0 7h-3a3.5 3.5 0 0 0 0 7h6"/></svg>',
    system_map: '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M10.8 7.2L6.2 16.8M13.2 7.2l4.6 9.6M7.5 19h9"/></svg>',
    errors: '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M10.3 3.9L2.8 17a2 2 0 0 0 1.7 3h15a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>',
    changes: '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3v18"/><path d="M5 8h4"/><path d="M7 6v4"/><path d="M15 16h4"/></svg>',
    layers: '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l9 4.5-9 4.5-9-4.5L12 3z"/><path d="M3 12l9 4.5 9-4.5"/><path d="M3 16.5L12 21l9-4.5"/></svg>',
    feature: '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16"/><path d="M4 12h16"/><path d="M4 18h10"/></svg>',
    book: '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v18H6.5A2.5 2.5 0 0 1 4 18.5v-13z"/><path d="M8 7h8"/><path d="M8 11h6"/></svg>',
    copy: '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    spark: '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l2.2 5.8L20 11l-5.8 2.2L12 19l-2.2-5.8L4 11l5.8-2.2L12 3z"/></svg>',
    shield: '<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg>',
  };

  const I18N = {
    en: {
      destinations: [
        { id: "overview", label: "Overview", q: "What does this project do?", desc: "Plain-language project story, architectural layers, and feature-by-feature guides." },
        { id: "journeys", label: "User journeys", q: "What happens step-by-step when a user takes an action?", desc: "Clear walkthroughs from initial user request through business logic, storage, and messages." },
        { id: "system_map", label: "System map", q: "How are the pieces of this project connected?", desc: "Layer-colored interactive architecture map and accessible component table." },
        { id: "errors", label: "Errors and messages", q: "Where do errors happen and what does the user see?", desc: "Internal developer diagnostics clearly separated from localized user-facing messages." },
        { id: "changes", label: "Changes and verification", q: "What changed and is it safe to release?", desc: "Blast-radius impact pack, exact before/after diffs, and verification receipt." },
      ],
      mode_owner: "Owner view",
      mode_dev: "Technical view",
      lang_btn: "فارسی",
      verified: "Verified",
      unverified: "Unverified",
      stale: "Stale",
      failed: "Verification failed",
      sim_tests: "Linked tests",
      kpi_files: "Indexed files",
      kpi_parsed: "Parsed files",
      kpi_nodes: "Components",
      kpi_edges: "Connections",
      kpi_routes: "Entrypoints",
      kpi_unknowns: "Open unknowns",
      layers_heading: "How the project is layered",
      layers_sub: "Every file fits into one of five clear responsibilities so you know where to look.",
      talks_to: "Connects to",
      features_heading: "How each feature works",
      features_sub: "Explore each functional area, see what could break if you edit it, and copy a safe AI prompt.",
      feat_files: "Core files",
      feat_routes: "Entrypoints",
      feat_logic: "Main operations",
      feat_blast: "If you edit this, check these dependent files",
      feat_tests: "Tests to run after editing",
      feat_prompt_lbl: "Safe prompt for your AI coding agent",
      copy_prompt: "Copy AI prompt",
      glossary_heading: "Plain-language concept guide",
      glossary_toggle_show: "Show concept guide",
      glossary_toggle_hide: "Hide concept guide",
      detail_heading: "Component Inspector",
      detail_empty: "Click any feature file, journey step, map node, or table row to see what it does, what depends on it, and exact file evidence.",
      detail_role: "What this component does",
      detail_called_by: "What depends on this (blast radius)",
      detail_depends_on: "What this component uses",
      detail_ai_prompt: "Ask your AI agent safely",
      search_placeholder: "Filter by name, path, or message...",
      status_all: "All statuses",
      status_confirmed: "Static confirmed",
      status_repo_declared: "Repo declared",
      status_owner_approved: "Owner approved",
      view_graph: "Interactive map",
      view_table: "Accessible table",
      zoom_in: "Zoom in",
      zoom_out: "Zoom out",
      zoom_fit: "Fit",
      shown_fmt: (s, m) => `${s} shown / ${m} matched`,
      empty_match: "No items match your current filter.",
      empty_journeys: "No routes, UI actions, or scheduled entrypoints were detected in this snapshot.",
      empty_errors: "No exception classes or localized user messages were detected in this snapshot.",
      empty_changes: "No impact pack or snapshot comparison was attached to this export.",
      sim_title: "Error & message simulator",
      sim_badge: "SIMULATED (STATIC MODEL)",
      sim_select_label: "Choose an error or message",
      sim_internal: "Behind the scenes (developer diagnostic)",
      sim_user_msg: "What the user sees (localized messages)",
      sim_no_user_msg: "No user-facing message is statically mapped to this exception.",
      sim_raised_by: "Triggered in",
      sim_caught_by: "Handled in",
      impact_title: "Blast-radius impact pack",
      impact_seeds: "Changed / starting files",
      impact_affected: "Production files that may be affected",
      impact_tests: "Automated tests to run",
      diff_title: "Before / After comparison",
      diff_added: "Added files",
      diff_removed: "Removed files",
      diff_modified: "Modified files",
      diff_values: "Exact message & rule changes",
      diff_before: "Before",
      diff_after: "After",
      receipt_title: "Verification receipt",
      receipt_none: "No verified receipt recorded for this snapshot.",
      copy_path: "Copy path",
      copy_ok: "Copied",
      copy_fail: "Copy unavailable",
      col_name: "Component",
      col_kind: "Kind",
      col_path: "Location",
      col_degree: "Links",
      col_status: "Status",
      qualified: "Qualified ID",
      evidence: "Source evidence",
      hub_note: (shown, total) => shown < total ? `Showing top ${shown} hub-prioritized components out of ${total}. Use search or table view to inspect all.` : "",
      layer_names: { entry: "Entrypoints", logic: "Business logic", data: "Data & config", messages: "Errors & messages", tests: "Tests" },
    },
    fa: {
      destinations: [
        { id: "overview", label: "نمای کلی", q: "این پروژه چه کار می‌کند؟", desc: "توضیح سادهٔ معماری، لایه‌های سیستم و راهنمای کاربردی تک‌تک بخش‌های پروژه." },
        { id: "journeys", label: "مسیرهای کاربر", q: "وقتی کاربر کاری انجام می‌دهد قدم‌به‌قدم چه اتفاقی می‌افتد؟", desc: "روایت گام‌به‌گام از شروع درخواست کاربر تا اجرای منطق اصلی، داده و پیام نهایی." },
        { id: "system_map", label: "نقشهٔ سیستم", q: "اجزای مختلف پروژه چطور به هم وصل‌اند؟", desc: "نقشهٔ تعاملی با تفکیک رنگی لایه‌ها و جدول دسترس‌پذیر تمام اجزا." },
        { id: "errors", label: "خطاها و پیام‌ها", q: "خطاها کجا رخ می‌دهند و کاربر دقیقاً چه می‌بیند؟", desc: "جداسازی شفاف خطاهای فنی پشت صحنه از پیام‌های نمایش‌داده‌شده به کاربر." },
        { id: "changes", label: "تغییرات و شواهد آزمون", q: "چه چیزی عوض شده و آیا پروژه آمادهٔ انتشار است؟", desc: "شعاع اثر تغییرات، مقایسهٔ دقیق قبل و بعد و رسید تایید آزمون‌ها." },
      ],
      mode_owner: "نمای مالک محصول",
      mode_dev: "نمای فنی",
      lang_btn: "English",
      verified: "تاییدشده",
      unverified: "تاییدنشده",
      stale: "نیاز به همگام‌سازی",
      failed: "آزمون ناموفق",
      sim_tests: "آزمون‌های مرتبط",
      kpi_files: "فایل‌های فهرست‌شده",
      kpi_parsed: "فایل‌های تحلیل‌شده",
      kpi_nodes: "اجزای سیستم",
      kpi_edges: "ارتباط‌ها",
      kpi_routes: "نقاط ورودی",
      kpi_unknowns: "موارد نامشخص",
      layers_heading: "لایه‌های معماری پروژه",
      layers_sub: "تمام فایل‌های پروژه در پنج لایهٔ مشخص قرار می‌گیرند تا همیشه بدانید هر مسئولیت کجاست.",
      talks_to: "متصل به",
      features_heading: "راهنمای کارکرد هر بخش (قابلیت)",
      features_sub: "ببینید هر قابلیت دقیقاً چه می‌کند، تغییر آن روی چه فایل‌هایی اثر می‌گذارد و چه پرامپت امنی به هوش مصنوعی بدهید.",
      feat_files: "فایل‌های اصلی این بخش",
      feat_routes: "نقاط ورودی",
      feat_logic: "عملیات‌های کلیدی",
      feat_blast: "اگر این بخش را تغییر دهید، این فایل‌های وابسته را هم بررسی کنید",
      feat_tests: "آزمون‌هایی که باید پس از تغییر اجرا شوند",
      feat_prompt_lbl: "پرامپت آماده و امن برای دستیار کدنویسی هوش مصنوعی",
      copy_prompt: "کپی پرامپت امن",
      glossary_heading: "راهنمای سادهٔ مفاهیم پروژه",
      glossary_toggle_show: "نمایش راهنمای مفاهیم",
      glossary_toggle_hide: "بستن راهنمای مفاهیم",
      detail_heading: "توضیح و شواهد جزء انتخاب‌شده",
      detail_empty: "روی نام فایل، مرحلهٔ مسیر یا گرهٔ نقشه کلیک کنید تا نقش آن، بخش‌های وابسته و شواهد دقیق کد را ببینید.",
      detail_role: "این بخش دقیقاً چه نقشی دارد؟",
      detail_called_by: "چه بخش‌هایی به این وابسته‌اند؟ (شعاع اثر)",
      detail_depends_on: "این بخش از چه چیزهایی استفاده می‌کند؟",
      detail_ai_prompt: "پرامپت امن برای ویرایش این جزء",
      search_placeholder: "جست‌وجو بر اساس نام، مسیر فایل یا متن پیام...",
      status_all: "همهٔ وضعیت‌ها",
      status_confirmed: "تایید ایستا",
      status_repo_declared: "اعلام‌شده در مخزن",
      status_owner_approved: "تاییدشده توسط مالک",
      view_graph: "نقشهٔ تعاملی",
      view_table: "جدول دسترس‌پذیر",
      zoom_in: "بزرگ‌نمایی",
      zoom_out: "کوچک‌نمایی",
      zoom_fit: "تنظیم قاب",
      shown_fmt: (s, m) => `نمایش ${fmtNum(s)} از ${fmtNum(m)} مورد`,
      empty_match: "هیچ موردی با فیلتر فعلی مطابقت ندارد.",
      empty_journeys: "در این اسنپ‌شات هیچ مسیر API، اقدام رابط کاربری یا کار زمان‌بندی‌شده شناسایی نشد.",
      empty_errors: "در این اسنپ‌شات هیچ خطا یا پیام کاربری بومی‌سازی‌شده شناسایی نشد.",
      empty_changes: "بستهٔ اثرگذاری یا مقایسهٔ اسنپ‌شات به این خروجی پیوست نشده است.",
      sim_title: "شبیه‌ساز خطا و پیام کاربر",
      sim_badge: "شبیه‌سازی (مدل ایستا)",
      sim_select_label: "یک خطا یا پیام انتخاب کنید",
      sim_internal: "پشت صحنهٔ کد (تشخیص فنی توسعه‌دهنده)",
      sim_user_msg: "چیزی که کاربر می‌بیند (پیام‌های بومی‌سازی‌شده)",
      sim_no_user_msg: "هیچ پیام کاربری به‌صورت ایستا به این خطا متصل نشده است.",
      sim_raised_by: "محل رخداد خطا",
      sim_caught_by: "محل مدیریت خطا",
      impact_title: "بستهٔ شعاع اثر تغییرات",
      impact_seeds: "فایل‌های مبدأ / تغییریافته",
      impact_affected: "فایل‌های عملیاتی که ممکن است تحت‌تأثیر قرار بگیرند",
      impact_tests: "آزمون‌هایی که باید اجرا شوند",
      diff_title: "مقایسهٔ دقیق قبل و بعد",
      diff_added: "فایل‌های اضافه‌شده",
      diff_removed: "فایل‌های حذف‌شده",
      diff_modified: "فایل‌های ویرایش‌شده",
      diff_values: "تغییرات دقیق متن پیام‌ها و قوانین",
      diff_before: "قبل از تغییر",
      diff_after: "پس از تغییر",
      receipt_title: "رسید تایید آزمون‌ها",
      receipt_none: "برای این اسنپ‌شات هنوز رسید تایید ثبت نشده است.",
      copy_path: "کپی مسیر",
      copy_ok: "کپی شد",
      copy_fail: "کپی در دسترس نیست",
      col_name: "نام جزء",
      col_kind: "نوع",
      col_path: "مکان فایل",
      col_degree: "اتصال‌ها",
      col_status: "وضعیت",
      qualified: "شناسهٔ کامل فنی",
      evidence: "شواهد مستقیم از کد",
      hub_note: (shown, total) => shown < total ? `نمایش ${fmtNum(shown)} جزء محوری (هاب) از مجموع ${fmtNum(total)} مورد. برای مشاهدهٔ همه از جست‌وجو یا جدول استفاده کنید.` : "",
      layer_names: { entry: "درگاه‌های ورود", logic: "منطق اصلی", data: "داده‌ها و تنظیمات", messages: "خطاها و پیام‌ها", tests: "آزمون‌ها" },
    },
  };

  function decodeBase64Utf8(b64) {
    const bin = atob(b64.trim());
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return JSON.parse(new TextDecoder("utf-8").decode(bytes));
  }

  const DATA = decodeBase64Utf8(document.getElementById("gistatlas-data").textContent);
  const NODES_BY_ID = new Map(DATA.nodes.map(n => [n.id, n]));

  const state = {
    lang: document.documentElement.lang === "fa" ? "fa" : "en",
    dest: "overview",
    mode: "owner",
    search: "",
    statusFilter: "all",
    mapMode: "graph",
    zoom: 1,
    selectedNodeId: null,
    selectedErrorIdx: 0,
    showGlossary: false,
  };

  function t() { return I18N[state.lang]; }

  function fmtNum(val) {
    const s = String(val == null ? 0 : val);
    if (state.lang !== "fa") return s;
    return s.replace(/\d/g, d => "۰۱۲۳۴۵۶۷۸۹"[Number(d)]);
  }

  function normalizeSearch(str) {
    return String(str == null ? "" : str)
      .replace(/\u064a|\u0649/g, "\u06cc")
      .replace(/\u0643/g, "\u06a9")
      .replace(/\u200c/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .toLowerCase();
  }

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function bdi(text) {
    return `<bdi dir="ltr" class="mono">${esc(text)}</bdi>`;
  }

  function truncate(str, maxLen) {
    const s = String(str || "");
    return s.length > maxLen ? s.slice(0, maxLen - 1) + "…" : s;
  }

  async function copyText(text, statusEl) {
    const tr = t();
    try {
      if (!navigator.clipboard || !navigator.clipboard.writeText) throw new Error("no clipboard");
      await navigator.clipboard.writeText(text);
      if (statusEl) statusEl.textContent = tr.copy_ok;
    } catch (_err) {
      if (statusEl) statusEl.textContent = tr.copy_fail;
    }
  }

  function syncTopChrome() {
    const tr = t();
    document.documentElement.lang = state.lang;
    document.documentElement.dir = state.lang === "fa" ? "rtl" : "ltr";

    const badge = document.getElementById("ui-verify-badge");
    const vstate = DATA.verification_state || "unverified";
    badge.className = "badge " + (vstate === "verified" ? "badge-ok" : ((vstate === "stale" || vstate === "failed") ? "badge-danger" : "badge-warn"));
    badge.textContent = tr[vstate] || tr.unverified;

    const mOwner = document.getElementById("mode-owner");
    const mDev = document.getElementById("mode-dev");
    const lBtn = document.getElementById("lang-toggle");
    mOwner.textContent = tr.mode_owner;
    mDev.textContent = tr.mode_dev;
    lBtn.textContent = tr.lang_btn;
    mOwner.setAttribute("aria-pressed", String(state.mode === "owner"));
    mDev.setAttribute("aria-pressed", String(state.mode === "dev"));
    lBtn.setAttribute("aria-pressed", String(state.lang === "fa"));

    const nav = document.getElementById("dest-nav");
    nav.innerHTML = tr.destinations.map(d =>
      `<button type="button" role="tab" data-dest="${d.id}" aria-selected="${state.dest === d.id}" aria-pressed="${state.dest === d.id}">${ICONS[d.id] || ""}${esc(d.label)}</button>`
    ).join("");
    nav.setAttribute("aria-label",state.lang==="fa"?"بخش‌های اطلس":"Atlas sections");
    document.querySelector(".controls").setAttribute("aria-label",state.lang==="fa"?"تنظیمات نمایش":"Atlas controls");
    document.querySelector(".segmented").setAttribute("aria-label",state.lang==="fa"?"حالت نمایش":"View mode");
    document.querySelector(".detail-panel").setAttribute("aria-label",tr.detail_heading);
    nav.querySelectorAll("button").forEach((btn,i,list) => {
      btn.tabIndex = btn.dataset.dest===state.dest ? 0 : -1;
      btn.addEventListener("keydown",ev=>{
        if(!["ArrowRight","ArrowLeft","Home","End"].includes(ev.key))return;
        ev.preventDefault();
        let next=i+(ev.key==="ArrowRight"?1:-1)*(state.lang==="fa"?-1:1);
        if(ev.key==="Home")next=0;
        if(ev.key==="End")next=list.length-1;
        list[(next+list.length)%list.length].click();
      });
      btn.addEventListener("click", () => {
        state.dest = btn.dataset.dest;
        renderAll();
        nav.querySelector(`[data-dest="${state.dest}"]`).focus({preventScroll:true});
      });
    });
    document.getElementById("detail-heading").innerHTML = `${ICONS.shield}<span>${esc(tr.detail_heading)}</span>`;
  }


  function bdiText(txt, loc) {
    const s = String(txt || "");
    const isLatin = loc === "en" || (!/[\u0600-\u06FF]/.test(s) && /[A-Za-z]/.test(s));
    return isLatin ? `<bdi dir="ltr">${esc(s)}</bdi>` : esc(s);
  }

  function humanizeGuard(cond, lang) {
    const c = String(cond || "").trim();
    if (!c) return "";
    const low = c.toLowerCase();
    if (/^not\s+is_open\b|^!\s*is_open\b|is_open\s*==\s*false/i.test(low)) {
      return lang === "fa"
        ? "وقتی مقدار is_open برابر false است"
        : "When is_open is false";
    }
    if (/^not\s+([a-z0-9_]+)$/i.test(c)) {
      const m = c.match(/^not\s+([a-z0-9_]+)$/i);
      const name = m[1].replace(/_/g, " ");
      return lang === "fa"
        ? `وقتی شرط «${name}» برقرار نیست`
        : `When "${name}" is false or disabled`;
    }
    if (/<=\s*0|==\s*0/.test(low)) {
      return lang === "fa"
        ? "وقتی ظرفیت یا مقدار به صفر برسد"
        : "When capacity or count reaches zero";
    }
    return lang === "fa"
      ? "شرط کنترل مسیر در کد"
      : "Branch guard condition in code";
  }

  function restoreFocus(selector, fallbackId = "detail-heading") {
    try {
      let target = selector ? document.querySelector(selector) : null;
      if (!target && fallbackId) target = document.getElementById(fallbackId);
      if (target && typeof target.focus === "function") {
        target.focus({ preventScroll: true });
      }
    } catch (_) {}
  }

  function renderDetail() {
    const tr = t();
    const box = document.getElementById("detail-body");
    const nd = state.selectedNodeId ? NODES_BY_ID.get(state.selectedNodeId) : null;
    if (!nd) {
      const fa=state.lang==="fa";
      box.innerHTML=`<p>${esc(tr.detail_empty)}</p>
        <hr><h4>${fa?"چطور این نقشه را بخوانیم؟":"Reading the evidence"}</h4>
        <p>${fa?"خط بین دو بخش، ارتباطی است که در کد پیدا شده است. ممکن است هنگام اجرا مسیر دیگری طی شود.":"Lines show links found in source. A running application can take other paths."}</p>
        <p>${fa?"در بخش مسیرهای کاربر، پاسخ کد و انتظار آزمون را مقایسه کنید. برای بررسی آخرین اجرای آزمون‌ها، به بخش تغییرات بروید.":"Compare the response with test expectations in User journeys. Check Changes and verification for an actual test run."}</p>`;
      return;
    }
    const perLocInit = (nd.properties && nd.properties.per_locale) || {};
    const activeLocKey = (state.selectedLocale && perLocInit[state.selectedLocale]) ? state.selectedLocale : "";
    const activeLocInfo = activeLocKey ? perLocInit[activeLocKey] : null;
    const locStr = activeLocInfo && activeLocInfo.path
      ? `${activeLocInfo.path}:${activeLocInfo.start_line || 1}`
      : (nd.path ? `${nd.path}:${nd.start_line || 1}` : nd.qualified_name);
    const roleText = state.lang === "fa" ? fmtNum(nd.role_fa) : nd.role_en;
    const layerLabel = (tr.layer_names && tr.layer_names[nd.layer]) || nd.layer;

    const aiPrompt = state.lang === "fa"
      ? `می‌خواهم جزء «${nd.name}» در مسیر ${locStr} را بررسی یا اصلاح کنم. لطفاً قبل از تغییر، وابستگی‌های ورودی آن (${(nd.called_by || []).map(x => x.path || x.name).slice(0, 4).join("، ") || "موردی ثبت نشده"}) را بررسی کن تا بخش دیگری خراب نشود.`
      : `Inspect and update "${nd.name}" at ${locStr}. Check its incoming dependents (${(nd.called_by || []).map(x => x.path || x.name).slice(0, 4).join(", ") || "none detected"}) before editing to avoid regressions.`;

    let html = `
      <div style="display:flex; flex-wrap:wrap; align-items:center; gap:6px; margin-bottom:8px;">
        <strong style="font-size:1rem;">${esc(nd.name)}</strong>
        <span class="badge badge-accent">${esc(layerLabel)}</span>
        <span class="badge badge-neutral">${esc(nd.kind)}</span>
      </div>
      <div style="margin-bottom:8px; word-break:break-all;">${bdi(locStr)}</div>
      <div style="display:flex; flex-wrap:wrap; align-items:center; gap:6px; margin-bottom:10px;">
        ${nd.path ? `<button type="button" id="copy-loc-btn">${ICONS.copy}${esc(tr.copy_path)}</button>` : ""}
        <button type="button" class="btn-soft" id="copy-node-prompt">${ICONS.spark}${esc(tr.copy_prompt)}</button>
        <span id="copy-status" class="caption"></span>
      </div>
      <div class="detail-section">
        <h4>${esc(tr.detail_role)}</h4>
        <p class="muted">${esc(roleText)}</p>
      </div>
    `;

    if (nd.called_by && nd.called_by.length) {
      const totalCalled = nd.total_called_by || nd.called_by.length;
      const calledSuffix = totalCalled > nd.called_by.length
        ? (state.lang === "fa" ? ` (${fmtNum(totalCalled)} کل، نمایش ${fmtNum(nd.called_by.length)})` : ` (${totalCalled} total, showing ${nd.called_by.length})`)
        : "";
      html += `<div class="detail-section"><h4>${esc(tr.detail_called_by)}${esc(calledSuffix)}</h4><div class="chip-row">` +
        nd.called_by.map(c => `<button type="button" class="node-chip" data-pick-nid="${esc(c.id)}">${esc(c.name)}</button>`).join("") +
        `</div></div>`;
    }
    if (nd.depends_on && nd.depends_on.length) {
      html += `<div class="detail-section"><h4>${esc(tr.detail_depends_on)}</h4><div class="chip-row">` +
        nd.depends_on.map(c => `<button type="button" class="node-chip" data-pick-nid="${esc(c.id)}">${esc(c.name)}</button>`).join("") +
        `</div></div>`;
    }

    if (state.mode === "dev") {
      html += `
        <div class="detail-section">
          <h4>${esc(tr.qualified)}</h4>
          <div style="word-break:break-all;">${bdi(nd.qualified_name)}</div>
          <div class="caption" style="margin-top:4px;">${esc(tr.col_status)}: ${esc(nd.status)}</div>
        </div>
      `;
    }

    const perLoc = nd.properties && nd.properties.per_locale;
    if (perLoc && Object.keys(perLoc).length) {
      html += `<div class="detail-section"><h4>${esc(tr.sim_user_msg)}</h4><ul class="detail-list">`;
      const entries = Object.entries(perLoc).sort((a, b) => (a[0] === activeLocKey ? -1 : (b[0] === activeLocKey ? 1 : a[0].localeCompare(b[0]))));
      for (const [loc, info] of entries) {
        const isActiveLoc = loc === activeLocKey;
        html += `<li class="${isActiveLoc ? "is-active-locale" : ""}" data-detail-locale="${esc(loc)}"><span class="badge ${isActiveLoc ? "badge-accent" : "badge-neutral"}">${esc(loc.toUpperCase())}</span> ${bdiText(info.text, loc)} ${bdi(info.path + ":" + (info.start_line || 1))}</li>`;
      }
      html += `</ul></div>`;
    }

    if (nd.evidence && nd.evidence.length) {
      html += `<div class="detail-section"><h4>${esc(tr.evidence)}</h4><ul class="detail-list">`;
      for (const ev of nd.evidence) {
        html += `<li>${bdi(ev.path + ":" + ev.start_line)} — ${esc(ev.claim)}</li>`;
      }
      html += `</ul></div>`;
    }

    box.innerHTML = html;

    const statusEl = document.getElementById("copy-status");
    const copyBtn = document.getElementById("copy-loc-btn");
    if (copyBtn) copyBtn.addEventListener("click", () => copyText(locStr, statusEl));
    const promptBtn = document.getElementById("copy-node-prompt");
    if (promptBtn) promptBtn.addEventListener("click", () => copyText(aiPrompt, statusEl));
    box.querySelectorAll("[data-pick-nid]").forEach(btn => {
      btn.addEventListener("click", () => {
        state.selectedNodeId = btn.dataset.pickNid;
        renderDetail();
      });
    });
  }

  function overviewTrace() {
    const fa = state.lang === "fa";
    const tr = (en,ir) => fa ? ir : en;
    const errors = new Map((DATA.error_catalog||[]).map(e => [e.id,e]));
    const paths = DATA.journeys || [];
    const j = paths.find(x=>x.success_http_status && x.error_step_ids.length) || paths.find(x=>x.steps.length>1) || paths[0];
    const label = {
       client:tr("Start","شروع درخواست"), entry:tr("Entry point","ورود به سامانه"),
       handler:tr("Handler","پردازش درخواست"), downstream:tr("Called code","اجرای تابع")
    };
    let nodes = [], results = "", heading = "";
    if (j) {
      const steps = j.steps;
      const distinct = ["client","entry","handler","downstream"].map(role=>steps.find(s=>s.role===role)).filter(Boolean);
      nodes = distinct.map(s=>({id:s.id,title:label[s.role],text:s.label}));
      heading = j.title;
      const msg = (j.error_step_ids||[]).map(id=>errors.get(id)).filter(Boolean);
      const ok = j.success_http_status;
      const values = [];
      if(ok) values.push({id:(j.success_source||j).id,cls:"yes",name:"HTTP "+ok,value:j.success_return_value||tr("Success response","پاسخ موفق")});
      for (const e of msg.slice(0,2)) {
        const m = (e.messages||[]).find(v=>v.translations && v.translations[state.lang]);
        values.push({id:e.id,cls:"no",name:e.http_status ? "HTTP "+e.http_status : tr("Exception","استثنا"),value:m ? m.translations[state.lang] : e.name});
      }
      if(values.length) results=`<div class="outcomes">${values.map(v=>`<button type="button" class="${v.cls}" data-nid="${esc(v.id)}"><bdi dir="ltr">${esc(v.name)}</bdi><span dir="auto">${esc(v.value)}</span></button>`).join("")}</div>`;
    } else {
      const linked = DATA.nodes.filter(n=>n.total_called_by>0).sort((a,b)=>b.total_called_by-a.total_called_by).slice(0,3);
      if(!linked.length) return "";
      heading=tr("Where changes can spread","تغییر کدام بخش‌ها اثر گسترده‌تری دارد؟");
      nodes = linked.map(n=>({id:n.id,title:fmtNum(n.total_called_by)+tr(" callers"," فراخواننده"),text:n.name}));
    }
    return `<section class="trace-panel" aria-label="${tr("Project guide","راهنمای پروژه")}">
      <div class="trace-label"><span>${j ? tr("A path through the code","یک مسیر در کد") : tr("Shared components","اجزای مشترک")}</span><span>${tr("Static analysis","تحلیل ایستای کد")}</span></div>
      <h2 dir="auto">${esc(heading)}</h2>
      <div class="trace-rail ${j?"linked":""}">${nodes.map((n,i)=>`<button type="button" data-nid="${esc(n.id)}"><span><i>${fmtNum(i+1)}</i> ${esc(n.title)}</span><bdi dir="ltr">${esc(n.text)}</bdi></button>`).join("")}</div>
      ${results}
      <div class="trace-footer"><span>${tr("Select a step to inspect the source.","برای دیدن منبع، روی هر مرحله بزنید.")}</span>
      <button id="trace-go" type="button" data-go="${j?"journeys":"system_map"}">${j?tr("Follow the branches","بررسی مسیرها و آزمون‌ها"):tr("Explore dependencies","بررسی وابستگی‌ها")} <span aria-hidden="true">${fa?"←":"→"}</span></button></div>
    </section>`;
  }

  function renderOverview(container) {
    const tr = t();
    const cov = DATA.coverage || {};
    const destMeta = tr.destinations[0];
    const routesCount = DATA.nodes.filter(n => n.kind === "route" || n.kind === "ui_action" || n.kind === "schedule").length;
    const story = DATA.project_story || {};
    const storyText = state.lang === "fa" ? fmtNum(story.summary_fa) : story.summary_en;
    const layers = DATA.architecture_layers || [];
    const features = DATA.feature_guides || [];
    const glossary = DATA.glossary || [];

    const layersHtml = layers.map(l => {
      const lTitle = state.lang === "fa" ? l.title_fa : l.title_en;
      const lDesc = state.lang === "fa" ? l.desc_fa : l.desc_en;
      const talks = (l.talks_to || []).map(k => (tr.layer_names && tr.layer_names[k]) || k).join(" · ");
      const samples = (l.sample_files || []).map(f => `<span class="file-pill">${esc(f)}</span>`).join("");
      return `
        <div class="layer-card" data-layer="${esc(l.id)}">
          <div class="layer-head">
            <span class="layer-title">${esc(lTitle)}</span>
            <span class="badge badge-neutral num">${esc(fmtNum(l.node_count))}</span>
          </div>
          <p class="layer-desc">${esc(lDesc)}</p>
          ${talks ? `<div class="caption">${esc(tr.talks_to)}: ${esc(talks)}</div>` : ""}
          ${samples ? `<div class="layer-files">${samples}</div>` : ""}
        </div>
      `;
    }).join("");

    const featuresHtml = features.map((f, idx) => {
      const summary = state.lang === "fa" ? fmtNum(f.summary_fa) : f.summary_en;
      const prompt = state.lang === "fa" ? f.prompt_fa : f.prompt_en;
      const routeChips = (f.routes || []).map(r => `<button type="button" class="node-chip" data-nid="${esc(r.id)}">${esc(r.name)}</button>`).join("");
      const symChips = (f.symbols || []).slice(0, 5).map(s => `<button type="button" class="node-chip" data-nid="${esc(s.id)}">${esc(s.name)}</button>`).join("");
      const filePills = (f.files || []).slice(0, 4).map(p => `<span class="file-pill">${esc(p)}</span>`).join("");
      const blastPills = (f.blast_files || []).slice(0, 4).map(p => `<span class="file-pill">${esc(p)}</span>`).join("");
      const testPills = (f.linked_tests || []).slice(0, 3).map(p => `<span class="file-pill">${esc(p)}</span>`).join("");
      return `
        <article class="feature-card">
          <div class="feature-top">
            <h4 class="feature-name">${esc(f.title)}</h4>
            <span class="badge badge-accent num">${esc(fmtNum(f.node_count))}</span>
          </div>
          <p class="feature-summary">${esc(summary)}</p>
          ${routeChips ? `<div><div class="caption" style="margin-bottom:4px;">${esc(tr.feat_routes)}</div><div class="chip-row">${routeChips}</div></div>` : ""}
          ${symChips ? `<div><div class="caption" style="margin-bottom:4px;">${esc(tr.feat_logic)}</div><div class="chip-row">${symChips}</div></div>` : ""}
          <div class="feature-meta-block">
            ${filePills ? `<div><strong>${esc(tr.feat_files)}:</strong><div class="layer-files">${filePills}</div></div>` : ""}
            ${blastPills ? `<div><strong>${esc(tr.feat_blast)}:</strong><div class="layer-files">${blastPills}</div></div>` : ""}
            ${testPills ? `<div><strong>${esc(tr.feat_tests)}:</strong><div class="layer-files">${testPills}</div></div>` : ""}
          </div>
          <div class="prompt-box">
            <div class="caption" style="color:var(--accent-primary); font-weight:700; margin-bottom:4px;">${esc(tr.feat_prompt_lbl)}</div>
            <div>${esc(prompt)}</div>
            <div class="prompt-actions">
              <button type="button" class="btn-soft" data-copy-feat="${idx}">${ICONS.copy}${esc(tr.copy_prompt)}</button>
              <span class="caption" id="feat-copy-status-${idx}"></span>
            </div>
          </div>
        </article>
      `;
    }).join("");

    const glossaryHtml = glossary.map(g => `
      <div class="glossary-item">
        <strong>${esc(state.lang === "fa" ? g.term_fa : g.term_en)}</strong>
        <p>${esc(state.lang === "fa" ? g.def_fa : g.def_en)}</p>
      </div>
    `).join("");

    container.innerHTML = `
      ${overviewTrace()}
      <div class="card card-hero" id="view-header">
        <h2>${ICONS.overview}<span>${esc(destMeta.q)}</span></h2>
        <p class="muted" id="view-desc">${esc(destMeta.desc)}</p>
        ${storyText ? `<p class="story-lead">${esc(storyText)}</p>` : ""}
        <div class="kpi-grid" id="kpi-row">
          <div class="kpi"><span class="val num">${esc(fmtNum(cov.total_files || 0))}</span><span class="lbl">${esc(tr.kpi_files)}</span></div>
          <div class="kpi"><span class="val num">${esc(fmtNum(cov.parsed_ok_files || 0))}</span><span class="lbl">${esc(tr.kpi_parsed)}</span></div>
          <div class="kpi"><span class="val num">${esc(fmtNum(DATA.nodes.length))}</span><span class="lbl">${esc(tr.kpi_nodes)}</span></div>
          <div class="kpi"><span class="val num">${esc(fmtNum(DATA.edges.length))}</span><span class="lbl">${esc(tr.kpi_edges)}</span></div>
          <div class="kpi"><span class="val num">${esc(fmtNum(routesCount))}</span><span class="lbl">${esc(tr.kpi_routes)}</span></div>
          <div class="kpi"><span class="val num">${esc(fmtNum((DATA.unresolved || []).length))}</span><span class="lbl">${esc(tr.kpi_unknowns)}</span></div>
        </div>
        <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; margin-top:8px;">
          <div class="caption"><bdi dir="ltr" class="mono">Snapshot: ${esc(DATA.snapshot_id)} · Gen: ${esc(DATA.generation_id)}</bdi></div>
          <button type="button" id="toggle-glossary">${ICONS.book}${esc(state.showGlossary ? tr.glossary_toggle_hide : tr.glossary_toggle_show)}</button>
        </div>
      </div>

      ${state.showGlossary ? `
        <div class="card" id="glossary-card">
          <h3>${ICONS.book}<span>${esc(tr.glossary_heading)}</span></h3>
          <div class="glossary-grid">${glossaryHtml}</div>
        </div>
      ` : ""}

      <div class="card" id="layers-card">
        <h3>${ICONS.layers}<span>${esc(tr.layers_heading)}</span></h3>
        <p class="muted">${esc(tr.layers_sub)}</p>
        <div class="layer-grid">${layersHtml}</div>
      </div>

      ${features.length ? `
        <div class="card" id="features-card">
          <h3>${ICONS.feature}<span>${esc(tr.features_heading)}</span></h3>
          <p class="muted">${esc(tr.features_sub)}</p>
          <div class="feature-grid">${featuresHtml}</div>
        </div>
      ` : ""}
    `;

    const back = document.getElementById("back-to-trace");
    back.hidden = true;
    const go = document.getElementById("trace-go");
    if (go) go.onclick = () => {
      state.dest = go.dataset.go;
      renderAll();
      document.querySelector('[data-dest="'+state.dest+'"]').focus();
      document.getElementById("main-content").scrollIntoView({block:"start"});
    };
    const gBtn = document.getElementById("toggle-glossary");
    if (gBtn) gBtn.addEventListener("click", () => { state.showGlossary = !state.showGlossary; renderOverview(container); });

    container.querySelectorAll("[data-nid]").forEach(btn => {
      btn.addEventListener("click", () => {
        state.selectedNodeId = btn.dataset.nid;
        state.selectedLocale = "";
        renderDetail();
        if (window.matchMedia("(max-width: 960px)").matches) {
          back.hidden = false;
          back.textContent = state.lang === "fa" ? "بازگشت به مرحلهٔ انتخاب‌شده" : "Back to selected step";
          back.onclick = () => {
            back.hidden = true;
            btn.focus({preventScroll:true});
            btn.scrollIntoView({block:"center"});
          };
          document.getElementById("detail-heading").focus();
          document.getElementById("detail-panel").scrollIntoView({block:"start"});
        }
      });
    });

    container.querySelectorAll("[data-copy-feat]").forEach(btn => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.copyFeat);
        const feat = features[idx];
        const txt = state.lang === "fa" ? feat.prompt_fa : feat.prompt_en;
        copyText(txt, document.getElementById(`feat-copy-status-${idx}`));
      });
    });
  }

  function renderJourneys(container) {
    const tr = t();
    const destMeta = tr.destinations[1];
    const journeys = DATA.journeys || [];
    const errById = new Map((DATA.error_catalog || []).map(e => [e.id, e]));
    let body = "";
    if (!journeys.length) {
      body = `<div class="empty-state">${esc(tr.empty_journeys)}</div>`;
    } else {
      body = `<div class="journey-list">` + journeys.map(j => {
        const jSum = state.lang === "fa" ? fmtNum(j.summary_fa) : j.summary_en;
        const stepRows = j.steps.map((s, idx) => {
          const narr = state.lang === "fa" ? s.narration_fa : s.narration_en;
          const layerLbl = ({client:["Start","شروع"],entry:["Entry","ورود"],handler:["Handler","پردازش"],downstream:["Call","فراخوانی"]}[s.role]||[s.kind,s.kind])[state.lang==="fa"?1:0];
          const isSel = state.selectedNodeId === s.id;
          return `
            <div class="step-row">
              <span class="step-num num">${esc(fmtNum(idx + 1))}</span>
              <button type="button" class="step-chip ${isSel ? "is-selected" : ""}" aria-pressed="${isSel}" data-nid="${esc(s.id)}">
                <div class="step-chip-top">
                  <strong>${esc(s.label)}</strong>
                  <span class="badge badge-neutral">${esc(layerLbl)}</span>
                </div>
                <span class="step-narration">${esc(narr)}</span>
                ${s.path ? `<span class="caption">${bdi(s.path + ":" + s.line)}</span>` : ""}
              </button>
            </div>
          `;
        }).join("");

        let branchHtml = "";
        const errEntries = (j.error_step_ids || []).map(id => errById.get(id)).filter(Boolean);
        if (errEntries.length || j.success_http_status) {
          const openTests = j.open_tests || [];
          const openTestChips = openTests.length
            ? openTests.map(ot => `<button type="button" class="ev-link-btn ${state.selectedNodeId === ot.id ? "is-selected" : ""}" data-nid="${esc(ot.id)}">${esc(ot.name)} · ${bdi(ot.path + ":" + ot.line)}</button>`).join("")
            : `<span class="caption">${esc(state.lang === "fa" ? "برای این مسیر، بررسی مستقیمی در آزمون‌ها پیدا نشد." : "No dedicated success-branch assertion detected.")}</span>`;

          const errCards = errEntries.map(ec => {
            const msgBlocks = (ec.messages || []).map(m => {
              const perLoc = m.per_locale || {};
              const trans = m.translations || {};
              const locs = Array.from(new Set([...Object.keys(perLoc), ...Object.keys(trans)])).sort();
              const missingActive = locs.length > 0 && !locs.includes(state.lang);
              const fallbackNotice = missingActive
                ? `<div class="locale-fallback-notice" data-missing-locale="${esc(state.lang)}">${esc(
                    state.lang === "fa"
                      ? `ترجمهٔ فارسی (FA) در مخزن موجود نیست — نمایش پیام جایگزین (${locs.map(x => x.toUpperCase()).join(" / ")})`
                      : `No ${state.lang.toUpperCase()} locale entry found in repository — showing fallback locale (${locs.map(x => x.toUpperCase()).join(" / ")})`
                  )}</div>`
                : "";
              const rows = locs.map(lc => {
                const info = perLoc[lc] || {};
                const txt = info.text || trans[lc] || "";
                const locFile = info.path ? `${info.path}:${info.start_line || 1}` : "";
                const msgTargetId = m.id || ec.id;
                const isLocSel = state.selectedNodeId === msgTargetId && state.selectedLocale === lc;
                return `<div style="margin-top:6px;">
                  <span class="badge badge-neutral">${esc(lc.toUpperCase())}</span>
                  <span style="margin-inline-start:6px;">${bdiText(txt, lc)}</span>
                  ${locFile ? `<button type="button" class="ev-link-btn ${isLocSel ? "is-selected" : ""}" style="margin-inline-start:6px;" data-nid="${esc(msgTargetId)}" data-locale="${esc(lc)}">${bdi(locFile)}</button>` : ""}
                </div>`;
              }).join("");
              return fallbackNotice + rows;
            }).join("");

            const bTests = ec.branch_specific_tests || ec.linked_tests || [];
            const aTests = ec.association_tests || [];
            const bTestChips = bTests.length
              ? bTests.map(bt => `<button type="button" class="ev-link-btn ${state.selectedNodeId === bt.id ? "is-selected" : ""}" data-nid="${esc(bt.id)}">${esc(bt.name)} · ${bdi(bt.path + ":" + bt.line)}</button>`).join("")
              : `<span class="caption">${esc(state.lang === "fa" ? "برای این مسیر، بررسی مستقیمی در آزمون‌ها پیدا نشد." : "No branch-specific regression test detected.")}</span>`;
            const aNote = aTests.length
              ? `<div class="caption" style="margin-top:4px;">${esc(state.lang === "fa" ? "آزمون‌های مرتبط غیرمستقیم (فقط فراخوانی مشترک):" : "Association-only tests (shared handler call):")} ${aTests.map(at => `<button type="button" class="ev-link-btn" data-nid="${esc(at.id)}">${esc(at.name)}</button>`).join(" ")}</div>`
              : "";

            return `
              <div class="branch-card branch-err">
                <div style="display:flex; flex-wrap:wrap; align-items:center; gap:8px;">
                  <span class="badge badge-danger num">${ec.http_status ? "HTTP " + esc(ec.http_status) : esc(ec.name)}</span>
                  <button type="button" class="ev-link-btn ${state.selectedNodeId === ec.id ? "is-selected" : ""}" data-nid="${esc(ec.id)}"><strong>${esc(ec.name)}</strong></button>
                  <span class="caption">${esc(state.lang === "fa" ? "شاخهٔ خطا / بسته" : "Error / closed branch")}</span>
                </div>
                ${ec.internal_diagnostic ? `<details class="tech-disclosure" style="margin-top:6px;"><summary class="caption" style="cursor:pointer;">${esc(state.lang === "fa" ? "جزئیات فنی (داخلی)" : "Technical diagnostic (internal)")}</summary><div class="caption" style="margin-top:4px;">${bdi(ec.internal_diagnostic)}</div></details>` : ""}
                ${msgBlocks}
                <div class="branch-meta">
                  <strong class="caption">${esc(state.lang === "fa" ? "آزمون اختصاصی شاخه:" : "Branch-specific tests:")}</strong>
                  ${bTestChips}
                </div>
                ${(ec.messages && ec.messages.length && bTests.length) ? `<div class="caption" style="margin-top:4px; opacity:0.86;">${esc(state.lang === "fa" ? "یادداشت هم‌ترازی متن: تغییر متن فایل زبان را با تست شاخه دوباره بررسی کنید." : "Locale-sync note: verify branch test covers updated locale text when copy changes.")}</div>` : ""}
                ${aNote}
              </div>
            `;
          }).join("");

          branchHtml = `
            <div style="margin-top:12px;">
              ${j.guard_condition ? `<div class="caption" style="margin-bottom:6px;"><strong>${esc(state.lang === "fa" ? "شرط تصمیم‌گیری:" : "Guard condition:")}</strong> ${esc(humanizeGuard(j.guard_condition, state.lang))} · ${bdi(j.guard_condition)}</div>` : ""}
              <div class="branch-split">
                ${j.success_http_status ? `<div class="branch-card branch-ok">
                  <div style="display:flex; flex-wrap:wrap; align-items:center; gap:8px;">
                    ${j.success_http_status ? `<span class="badge badge-ok num">HTTP ${esc(j.success_http_status)}</span>` : `<span class="badge badge-ok">${esc(state.lang === "fa" ? "موفق" : "Success")}</span>`}
                    ${j.success_return_value ? `<span class="badge badge-neutral">${bdi(j.success_return_value)}</span>` : ""}
                    <strong>${esc(state.lang === "fa" ? "پاسخ موفق" : "Success response")}</strong>
                  </div>
                  ${j.success_source ? `<button type="button" class="ev-link-btn" data-nid="${esc(j.success_source.id)}">${bdi(j.success_source.path+":"+j.success_source.line)}</button>` : ""}
                  <div class="branch-meta">${openTestChips}</div>
                </div>` : ""}
                ${errCards}
              </div>
            </div>
          `;
        }

        return `
          <div class="journey-card">
            <div class="journey-header">
              <h3 style="margin:0;">${esc(j.title)}</h3>
              <span class="badge badge-accent">${esc(j.kind)}</span>
            </div>
            ${jSum ? `<p class="muted">${esc(jSum)}</p>` : ""}
            <div class="journey-steps">${stepRows}</div>
            ${branchHtml}
          </div>
        `;
      }).join("") + `</div>`;
    }
    container.innerHTML = `
      <div class="card card-hero" id="view-header">
        <h2>${ICONS.journeys}<span>${esc(destMeta.q)}</span></h2>
        <p class="muted" id="view-desc">${esc(destMeta.desc)}</p>
      </div>
      <div class="card">${body}</div>
    `;
    container.querySelectorAll("[data-nid]").forEach(btn => {
      btn.addEventListener("click", () => {
        const nid = btn.dataset.nid;
        const loc = btn.dataset.locale || "";
        state.selectedNodeId = nid;
        state.selectedLocale = loc;
        renderJourneys(container);
        renderDetail();
        const sel = loc
          ? `[data-nid="${CSS.escape(nid)}"][data-locale="${CSS.escape(loc)}"]`
          : `[data-nid="${CSS.escape(nid)}"]`;
        restoreFocus(sel, "detail-heading");
      });
    });
  }

  function filteredNodes() {
    const q = normalizeSearch(state.search);
    return DATA.nodes.filter(n => {
      if (n.kind === "repository") return false;
      if (state.statusFilter !== "all" && n.status !== state.statusFilter) return false;
      if (!q) return true;
      const hay = normalizeSearch(`${n.name} ${n.qualified_name} ${n.path} ${n.kind} ${n.feature || ""}`);
      if (hay.includes(q)) return true;
      const trans = n.properties && n.properties.translations;
      if (trans) {
        for (const v of Object.values(trans)) {
          if (normalizeSearch(v).includes(q)) return true;
        }
      }
      return false;
    });
  }

  function selectHubPreservingSubset(matched, cap) {
    if (matched.length <= cap) return matched;
    const byDeg = [...matched].sort((a, b) => (b.degree - a.degree) || a.name.localeCompare(b.name));
    const chosen = [];
    const chosenIds = new Set();
    const matchedIds = new Set(matched.map(n => n.id));
    const hubs = byDeg.slice(0, Math.min(12, cap));
    for (const h of hubs) {
      chosen.push(h);
      chosenIds.add(h.id);
    }
    for (const e of DATA.edges) {
      if (chosen.length >= cap) break;
      if (chosenIds.has(e.from) && matchedIds.has(e.to) && !chosenIds.has(e.to)) {
        chosen.push(NODES_BY_ID.get(e.to));
        chosenIds.add(e.to);
      } else if (chosenIds.has(e.to) && matchedIds.has(e.from) && !chosenIds.has(e.from)) {
        chosen.push(NODES_BY_ID.get(e.from));
        chosenIds.add(e.from);
      }
    }
    for (const n of byDeg) {
      if (chosen.length >= cap) break;
      if (!chosenIds.has(n.id)) {
        chosen.push(n);
        chosenIds.add(n.id);
      }
    }
    return chosen;
  }

  const LAYER_STYLE = {
    entry:    { fill: "#e6f4f1", stroke: "#0f766e", core: "#0f766e", glow: "rgba(20,184,166,0.45)", rim: "#5eead4" },
    logic:    { fill: "#ebf2fb", stroke: "#2563eb", core: "#2563eb", glow: "rgba(37,99,235,0.45)", rim: "#93c5fd" },
    data:     { fill: "#eaf7ef", stroke: "#047857", core: "#047857", glow: "rgba(16,185,129,0.45)", rim: "#6ee7b7" },
    messages: { fill: "#fdecec", stroke: "#dc2626", core: "#dc2626", glow: "rgba(239,68,68,0.48)", rim: "#fca5a5" },
    tests:    { fill: "#fef3c7", stroke: "#d97706", core: "#d97706", glow: "rgba(245,158,11,0.45)", rim: "#fcd34d" },
  };
  const LAYER_COLS = ["entry", "logic", "data", "messages", "tests"];

  function disambiguateLabels(nodesList) {
    const counts = new Map();
    for (const n of nodesList) {
      counts.set(n.name, (counts.get(n.name) || 0) + 1);
    }
    const labels = new Map();
    for (const n of nodesList) {
      if ((counts.get(n.name) || 0) > 1 && n.path) {
        const parts = String(n.path).replace(/\\/g, "/").split("/").filter(Boolean);
        const shortPath = parts.length >= 2 ? parts.slice(-2).join("/") : n.path;
        labels.set(n.id, shortPath);
      } else {
        labels.set(n.id, n.name);
      }
    }
    return labels;
  }

  function computeHubCallerSummary(matched) {
    if (!state.search.trim() || !matched.length) return null;
    const CALL_TYPES = new Set(["CALLS", "INVOKES"]);
    const selectedMatch = state.selectedNodeId ? matched.find(n => n.id === state.selectedNodeId) : null;
    const hubs = [...matched].sort((a, b) => (b.degree || 0) - (a.degree || 0)).slice(0, 3);
    const primary = selectedMatch || hubs[0];
    if (!primary) return null;

    // Identify container file (if primary is a symbol) or contained symbols (if primary is a file)
    const parentFileIds = new Set();
    const childSymIds = new Set();
    let containmentCount = 0;
    for (const e of DATA.edges) {
      if (e.type === "CONTAINS") {
        if (e.to === primary.id && NODES_BY_ID.has(e.from)) {
          parentFileIds.add(e.from);
          containmentCount += 1;
        } else if (e.from === primary.id && NODES_BY_ID.has(e.to)) {
          childSymIds.add(e.to);
          containmentCount += 1;
        }
      }
    }

    const callTargetIds = new Set([primary.id, ...(primary.kind === "file" ? [...childSymIds] : [])]);
    const importTargetIds = new Set([primary.id, ...parentFileIds]);

    const distinctCallers = new Map(); // key: calling symbol id -> { id, name, path, line }
    let callSiteCount = 0;
    const distinctCallerFiles = new Set();
    const distinctImporters = new Set();
    const distinctHandlers = new Set();
    const calleeIds = new Set();
    const neighborOrder = [];
    const seenNeighbor = new Set();

    for (const e of DATA.edges) {
      if (e.type === "HANDLES" && callTargetIds.has(e.to) && NODES_BY_ID.has(e.from)) {
        distinctHandlers.add(e.from);
        if (!seenNeighbor.has(e.from)) { seenNeighbor.add(e.from); neighborOrder.push(e.from); }
      }
      if (CALL_TYPES.has(e.type) && callTargetIds.has(e.to) && NODES_BY_ID.has(e.from)) {
        const cn = NODES_BY_ID.get(e.from);
        if (cn.id !== primary.id && !parentFileIds.has(cn.id)) {
          callSiteCount += Math.max(1, (Array.isArray(e.sites) && e.sites.length) ? e.sites.length : (e.site_count || 1));
          const callLine = e.line || cn.start_line || 1;
          const recPath = cn.path || cn.qualified_name || cn.name;
          distinctCallerFiles.add(recPath);
          if (!distinctCallers.has(cn.id)) {
            distinctCallers.set(cn.id, {
              id: cn.id,
              name: cn.name,
              path: recPath,
              line: callLine,
            });
          } else if (e.line && distinctCallers.get(cn.id).line === (cn.start_line || 1)) {
            distinctCallers.get(cn.id).line = e.line;
          }
          if (!seenNeighbor.has(cn.id)) { seenNeighbor.add(cn.id); neighborOrder.push(cn.id); }
        }
      } else if (e.type === "IMPORTS" && importTargetIds.has(e.to) && NODES_BY_ID.has(e.from)) {
        const cn = NODES_BY_ID.get(e.from);
        if (cn.id !== primary.id && !parentFileIds.has(cn.id)) {
          distinctImporters.add(cn.path || cn.id);
          if (!seenNeighbor.has(cn.id)) { seenNeighbor.add(cn.id); neighborOrder.push(cn.id); }
        }
      } else if (e.from === primary.id && e.type !== "CONTAINS" && NODES_BY_ID.has(e.to)) {
        calleeIds.add(e.to);
        if (!seenNeighbor.has(e.to)) { seenNeighbor.add(e.to); neighborOrder.push(e.to); }
      }
    }

    if (distinctCallers.size === 0 && distinctImporters.size === 0 && calleeIds.size === 0 && containmentCount === 0) {
      return null;
    }

    const folderMembers = new Map();
    for (const rec of distinctCallers.values()) {
      const p = String(rec.path || "").replace(/\\/g, "/");
      const parts = p.split("/").filter(Boolean);
      const folder = parts.length > 1 ? parts.slice(0, -1).join("/") : ".";
      if (!folderMembers.has(folder)) folderMembers.set(folder, []);
      folderMembers.get(folder).push(rec);
    }
    for (const members of folderMembers.values()) {
      members.sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line || a.name.localeCompare(b.name));
    }
    const modules = [...folderMembers.entries()]
      .map(([folder, members]) => [folder, members.length, members])
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));

    return {
      hub: primary,
      callSiteCount,
      totalCallers: distinctCallers.size,
      distinctCallers: distinctCallers.size,
      distinctCallerFiles: distinctCallerFiles.size,
      distinctImporters: distinctImporters.size,
      distinctHandlers: distinctHandlers.size,
      containmentCount,
      totalCallees: calleeIds.size,
      modules,
      folderMembers,
      neighborIds: neighborOrder,
    };
  }

  function renderSystemMap(container) {
    const tr = t();
    const destMeta = tr.destinations[2];
    const matched = filteredNodes();
    const hubSummary = computeHubCallerSummary(matched);

    // When searching for a specific hub (<= 8 matches), retain its 1-hop neighborhood on canvas so edges remain visible!
    let canvasPool = matched;
    let expandedNeighborhood = false;
    if (state.search.trim() && matched.length > 0 && matched.length <= 8 && hubSummary && hubSummary.neighborIds.length > 0) {
      const poolIds = new Set(matched.map(n => n.id));
      const extra = [];
      for (const nid of hubSummary.neighborIds) {
        if (poolIds.size >= 36) break;
        if (!poolIds.has(nid) && NODES_BY_ID.has(nid)) {
          poolIds.add(nid);
          extra.push(NODES_BY_ID.get(nid));
        }
      }
      canvasPool = [...matched, ...extra];
      expandedNeighborhood = extra.length > 0;
    }

    const shown = selectHubPreservingSubset(canvasPool, 64);
    const shownIds = new Set(shown.map(n => n.id));
    const visibleEdges = DATA.edges.filter(e => shownIds.has(e.from) && shownIds.has(e.to));
    const hubNote = expandedNeighborhood
      ? (state.lang === "fa"
          ? `نمایش ${fmtNum(matched.length)} نتیجهٔ مستقیم به‌همراه ${fmtNum(shown.length - matched.length)} همسایهٔ ۱-پله (از مجموع ${fmtNum(hubSummary.distinctCallers)} فراخوانی‌کننده در اسنپ‌شات کامل).`
          : `Showing ${matched.length} direct match(es) plus ${shown.length - matched.length} 1-hop neighbors (out of ${hubSummary.distinctCallers} total callers in the full snapshot).`)
      : tr.hub_note(shown.length, matched.length);

    const displayLabels = disambiguateLabels(shown);
    const legendHtml = Object.keys(LAYER_STYLE).map(k => `
      <span class="legend-item">
        <span class="legend-dot" style="background:${LAYER_STYLE[k].core};"></span>
        ${esc(tr.layer_names[k] || k)}
      </span>
    `).join("");

    const visibleFolders = state.showAllHubFolders ? hubSummary?.modules || [] : (hubSummary?.modules || []).slice(0, 24);
    const expandedMembers = (hubSummary && state.expandedHubFolder && hubSummary.folderMembers.get(state.expandedHubFolder)) || null;
    const hubSummaryHtml = hubSummary && (hubSummary.distinctCallers > 0 || hubSummary.distinctImporters > 0 || hubSummary.distinctHandlers > 0 || hubSummary.containmentCount > 0) ? `
      <div class="hub-summary-card" id="hub-summary-card"
           data-sites="${hubSummary.callSiteCount}"
           data-total-callers="${hubSummary.distinctCallers}"
           data-distinct-callers="${hubSummary.distinctCallers}"
           data-total-files="${hubSummary.distinctCallerFiles}"
           data-distinct-files="${hubSummary.distinctCallerFiles}"
           data-total-modules="${hubSummary.modules.length}"
           data-caller-folders="${hubSummary.modules.length}"
           data-total-imports="${hubSummary.distinctImporters}"
           data-distinct-importers="${hubSummary.distinctImporters}"
           data-total-handlers="${hubSummary.distinctHandlers}"
           data-total-contains="${hubSummary.containmentCount}"
           data-containment-count="${hubSummary.containmentCount}">
        <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px;">
          <strong>${esc(state.lang === "fa" ? `دایرکتوری روابط «${hubSummary.hub.name}»` : `Hub Directory for "${hubSummary.hub.name}"`)}</strong>
          <div class="hub-counts-row">
            <span class="badge badge-accent num" id="hub-callers-badge">${esc(state.lang === "fa"
              ? `${fmtNum(hubSummary.callSiteCount)} محل فراخوانی · ${fmtNum(hubSummary.distinctCallers)} فراخوانی‌کننده · ${fmtNum(hubSummary.distinctCallerFiles)} فایل · ${fmtNum(hubSummary.modules.length)} پوشه`
              : `${hubSummary.callSiteCount} sites · ${hubSummary.distinctCallers} callers · ${hubSummary.distinctCallerFiles} files · ${hubSummary.modules.length} folders`)}</span>
            <span class="badge badge-neutral num" id="hub-importers-badge">${esc(state.lang === "fa"
              ? `${fmtNum(hubSummary.distinctImporters)} واردکننده (IMPORTS)`
              : `${hubSummary.distinctImporters} imports (IMPORTS)`)}</span>
            ${hubSummary.distinctHandlers > 0 ? `<span class="badge badge-neutral num" id="hub-handlers-badge">${esc(state.lang === "fa"
              ? `${fmtNum(hubSummary.distinctHandlers)} هندلر (HANDLES)`
              : `${hubSummary.distinctHandlers} handlers (HANDLES)`)}</span>` : ""}
            <span class="badge badge-neutral num" id="hub-contains-badge">${esc(state.lang === "fa"
              ? `${fmtNum(hubSummary.containmentCount)} دربرگیری (CONTAINS)`
              : `${hubSummary.containmentCount} contains (CONTAINS)`)}</span>
          </div>
        </div>
        ${hubSummary.modules.length > 0 ? `
        <div class="hub-module-list" role="group" aria-label="${esc(state.lang === "fa" ? "پوشه‌های فراخوانی‌کننده" : "Calling folders")}">
          ${visibleFolders.map(([mod, cnt]) => {
            const isExp = state.expandedHubFolder === mod;
            return `<button type="button" class="hub-module-pill ${isExp ? "is-expanded" : ""}" data-hub-folder="${esc(mod)}" aria-expanded="${isExp}">${bdi(mod)} <strong class="num">${esc(fmtNum(cnt))}</strong></button>`;
          }).join("")}
          ${!state.showAllHubFolders && hubSummary.modules.length > 24 ? `<button type="button" class="hub-module-pill" id="hub-show-all-folders">+${esc(fmtNum(hubSummary.modules.length - 24))} ${esc(state.lang === "fa" ? "پوشهٔ دیگر" : "more folders")}</button>` : ""}
        </div>` : ""}
        ${expandedMembers ? `
        <div class="hub-folder-panel" id="hub-folder-panel" data-folder="${esc(state.expandedHubFolder)}">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
            <strong>${bdi(state.expandedHubFolder)} (${esc(fmtNum(expandedMembers.length))})</strong>
            <button type="button" class="hub-module-pill" id="hub-close-folder">${esc(state.lang === "fa" ? "بستن" : "Close")}</button>
          </div>
          <div class="hub-member-list">
            ${expandedMembers.map(m => `<button type="button" class="hub-member-btn" data-nid="${esc(m.id)}">${bdi(m.path + ":" + m.line)}</button>`).join("")}
          </div>
        </div>` : ""}
      </div>
    ` : "";

    container.innerHTML = `
      <div class="card card-hero" id="view-header">
        <h2>${ICONS.system_map}<span>${esc(destMeta.q)}</span></h2>
        <p class="muted" id="view-desc">${esc(destMeta.desc)}</p>
        <div class="toolbar" style="margin-top:12px;">
          <input type="search" id="search-box" value="${esc(state.search)}" placeholder="${esc(tr.search_placeholder)}" aria-label="${esc(tr.search_placeholder)}">
          <select id="status-filter" aria-label="${esc(tr.col_status)}">
            <option value="all" ${state.statusFilter === "all" ? "selected" : ""}>${esc(tr.status_all)}</option>
            <option value="static_confirmed" ${state.statusFilter === "static_confirmed" ? "selected" : ""}>${esc(tr.status_confirmed)}</option>
            <option value="repo_declared" ${state.statusFilter === "repo_declared" ? "selected" : ""}>${esc(tr.status_repo_declared)}</option>
            <option value="owner_approved" ${state.statusFilter === "owner_approved" ? "selected" : ""}>${esc(tr.status_owner_approved)}</option>
          </select>
          <button type="button" id="map-mode-graph" aria-pressed="${state.mapMode === "graph"}">${esc(tr.view_graph)}</button>
          <button type="button" id="map-mode-table" aria-pressed="${state.mapMode === "table"}">${esc(tr.view_table)}</button>
          <span class="badge badge-neutral num" id="view-count-badge">${esc(tr.shown_fmt(shown.length, matched.length))}</span>
        </div>
        <div class="legend-row">${legendHtml}</div>
        ${hubNote ? `<p class="caption" style="margin-bottom:8px;">${esc(hubNote)}</p>` : ""}
        ${hubSummaryHtml}
        <div id="map-stage-host"></div>
      </div>
    `;

    const sBox = document.getElementById("search-box");
    sBox.addEventListener("input", () => {
      state.search = sBox.value;
      renderSystemMap(container);
      const nb = document.getElementById("search-box");
      if (nb) { nb.focus(); nb.setSelectionRange(nb.value.length, nb.value.length); }
    });
    document.getElementById("status-filter").addEventListener("change", (ev) => {
      state.statusFilter = ev.target.value;
      renderSystemMap(container);
      restoreFocus("#status-filter");
    });
    document.getElementById("map-mode-graph").addEventListener("click", () => { state.mapMode = "graph"; renderSystemMap(container); restoreFocus("#map-mode-graph"); });
    document.getElementById("map-mode-table").addEventListener("click", () => { state.mapMode = "table"; renderSystemMap(container); restoreFocus("#map-mode-table"); });
    const collapseHubFolder = (focusFolder) => {
      if (!state.expandedHubFolder) return;
      const targetFolder = focusFolder || state.expandedHubFolder;
      state.expandedHubFolder = "";
      renderSystemMap(container);
      restoreFocus(`[data-hub-folder="${CSS.escape(targetFolder)}"]`, "hub-summary-card");
    };
    container.querySelectorAll("[data-hub-folder]").forEach(btn => {
      btn.addEventListener("click", () => {
        const folder = btn.dataset.hubFolder;
        state.expandedHubFolder = state.expandedHubFolder === folder ? "" : folder;
        renderSystemMap(container);
        restoreFocus(`[data-hub-folder="${CSS.escape(folder)}"]`, "hub-summary-card");
      });
      btn.addEventListener("keydown", (ev) => {
        if (ev.key === "Escape" && state.expandedHubFolder) {
          ev.preventDefault();
          collapseHubFolder(btn.dataset.hubFolder);
        }
      });
    });
    const hubCardEl = document.getElementById("hub-summary-card");
    if (hubCardEl) {
      hubCardEl.addEventListener("keydown", (ev) => {
        if (ev.key === "Escape" && state.expandedHubFolder) {
          ev.preventDefault();
          collapseHubFolder(state.expandedHubFolder);
        }
      });
    }
    const showAllBtn = document.getElementById("hub-show-all-folders");
    if (showAllBtn) {
      showAllBtn.addEventListener("click", () => {
        state.showAllHubFolders = true;
        renderSystemMap(container);
        restoreFocus("#hub-summary-card");
      });
    }
    const closeFolderBtn = document.getElementById("hub-close-folder");
    if (closeFolderBtn) {
      closeFolderBtn.addEventListener("click", () => {
        state.expandedHubFolder = "";
        renderSystemMap(container);
        restoreFocus("#hub-summary-card");
      });
    }
    container.querySelectorAll(".hub-member-btn[data-nid]").forEach(btn => {
      btn.addEventListener("click", () => {
        state.selectedNodeId = btn.dataset.nid;
        state.selectedLocale = "";
        renderDetail();
        restoreFocus("#detail-heading");
      });
    });

    const host = document.getElementById("map-stage-host");
    if (!matched.length) {
      host.innerHTML = `<div class="empty-state">${esc(tr.empty_match)}</div>`;
      return;
    }

    if (state.mapMode === "table") {
      const rows = matched.slice(0, 200).map(n => `
        <tr tabindex="0" role="button" data-nid="${esc(n.id)}">
          <td><strong>${esc(displayLabels.get(n.id) || n.name)}</strong></td>
          <td>${esc((tr.layer_names && tr.layer_names[n.layer]) || n.kind)}</td>
          <td>${bdi(n.path || n.qualified_name)}</td>
          <td class="num">${esc(fmtNum(n.degree))}</td>
          <td>${esc(n.status)}</td>
        </tr>
      `).join("");
      host.innerHTML = `
        <div style="overflow-x:auto;">
          <table class="data-table">
            <thead><tr><th>${esc(tr.col_name)}</th><th>${esc(tr.col_kind)}</th><th>${esc(tr.col_path)}</th><th>${esc(tr.col_degree)}</th><th>${esc(tr.col_status)}</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      `;
      host.querySelectorAll("tr[data-nid]").forEach(row => {
        const pick = () => {
          state.selectedNodeId = row.dataset.nid;
          state.selectedLocale = "";
          renderDetail();
          row.focus({ preventScroll: true });
        };
        row.addEventListener("click", pick);
        row.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
      });
      return;
    }

    // Evidence-first 2D directional layout is default; 3D Cosmic Orbs is one click away
    if (!state.cosmosDim) state.cosmosDim = "2d";
    const renderedEdges = visibleEdges.slice(0, 360);
    const chipHtml = shown.map(n => {
      const lbl = displayLabels.get(n.id) || n.name;
      return `
      <button type="button" class="ev-link-btn ${state.selectedNodeId === n.id ? "is-selected" : ""}" data-nid="${esc(n.id)}" aria-label="${esc(lbl)} (${esc(n.kind)})">
        <span class="legend-dot" style="background:${(LAYER_STYLE[n.layer] || LAYER_STYLE.logic).core};"></span>
        ${esc(truncate(lbl, 24))}
      </button>`;
    }).join("");

    host.innerHTML = `
      <div class="toolbar">
        <button type="button" id="cosmos-2d" aria-pressed="${state.cosmosDim === "2d"}">${esc(state.lang === "fa" ? "گراف جهت‌دار 2D" : "2D Directional Flow")}</button>
        <button type="button" id="cosmos-3d" aria-pressed="${state.cosmosDim === "3d"}">${esc(state.lang === "fa" ? "جهان سه‌بعدی 3D" : "3D Cosmic Orbs")}</button>
        <button type="button" id="zoom-in">${esc(tr.zoom_in)}</button>
        <button type="button" id="zoom-out">${esc(tr.zoom_out)}</button>
        <button type="button" id="zoom-fit">${esc(tr.zoom_fit)}</button>
      </div>
      <div class="cosmos-stage" id="cosmos-stage">
        <canvas id="cosmos-canvas" role="img" aria-label="${esc(destMeta.label)}" data-cosmos-nodes="${shown.length}" data-cosmos-edges="${renderedEdges.length}" data-cosmos-dim="${state.cosmosDim}"></canvas>
        <div class="cosmos-tooltip" id="cosmos-tooltip"></div>
        <div class="cosmos-hud">${esc(state.cosmosDim === "3d"
          ? (state.lang === "fa" ? "بکشید برای چرخش سه‌بعدی • اسکرول برای بزرگ‌نمایی • کلیک برای جزئیات" : "Drag to orbit 3D • Scroll to zoom • Click any orb to inspect")
          : (state.lang === "fa" ? "جریان لایه‌ای 2D (ورودی ← منطق ← داده ← پیام ← آزمون) • بکشید برای جابه‌جایی" : "2D Layered Flow (Entry → Logic → Data → Messages → Tests) • Drag to pan"))}</div>
      </div>
      <div class="orb-chip-strip" aria-label="${esc(destMeta.label)}">${chipHtml}</div>
    `;

    const canvas = document.getElementById("cosmos-canvas");
    const stage = document.getElementById("cosmos-stage");
    const tip = document.getElementById("cosmos-tooltip");
    const ctx2d = canvas.getContext("2d");

    // Precompute deterministic 2D directional layered coordinates (normalized [-1, 1]) AND 3D spherical coordinates
    const N = shown.length;
    const golden = Math.PI * (3 - Math.sqrt(5));
    const maxDeg = Math.max(1, ...shown.map(n => n.degree || 1));

    const byLayer = new Map();
    for (const lk of LAYER_COLS) byLayer.set(lk, []);
    for (const n of shown) {
      const lk = LAYER_COLS.includes(n.layer) ? n.layer : "logic";
      byLayer.get(lk).push(n);
    }
    const activeLayers = LAYER_COLS.filter(lk => (byLayer.get(lk) || []).length > 0);
    const isRtlLayout = state.lang === "fa";
    const orderedLayers = isRtlLayout ? [...activeLayers].reverse() : activeLayers;
    const pos2dMap = new Map();
    const layerXNorm = {};
    orderedLayers.forEach((lk, colIdx) => {
      const colNodes = [...byLayer.get(lk)].sort((a, b) => (b.degree || 0) - (a.degree || 0) || a.name.localeCompare(b.name));
      const xNorm = orderedLayers.length === 1 ? 0 : (-0.82 + (colIdx / (orderedLayers.length - 1)) * 1.64);
      layerXNorm[lk] = Number(xNorm.toFixed(3));
      const count = colNodes.length;
      colNodes.forEach((cn, rowIdx) => {
        const yNorm = count === 1 ? 0 : (-0.76 + (rowIdx / (count - 1)) * 1.52);
        // Gentle horizontal stagger in tall columns to prevent vertical crowding
        const jitterX = count > 6 ? ((rowIdx % 2 === 0 ? -0.055 : 0.055)) : 0;
        pos2dMap.set(cn.id, { x: xNorm + jitterX, y: yNorm });
      });
    });

    const orbNodes = shown.map((n, i) => {
      const degNorm = (n.degree || 0) / maxDeg;
      const shellR = 0.25 + (1 - degNorm * 0.72) * 0.75;
      const y3 = 1 - (i / Math.max(1, N - 1)) * 2;
      const rad = Math.sqrt(Math.max(0, 1 - y3 * y3));
      const theta = golden * i;
      const x3 = Math.cos(theta) * rad * shellR;
      const z3 = Math.sin(theta) * rad * shellR;
      const p2 = pos2dMap.get(n.id) || { x: 0, y: 0 };
      return {
        node: n,
        label: displayLabels.get(n.id) || n.name,
        x3, y3: y3 * shellR, z3,
        x2: p2.x,
        y2: p2.y,
        baseR: 6.5 + Math.min(12, Math.sqrt(n.degree || 1) * 2.6),
        pal: LAYER_STYLE[n.layer] || LAYER_STYLE.logic,
        sx: 0, sy: 0, sr: 8, depth: 0,
      };
    });
    const orbById = new Map(orbNodes.map(o => [o.node.id, o]));
    let rotY = state.cosmosRotY || 0.45;
    let rotX = state.cosmosRotX || 0.28;
    let panX = 0, panY = 0;
    let hoveredOrb = null;

    function boxesOverlap(a, b, pad = 4) {
      return !(a.x2 + pad <= b.x1 || b.x2 + pad <= a.x1 || a.y2 + pad <= b.y1 || b.y2 + pad <= a.y1);
    }

    function projectAndDraw() {
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      const w = stage.clientWidth || 760;
      const h = stage.clientHeight || 480;
      if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
        canvas.width = Math.round(w * dpr);
        canvas.height = Math.round(h * dpr);
      }
      ctx2d.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx2d.clearRect(0, 0, w, h);

      // Subtle atmospheric dust stars
      ctx2d.fillStyle = "rgba(226,232,240,0.18)";
      for (let s = 0; s < 40; s++) {
        const sx = ((s * 173 + 41) % 997) / 997 * w;
        const sy = ((s * 311 + 89) % 991) / 991 * h;
        ctx2d.fillRect(sx, sy, (s % 3 === 0 ? 1.6 : 1.0), (s % 3 === 0 ? 1.6 : 1.0));
      }

      const cx = w / 2 + panX;
      const cy = (h - 28) / 2 + panY;
      const scale3d = Math.min(w, h - 36) * 0.39 * state.zoom;
      const scaleX2d = Math.max(80, (w - 96) * 0.5) * state.zoom;
      const scaleY2d = Math.max(80, (h - 104) * 0.5) * state.zoom;
      const cosY = Math.cos(rotY), sinY = Math.sin(rotY);
      const cosX = Math.cos(rotX), sinX = Math.sin(rotX);

      if (state.cosmosDim === "3d") {
        ctx2d.strokeStyle = "rgba(148,163,184,0.12)";
        ctx2d.lineWidth = 1;
        for (const rf of [0.35, 0.68, 0.98]) {
          ctx2d.beginPath();
          ctx2d.ellipse(cx, cy, scale3d * rf, scale3d * rf * 0.52, 0, 0, Math.PI * 2);
          ctx2d.stroke();
        }
      } else {
        // Subtle vertical lane guides for 2D layered flow
        ctx2d.strokeStyle = "rgba(148,163,184,0.12)";
        ctx2d.lineWidth = 1;
        orderedLayers.forEach((lk, colIdx) => {
          const xNorm = orderedLayers.length === 1 ? 0 : (-0.82 + (colIdx / (orderedLayers.length - 1)) * 1.64);
          const lx = cx + xNorm * scaleX2d;
          ctx2d.beginPath();
          ctx2d.moveTo(lx, 18);
          ctx2d.lineTo(lx, h - 38);
          ctx2d.stroke();
        });
      }

      for (const o of orbNodes) {
        if (state.cosmosDim === "3d") {
          const rx = o.x3 * cosY - o.z3 * sinY;
          const rz1 = o.x3 * sinY + o.z3 * cosY;
          const ry = o.y3 * cosX - rz1 * sinX;
          const rz = o.y3 * sinX + rz1 * cosX;
          const persp = 2.6 / (2.6 - rz);
          o.sx = cx + rx * scale3d * persp;
          o.sy = cy + ry * scale3d * persp;
          o.sr = Math.max(4.5, o.baseR * persp * Math.min(1.35, Math.sqrt(state.zoom)));
          o.depth = rz;
        } else {
          o.sx = cx + o.x2 * scaleX2d;
          o.sy = cy + o.y2 * scaleY2d;
          o.sr = Math.max(5.5, o.baseR * Math.min(1.3, Math.sqrt(state.zoom)));
          o.depth = 0;
        }
      }

      const focusId = (hoveredOrb && hoveredOrb.node.id) || state.selectedNodeId;
      const focusNeighbors = new Set();
      if (focusId) {
        for (const e of renderedEdges) {
          if (e.from === focusId) focusNeighbors.add(e.to);
          if (e.to === focusId) focusNeighbors.add(e.from);
        }
      }

      // Draw directed causal edges (with subtle arrowheads in 2D mode)
      for (const e of renderedEdges) {
        const a = orbById.get(e.from), b = orbById.get(e.to);
        if (!a || !b) continue;
        const isHot = focusId && (e.from === focusId || e.to === focusId);
        const mx = (a.sx + b.sx) / 2 + (b.sy - a.sy) * 0.08;
        const my = (a.sy + b.sy) / 2 - (b.sx - a.sx) * 0.08;
        ctx2d.beginPath();
        ctx2d.moveTo(a.sx, a.sy);
        ctx2d.quadraticCurveTo(mx, my, b.sx, b.sy);
        ctx2d.strokeStyle = isHot ? "rgba(250,204,21,0.90)" : "rgba(148,163,184,0.32)";
        ctx2d.lineWidth = isHot ? 2.1 : 1.1;
        ctx2d.stroke();

        if (state.cosmosDim === "2d" && (isHot || renderedEdges.length <= 80)) {
          const ang = Math.atan2(b.sy - my, b.sx - mx);
          const ax = b.sx - Math.cos(ang) * (b.sr + 3);
          const ay = b.sy - Math.sin(ang) * (b.sr + 3);
          const al = 6;
          ctx2d.fillStyle = isHot ? "rgba(250,204,21,0.95)" : "rgba(148,163,184,0.52)";
          ctx2d.beginPath();
          ctx2d.moveTo(ax, ay);
          ctx2d.lineTo(ax - al * Math.cos(ang - 0.42), ay - al * Math.sin(ang - 0.42));
          ctx2d.lineTo(ax - al * Math.cos(ang + 0.42), ay - al * Math.sin(ang + 0.42));
          ctx2d.closePath();
          ctx2d.fill();
        }
      }

      // Draw glass orbs back-to-front
      const sortedOrbs = [...orbNodes].sort((a, b) => a.depth - b.depth);
      for (const o of sortedOrbs) {
        const isSel = o.node.id === state.selectedNodeId;
        const isHov = hoveredOrb === o;
        const alpha = state.cosmosDim === "3d" ? Math.max(0.45, Math.min(1, 0.74 + o.depth * 0.34)) : 0.97;

        const halo = ctx2d.createRadialGradient(o.sx, o.sy, o.sr * 0.2, o.sx, o.sy, o.sr * (isSel || isHov ? 2.6 : 1.9));
        halo.addColorStop(0, isSel ? "rgba(250,204,21,0.75)" : o.pal.glow);
        halo.addColorStop(1, "rgba(15,23,42,0)");
        ctx2d.fillStyle = halo;
        ctx2d.beginPath();
        ctx2d.arc(o.sx, o.sy, o.sr * (isSel || isHov ? 2.6 : 1.9), 0, Math.PI * 2);
        ctx2d.fill();

        const grad = ctx2d.createRadialGradient(o.sx - o.sr * 0.32, o.sy - o.sr * 0.32, o.sr * 0.12, o.sx, o.sy, o.sr);
        grad.addColorStop(0, "#ffffff");
        grad.addColorStop(0.28, o.pal.rim);
        grad.addColorStop(0.75, o.pal.core);
        grad.addColorStop(1, "#0f172a");
        ctx2d.globalAlpha = alpha;
        ctx2d.fillStyle = grad;
        ctx2d.beginPath();
        ctx2d.arc(o.sx, o.sy, o.sr, 0, Math.PI * 2);
        ctx2d.fill();

        if (isSel || isHov) {
          ctx2d.strokeStyle = "#fde047";
          ctx2d.lineWidth = 2.2;
          ctx2d.stroke();
        }
        ctx2d.globalAlpha = 1;
      }

      // Deterministic collision-free & bounds-clamped label placement (0 overlaps, 0 clips)
      const padX = 6, padY = 3, labelH = 16;
      const boundMinX = 8, boundMaxX = w - 8, boundMinY = 8, boundMaxY = h - 38;
      const labelPriority = (o) => {
        if (o.node.id === state.selectedNodeId) return 10000;
        if (o === hoveredOrb) return 9000;
        if (focusNeighbors.has(o.node.id)) return 5000 + (o.node.degree || 0);
        return (o.node.degree || 0) * 10 + (state.cosmosDim === "3d" ? (o.depth + 2) * 5 : 0);
      };
      const labelCandidates = [...orbNodes].sort((a, b) => labelPriority(b) - labelPriority(a));
      const placedBoxes = [];
      const maxChars = w < 460 ? 13 : 18;

      for (const o of labelCandidates) {
        if (o.sx < -o.sr || o.sx > w + o.sr || o.sy < -o.sr || o.sy > h + o.sr) continue;
        const isSel = o.node.id === state.selectedNodeId;
        const isHov = hoveredOrb === o;
        const txt = truncate(o.label, maxChars);
        ctx2d.font = (isSel || isHov ? "600 11px " : "500 10.5px ") + "ui-monospace, monospace";
        const tw = ctx2d.measureText(txt).width;
        const bw = tw + padX * 2;
        const bh = labelH;

        const anchors = [
          { cx: o.sx, cy: o.sy + o.sr + 10 },
          { cx: o.sx, cy: o.sy - o.sr - 10 },
          { cx: o.sx + o.sr + bw / 2 + 6, cy: o.sy },
          { cx: o.sx - o.sr - bw / 2 - 6, cy: o.sy },
        ];
        let chosenBox = null;
        for (const anc of anchors) {
          let x1 = anc.cx - bw / 2;
          let y1 = anc.cy - bh / 2;
          // Clamp inside canvas bounds strictly
          if (x1 < boundMinX) x1 = boundMinX;
          if (x1 + bw > boundMaxX) x1 = boundMaxX - bw;
          if (y1 < boundMinY) y1 = boundMinY;
          if (y1 + bh > boundMaxY) y1 = boundMaxY - bh;
          const x2 = x1 + bw, y2 = y1 + bh;
          if (x1 < boundMinX - 0.5 || x2 > boundMaxX + 0.5 || y1 < boundMinY - 0.5 || y2 > boundMaxY + 0.5) continue;
          const box = { x1, y1, x2, y2, text: txt, id: o.node.id };
          if (!placedBoxes.some(pb => boxesOverlap(box, pb, 4))) {
            chosenBox = box;
            break;
          }
        }
        if (!chosenBox) continue;
        placedBoxes.push(chosenBox);

        // Frosted obsidian pill behind text for crisp readability
        ctx2d.fillStyle = isSel || isHov ? "rgba(15, 23, 42, 0.92)" : "rgba(15, 23, 42, 0.72)";
        ctx2d.strokeStyle = isSel || isHov ? "rgba(253, 224, 71, 0.85)" : "rgba(255, 255, 255, 0.16)";
        ctx2d.lineWidth = 1;
        ctx2d.beginPath();
        if (ctx2d.roundRect) {
          ctx2d.roundRect(chosenBox.x1, chosenBox.y1, bw, bh, 5);
        } else {
          ctx2d.rect(chosenBox.x1, chosenBox.y1, bw, bh);
        }
        ctx2d.fill();
        ctx2d.stroke();

        ctx2d.textAlign = "center";
        ctx2d.textBaseline = "middle";
        ctx2d.fillStyle = isSel || isHov ? "#fef08a" : "#f1f5f9";
        ctx2d.fillText(txt, (chosenBox.x1 + chosenBox.x2) / 2, (chosenBox.y1 + chosenBox.y2) / 2 + 0.5);
      }

      canvas.dataset.visibleLabels = JSON.stringify(
        placedBoxes.map(b => ({
          x1: Math.round(b.x1), y1: Math.round(b.y1),
          x2: Math.round(b.x2), y2: Math.round(b.y2),
          text: b.text,
        }))
      );
      const visCount = placedBoxes.length;
      const hidCount = Math.max(0, orbNodes.length - visCount);
      canvas.dataset.visibleLabelCount = String(visCount);
      canvas.dataset.hiddenLabelCount = String(hidCount);
      canvas.dataset.totalShownNodes = String(orbNodes.length);
      canvas.dataset.layoutDirection = isRtlLayout ? "rtl" : "ltr";
      canvas.dataset.layerOrder = orderedLayers.join(",");
      canvas.dataset.layerXs = JSON.stringify(layerXNorm);
      canvas.dataset.canvasWidth = String(Math.round(w));
      canvas.dataset.canvasHeight = String(Math.round(h));
      const hudEl = stage.querySelector(".cosmos-hud");
      if (hudEl) {
        const lblStats = state.lang === "fa"
          ? ` • برچسب‌ها: ${fmtNum(visCount)} نمایان، ${fmtNum(hidCount)} پنهان`
          : ` • Labels: ${visCount} visible, ${hidCount} hidden`;
        hudEl.textContent = (state.cosmosDim === "3d"
          ? (state.lang === "fa" ? "بکشید برای چرخش سه‌بعدی • اسکرول برای بزرگ‌نمایی • کلیک برای جزئیات" : "Drag to orbit 3D • Scroll to zoom • Click any orb to inspect")
          : (state.lang === "fa" ? "جریان راست‌به‌چپ 2D (ورودی ← منطق ← داده ← پیام ← آزمون)" : "2D LTR Flow (Entry → Logic → Data → Messages → Tests)")) + lblStats;
      }
    }

    function hitTest(clientX, clientY) {
      const rect = canvas.getBoundingClientRect();
      const x = clientX - rect.left;
      const y = clientY - rect.top;
      let best = null, bestZ = -999;
      for (const o of orbNodes) {
        const dx = x - o.sx, dy = y - o.sy;
        if (dx * dx + dy * dy <= (o.sr + 6) * (o.sr + 6) && o.depth >= bestZ) {
          best = o; bestZ = o.depth;
        }
      }
      return best;
    }

    let dragging = false, lastX = 0, lastY = 0, moved = false;
    canvas.addEventListener("pointerdown", e => {
      dragging = true; moved = false; lastX = e.clientX; lastY = e.clientY;
      canvas.setPointerCapture(e.pointerId);
    });
    canvas.addEventListener("pointermove", e => {
      if (dragging) {
        const dx = e.clientX - lastX, dy = e.clientY - lastY;
        if (Math.abs(dx) + Math.abs(dy) > 2) moved = true;
        if (state.cosmosDim === "3d") {
          rotY += dx * 0.008;
          rotX = Math.max(-1.2, Math.min(1.2, rotX + dy * 0.008));
          state.cosmosRotY = rotY; state.cosmosRotX = rotX;
        } else {
          panX += dx; panY += dy;
        }
        lastX = e.clientX; lastY = e.clientY;
        projectAndDraw();
        return;
      }
      const hit = hitTest(e.clientX, e.clientY);
      if (hit !== hoveredOrb) {
        hoveredOrb = hit;
        projectAndDraw();
      }
      if (hit) {
        const rect = stage.getBoundingClientRect();
        tip.style.display = "block";
        tip.style.left = Math.min(rect.width - 220, Math.max(8, e.clientX - rect.left + 12)) + "px";
        tip.style.top = Math.min(rect.height - 64, Math.max(8, e.clientY - rect.top - 10)) + "px";
        tip.innerHTML = `<strong>${esc(hit.label)}</strong><div style="opacity:0.85;font-size:0.72rem;">${esc(hit.node.kind)} · deg ${esc(hit.node.degree)}</div>`;
      } else {
        tip.style.display = "none";
      }
    });
    canvas.addEventListener("pointerup", e => {
      dragging = false;
      if (!moved) {
        const hit = hitTest(e.clientX, e.clientY);
        if (hit) {
          state.selectedNodeId = hit.node.id;
          state.selectedLocale = "";
          projectAndDraw();
          renderDetail();
        }
      }
    });
    canvas.addEventListener("wheel", e => {
      e.preventDefault();
      state.zoom = Math.max(0.5, Math.min(2.6, state.zoom * (e.deltaY < 0 ? 1.12 : 0.89)));
      projectAndDraw();
    }, { passive: false });

    document.getElementById("cosmos-2d").addEventListener("click", () => { state.cosmosDim = "2d"; renderSystemMap(container); restoreFocus("#cosmos-2d"); });
    document.getElementById("cosmos-3d").addEventListener("click", () => { state.cosmosDim = "3d"; renderSystemMap(container); restoreFocus("#cosmos-3d"); });
    document.getElementById("zoom-in").addEventListener("click", () => { state.zoom = Math.min(2.6, state.zoom * 1.25); projectAndDraw(); });
    document.getElementById("zoom-out").addEventListener("click", () => { state.zoom = Math.max(0.5, state.zoom / 1.25); projectAndDraw(); });
    document.getElementById("zoom-fit").addEventListener("click", () => { state.zoom = 1; panX = 0; panY = 0; rotY = 0.45; rotX = 0.28; projectAndDraw(); });
    host.querySelectorAll(".orb-chip-strip [data-nid]").forEach(btn => {
      btn.addEventListener("click", () => {
        const nid = btn.dataset.nid;
        state.selectedNodeId = nid;
        state.selectedLocale = "";
        renderSystemMap(container);
        renderDetail();
        restoreFocus(`.orb-chip-strip [data-nid="${CSS.escape(nid)}"]`, "detail-heading");
      });
    });

    projectAndDraw();
  }

  function renderErrors(container) {
    const tr = t();
    const destMeta = tr.destinations[3];
    const items = DATA.error_catalog || [];
    if (!items.length) {
      container.innerHTML = `
        <div class="card card-hero" id="view-header"><h2>${ICONS.errors}<span>${esc(destMeta.q)}</span></h2><p class="muted" id="view-desc">${esc(destMeta.desc)}</p></div>
        <div class="card"><div class="empty-state">${esc(tr.empty_errors)}</div></div>
      `;
      return;
    }
    if (state.selectedErrorIdx >= items.length) state.selectedErrorIdx = 0;
    const current = items[state.selectedErrorIdx];

    const opts = items.map((it, idx) =>
      `<option value="${idx}" ${idx === state.selectedErrorIdx ? "selected" : ""}>${esc(it.name)} (${esc(it.kind)})</option>`
    ).join("");

    const scenarioBtns = items.slice(0, 8).map((it, idx) => `
      <button type="button" class="scenario-btn" data-err-idx="${idx}" aria-pressed="${idx === state.selectedErrorIdx}">
        <span>${esc(it.name)}</span>
        <span class="badge badge-neutral">${esc(it.kind)}</span>
      </button>
    `).join("");

    let msgHtml = "";
    if (current.messages && current.messages.length) {
      msgHtml = current.messages.map(m => {
        const per = m.per_locale || {};
        const trans = m.translations || {};
        const locs = Array.from(new Set([...Object.keys(per), ...Object.keys(trans)])).sort();
        const missingActive = locs.length > 0 && !locs.includes(state.lang);
        const fallbackNotice = missingActive
          ? `<div class="locale-fallback-notice" data-missing-locale="${esc(state.lang)}">${esc(
              state.lang === "fa"
                ? `ترجمهٔ فارسی (FA) در مخزن موجود نیست — نمایش پیام جایگزین (${locs.map(x => x.toUpperCase()).join(" / ")})`
                : `No ${state.lang.toUpperCase()} locale entry found in repository — showing fallback locale (${locs.map(x => x.toUpperCase()).join(" / ")})`
            )}</div>`
          : "";
        const rows = locs.map(loc => {
          const prov = per[loc] ? `${per[loc].path}:${per[loc].start_line || 1}` : "";
          const txt = (per[loc] && per[loc].text) || trans[loc] || "";
          const msgTargetId = m.id || current.id;
          const isLocSel = state.selectedNodeId === msgTargetId && state.selectedLocale === loc;
          return `<li style="margin-bottom:6px;"><span class="badge badge-accent">${esc(loc.toUpperCase())}</span> <strong>${bdiText(txt, loc)}</strong> ${prov ? `<button type="button" class="ev-link-btn ${isLocSel ? "is-selected" : ""}" style="margin-inline-start:6px;" data-nid="${esc(msgTargetId)}" data-locale="${esc(loc)}">${bdi(prov)}</button>` : ""}</li>`;
        }).join("");
        return `<div style="margin-bottom:8px;"><div>${bdi(m.key)}</div>${fallbackNotice}<ul class="detail-list" style="margin-top:6px;">${rows}</ul></div>`;
      }).join("");
    } else {
      msgHtml = `<p class="muted">${esc(tr.sim_no_user_msg)}</p>`;
    }

    container.innerHTML = `
      <div class="card card-hero" id="view-header">
        <h2>${ICONS.errors}<span>${esc(destMeta.q)}</span></h2>
        <p class="muted" id="view-desc">${esc(destMeta.desc)}</p>
      </div>
      <div class="card">
        <h3>${ICONS.errors}<span>${esc(tr.sim_title)}</span></h3>
        <div class="error-scenario-grid">${scenarioBtns}</div>
        <div class="toolbar">
          <label for="sim-select">${esc(tr.sim_select_label)}:</label>
          <select id="sim-select">${opts}</select>
        </div>
        <div class="sim-box" id="sim-output">
          <div style="display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-bottom:8px;">
            <span class="sim-tag" style="margin-bottom:0;">${esc(tr.sim_badge)}</span>
            ${current.http_status ? `<span class="badge badge-danger num">HTTP ${esc(current.http_status)}</span>` : ""}
          </div>
          <div class="sim-split">
            <div class="sim-pane sim-pane-user">
              <h4>${esc(tr.sim_user_msg)}</h4>
              ${msgHtml}
            </div>
            <div class="sim-pane sim-pane-tech">
              <h4>${esc(tr.sim_internal)}</h4>
              ${current.internal_diagnostic ? `<div style="margin-bottom:10px; word-break:break-word;">${bdi(current.internal_diagnostic)}</div>` : `<p class="muted">—</p>`}
              ${current.raised_by && current.raised_by.length ? `<div class="branch-meta"><strong>${esc(tr.sim_raised_by)}:</strong> ${current.raised_by.map(r => `<button type="button" class="ev-link-btn ${state.selectedNodeId === r.id ? "is-selected" : ""}" data-nid="${esc(r.id)}">${bdi(r.path + ":" + r.line)}</button>`).join(" ")}</div>` : ""}
              ${current.caught_by && current.caught_by.length ? `<div class="branch-meta"><strong>${esc(tr.sim_caught_by)}:</strong> ${current.caught_by.map(r => `<button type="button" class="ev-link-btn ${state.selectedNodeId === r.id ? "is-selected" : ""}" data-nid="${esc(r.id)}">${bdi(r.path + ":" + r.line)}</button>`).join(" ")}</div>` : ""}
              ${(current.branch_specific_tests || current.linked_tests || []).length ? `<div class="branch-meta"><strong>${esc(tr.sim_tests)}:</strong> ${(current.branch_specific_tests || current.linked_tests).map(r => `<button type="button" class="ev-link-btn ${state.selectedNodeId === r.id ? "is-selected" : ""}" data-nid="${esc(r.id)}">${esc(r.name)} · ${bdi(r.path + ":" + r.line)}</button>`).join(" ")}</div>` : ""}
              ${current.association_tests && current.association_tests.length ? `<div class="branch-meta"><span class="caption">${esc(state.lang === "fa" ? "آزمون‌های مرتبط غیرمستقیم:" : "Association-only tests:")}</span> ${current.association_tests.map(r => `<button type="button" class="ev-link-btn" data-nid="${esc(r.id)}">${esc(r.name)}</button>`).join(" ")}</div>` : ""}
            </div>
          </div>
        </div>
      </div>
    `;
    document.getElementById("sim-select").addEventListener("change", (ev) => {
      state.selectedErrorIdx = Number(ev.target.value) || 0;
      renderErrors(container);
      restoreFocus("#sim-select");
    });
    container.querySelectorAll(".ev-link-btn[data-nid]").forEach(btn => {
      btn.addEventListener("click", () => {
        const nid = btn.dataset.nid;
        const loc = btn.dataset.locale || "";
        state.selectedNodeId = nid;
        state.selectedLocale = loc;
        renderErrors(container);
        renderDetail();
        const sel = loc
          ? `.ev-link-btn[data-nid="${CSS.escape(nid)}"][data-locale="${CSS.escape(loc)}"]`
          : `.ev-link-btn[data-nid="${CSS.escape(nid)}"]`;
        restoreFocus(sel, "detail-heading");
      });
    });
    container.querySelectorAll("[data-err-idx]").forEach(btn => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.errIdx) || 0;
        state.selectedErrorIdx = idx;
        renderErrors(container);
        restoreFocus(`[data-err-idx="${idx}"]`, "detail-heading");
      });
    });
  }

  function renderChanges(container) {
    const tr = t();
    const destMeta = tr.destinations[4];
    let sections = "";

    if (DATA.comparison_error) {
      sections += `<div class="error-banner" role="alert">${esc(DATA.comparison_error)}</div>`;
    }
    if (DATA.impact_stale_notice) {
      sections += `<div class="error-banner" role="status">${esc(DATA.impact_stale_notice)}</div>`;
    }

    if (DATA.impact_pack) {
      const imp = DATA.impact_pack;
      const seeds = (imp.seeds || []).map(p => `<li>${bdi(p)}</li>`).join("") || `<li class="muted">—</li>`;
      const aff = (imp.affected_files || []).map(f => `<li>${bdi(f.path)} — ${esc(f.reason || "")}</li>`).join("") || `<li class="muted">—</li>`;
      const tst = (imp.affected_tests || []).map(f => `<li>${bdi(f.path)} — ${esc(f.reason || "")}</li>`).join("") || `<li class="muted">—</li>`;
      sections += `
        <div class="card" id="impact-pack-card">
          <h3>${ICONS.changes}<span>${esc(tr.impact_title)}${imp.task_id ? ` — ${esc(imp.task_id)}` : ""}</span></h3>
          <p><strong>${esc(tr.impact_seeds)}:</strong></p><ul class="detail-list">${seeds}</ul>
          <p style="margin-top:10px;"><strong>${esc(tr.impact_affected)}:</strong></p><ul class="detail-list">${aff}</ul>
          <p style="margin-top:10px;"><strong>${esc(tr.impact_tests)}:</strong></p><ul class="detail-list">${tst}</ul>
        </div>
      `;
    }

    if (DATA.comparison) {
      const c = DATA.comparison;
      const valHtml = (c.value_changes || []).map(vc => `
        <div style="margin-bottom:12px;">
          <div><strong>${esc(vc.key)}</strong> ${vc.locale ? `<span class="badge badge-accent">${esc(vc.locale)}</span>` : ""} ${vc.path ? bdi(vc.path) : ""}</div>
          <div class="diff-box">
            <div class="diff-before"><strong>${esc(tr.diff_before)}:</strong><div style="margin-top:4px;">${esc(vc.before == null ? "—" : vc.before)}</div></div>
            <div class="diff-after"><strong>${esc(tr.diff_after)}:</strong><div style="margin-top:4px;">${esc(vc.after == null ? "—" : vc.after)}</div></div>
          </div>
        </div>
      `).join("");
      sections += `
        <div class="card" id="comparison-card">
          <h3>${esc(tr.diff_title)}</h3>
          <p class="caption">${bdi(c.before_snapshot_id)} → ${bdi(c.after_snapshot_id)}</p>
          ${c.added_files.length ? `<p><strong>${esc(tr.diff_added)}:</strong> ${c.added_files.map(f => bdi(f)).join(" ")}</p>` : ""}
          ${c.removed_files.length ? `<p><strong>${esc(tr.diff_removed)}:</strong> ${c.removed_files.map(f => bdi(f)).join(" ")}</p>` : ""}
          ${c.modified_files.length ? `<p><strong>${esc(tr.diff_modified)}:</strong> ${c.modified_files.map(f => bdi(f)).join(" ")}</p>` : ""}
          ${valHtml ? `<h4 style="margin:12px 0 8px;">${esc(tr.diff_values)}</h4>${valHtml}` : ""}
        </div>
      `;
    }

    const r = DATA.verification_receipt;
    sections += `
      <div class="card" id="receipt-card">
        <h3>${ICONS.shield}<span>${esc(tr.receipt_title)}</span></h3>
        ${r ? `
          <div style="display:flex; flex-wrap:wrap; gap:8px; align-items:center;">
            <span class="badge ${r.passed ? "badge-ok" : "badge-danger"}">${r.passed ? esc(tr.verified) : esc(tr.unverified)}</span>
            <span class="caption">Snapshot: ${bdi(r.snapshot_id)} · Profile: ${bdi(r.profile)} · Review: ${bdi(r.diff_review_status)}</span>
          </div>
        ` : `<p class="muted">${esc(tr.receipt_none)}</p>`}
      </div>
    `;

    if (!DATA.impact_pack && !DATA.comparison && !DATA.comparison_error) {
      sections = `<div class="card"><div class="empty-state">${esc(tr.empty_changes)}</div></div>` + sections;
    }

    container.innerHTML = `
      <div class="card card-hero" id="view-header">
        <h2>${ICONS.changes}<span>${esc(destMeta.q)}</span></h2>
        <p class="muted" id="view-desc">${esc(destMeta.desc)}</p>
      </div>
      ${sections}
    `;
  }

  function renderAll() {
    document.getElementById("back-to-trace").hidden = true;
    syncTopChrome();
    const container = document.getElementById("main-content");
    if (state.dest === "overview") renderOverview(container);
    else if (state.dest === "journeys") renderJourneys(container);
    else if (state.dest === "system_map") renderSystemMap(container);
    else if (state.dest === "errors") renderErrors(container);
    else if (state.dest === "changes") renderChanges(container);
    renderDetail();
  }

  document.getElementById("mode-owner").addEventListener("click", () => { state.mode = "owner"; renderAll(); });
  document.getElementById("mode-dev").addEventListener("click", () => { state.mode = "dev"; renderAll(); });
  document.getElementById("lang-toggle").addEventListener("click", () => { state.lang = state.lang === "en" ? "fa" : "en"; renderAll(); });

  renderAll();
})();
</script>
</body>
</html>
"""
