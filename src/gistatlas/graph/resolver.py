"""Two-pass, order-independent cross-layer graph resolver with per-locale provenance and node-cap enforcement."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from gistatlas.constants import (
    STATUS_OWNER_APPROVED,
    STATUS_REPO_DECLARED,
    STATUS_STATIC_CONFIRMED,
)
from gistatlas.graph.model import (
    FileParseResult,
    make_edge_id,
    make_evidence_id,
    make_node_id,
)
from gistatlas.inventory import InventoryEntry
from gistatlas.policy import ScanPolicy, redact_text


def _normalize_route_key(route_q: str) -> str:
    """Normalize 'http_api:POST /lookup/' -> 'http_api:POST /lookup'."""
    if not route_q.startswith("http_api:"):
        return route_q
    rest = route_q[len("http_api:"):].strip()
    parts = rest.split(" ", 1)
    if len(parts) != 2:
        return route_q
    method, path = parts[0].upper(), parts[1].strip()
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    return f"http_api:{method} {path}"


def resolve_graph(
    repo_name: str,
    entries: list[InventoryEntry],
    parse_results: list[FileParseResult],
    policy: ScanPolicy,
    rules: list[dict[str, Any]] | None = None,
    rules_approved: bool = False,
) -> dict[str, Any]:
    """Build resolved nodes, edges, evidence, unresolved, and coverage summary."""
    nodes_by_id: dict[str, dict[str, Any]] = {}
    edges_by_id: dict[str, dict[str, Any]] = {}
    evidence_by_id: dict[str, dict[str, Any]] = {}
    unresolved_list: list[dict[str, Any]] = []
    limits_hit: list[str] = []

    # Repository root node
    repo_nid = make_node_id("repository", "$repo", "")
    repo_ev = make_evidence_id(".", 1, 1, f"Repository {repo_name}")
    evidence_by_id[repo_ev] = {
        "id": repo_ev,
        "path": ".",
        "start_line": 1,
        "end_line": 1,
        "claim": f"Repository {repo_name}",
        "excerpt": "",
        "status": STATUS_STATIC_CONFIRMED,
    }
    nodes_by_id[repo_nid] = {
        "id": repo_nid,
        "kind": "repository",
        "name": repo_name,
        "qualified_name": "$repo",
        "path": "",
        "language": "",
        "start_line": 1,
        "end_line": 1,
        "status": STATUS_STATIC_CONFIRMED,
        "evidence_ids": [repo_ev],
        "properties": {},
    }

    # Global lookup indices built in Pass 1 (100% file-order independent)
    qname_to_id: dict[str, str] = {"$repo": repo_nid}
    route_key_to_id: dict[str, str] = {}
    message_key_to_id: dict[str, str] = {}
    file_path_to_id: dict[str, str] = {}
    module_to_file_id: dict[str, str] = {}
    global_constants: dict[str, str] = {}

    def _merge_node(nd: dict[str, Any]) -> str | None:
        kind = nd["kind"]
        qname = nd["qualified_name"]
        # Normalize route keys so GET /lookup and POST /lookup stay distinct & canonical
        if kind == "route" and qname.startswith("http_api:"):
            qname = _normalize_route_key(qname)
            nd = {**nd, "qualified_name": qname, "id": make_node_id("route", qname, "")}

        # Canonical shared nodes (tables, errors, permissions, configs, external_services, routes, messages)
        # share one canonical graph ID per qualified_name, while keeping per_locale provenance for messages!
        if kind == "message":
            canon_id = make_node_id("message", qname, "")
            if canon_id in nodes_by_id:
                existing = nodes_by_id[canon_id]
                for ev in nd.get("evidence_ids", []):
                    if ev not in existing["evidence_ids"]:
                        existing["evidence_ids"].append(ev)
                ex_props = existing.setdefault("properties", {})
                ex_trans = ex_props.setdefault("translations", {})
                ex_per_loc = ex_props.setdefault("per_locale", {})
                new_props = nd.get("properties", {})
                for loc, txt in (new_props.get("translations") or {}).items():
                    ex_trans[loc] = txt
                for loc, prov in (new_props.get("per_locale") or {}).items():
                    ex_per_loc[loc] = prov
                # Preserve sorted list of all locale paths rather than letting last locale overwrite path
                paths = sorted({p["path"] for p in ex_per_loc.values() if p.get("path")})
                ex_props["locale_paths"] = paths
                if "en" in ex_per_loc:
                    existing["path"] = ex_per_loc["en"]["path"]
                    existing["start_line"] = ex_per_loc["en"]["start_line"]
                    existing["end_line"] = ex_per_loc["en"]["end_line"]
                message_key_to_id[qname] = canon_id
                qname_to_id[qname] = canon_id
                return canon_id
            if len(nodes_by_id) >= policy.max_graph_nodes:
                if "max_graph_nodes" not in limits_hit:
                    limits_hit.append("max_graph_nodes")
                return None
            new_nd = {**nd, "id": canon_id}
            per_loc = (new_nd.get("properties") or {}).get("per_locale") or {}
            new_nd.setdefault("properties", {})["locale_paths"] = sorted(
                {p["path"] for p in per_loc.values() if p.get("path")}
            )
            nodes_by_id[canon_id] = new_nd
            message_key_to_id[qname] = canon_id
            qname_to_id[qname] = canon_id
            return canon_id

        if kind in {"table", "error", "permission", "config", "external_service", "route", "runtime_component"}:
            canon_id = make_node_id(kind, qname, "")
            nd = {**nd, "id": canon_id}
        else:
            canon_id = nd["id"]

        if canon_id in nodes_by_id:
            existing = nodes_by_id[canon_id]
            for ev in nd.get("evidence_ids", []):
                if ev not in existing["evidence_ids"]:
                    existing["evidence_ids"].append(ev)
            if not existing.get("path") and nd.get("path"):
                existing["path"] = nd["path"]
                existing["start_line"] = nd.get("start_line", 1)
                existing["end_line"] = nd.get("end_line", 1)
            new_props = nd.get("properties") or {}
            if new_props:
                ex_props = existing.setdefault("properties", {})
                for pk, pv in new_props.items():
                    if pv is not None and pk not in ex_props:
                        ex_props[pk] = pv
                if new_props.get("declared_qualified_name"):
                    qname_to_id[new_props["declared_qualified_name"]] = canon_id
            return canon_id

        if len(nodes_by_id) >= policy.max_graph_nodes:
            if "max_graph_nodes" not in limits_hit:
                limits_hit.append("max_graph_nodes")
            return None

        nodes_by_id[canon_id] = dict(nd)
        if kind == "route":
            route_key_to_id[qname] = canon_id
        elif kind == "file":
            file_path_to_id[nd["path"]] = canon_id
            mod = (nd.get("properties") or {}).get("module")
            if mod:
                module_to_file_id[mod] = canon_id
        # Register qualified_name -> canon_id (and declared_qualified_name for unified error classes)
        qname_to_id[qname] = canon_id
        decl_q = (nd.get("properties") or {}).get("declared_qualified_name")
        if decl_q:
            qname_to_id[decl_q] = canon_id
        return canon_id

    # Map local file-scoped node IDs to canonical IDs for intra-file edges
    local_to_canon: dict[str, str] = {}

    # Pass 1: Ingest all evidence, nodes, and constants across ALL files
    for pr in parse_results:
        for ev in pr.evidence:
            evidence_by_id[ev["id"]] = ev
        for k, v in pr.constants.items():
            global_constants[k] = v
        for nd in pr.nodes:
            old_id = nd["id"]
            cid = _merge_node(nd)
            if cid:
                local_to_canon[old_id] = cid
        unresolved_list.extend(pr.unresolved)

    # Ingest intra-file edges with canonical node IDs
    for pr in parse_results:
        for ed in pr.edges:
            src = local_to_canon.get(ed["from"], ed["from"])
            dst = local_to_canon.get(ed["to"], ed["to"])
            if src not in nodes_by_id or dst not in nodes_by_id:
                continue
            eid = make_edge_id(src, dst, ed["type"])
            if eid not in edges_by_id:
                edges_by_id[eid] = {**ed, "id": eid, "from": src, "to": dst, "evidence_ids": list(ed.get("evidence_ids", []))}
            else:
                for ev in ed.get("evidence_ids", []):
                    if ev not in edges_by_id[eid]["evidence_ids"]:
                        edges_by_id[eid]["evidence_ids"].append(ev)

    # Ingest repo constraint rules (NEVER owner_approved unless externally approved in TrustStore!)
    rule_status = STATUS_OWNER_APPROVED if rules_approved else STATUS_REPO_DECLARED
    for idx, rule in enumerate(rules or []):
        rid = str(rule.get("id") or f"rule_{idx + 1}")
        title = str(rule.get("title") or rule.get("name") or rid)
        src_file = str(rule.get("_source_file") or ".gistatlas/constraints")
        ev_id = make_evidence_id(src_file, 1, 1, f"Constraint rule {rid}")
        evidence_by_id[ev_id] = {
            "id": ev_id,
            "path": src_file,
            "start_line": 1,
            "end_line": 1,
            "claim": f"Constraint rule {rid}: {redact_text(title)}",
            "excerpt": redact_text(str(rule.get("description") or title)[:200]),
            "status": rule_status,
        }
        nid = make_node_id("business_rule", f"rule:{rid}", src_file)
        nodes_by_id[nid] = {
            "id": nid,
            "kind": "business_rule",
            "name": title,
            "qualified_name": f"rule:{rid}",
            "path": src_file,
            "language": "json",
            "start_line": 1,
            "end_line": 1,
            "status": rule_status,
            "evidence_ids": [ev_id],
            "properties": {k: v for k, v in rule.items() if not k.startswith("_")},
        }

    # Pass 2: Resolve cross-file pending edges using complete global indices
    def _resolve_target(hint: str, target_kind: str, metadata: dict[str, Any]) -> str | None:
        if target_kind == "route_const":
            const_expr = metadata.get("const_expr", hint)
            method = metadata.get("http_method", "GET")
            if const_expr in global_constants:
                rkey = _normalize_route_key(f"http_api:{method} {global_constants[const_expr]}")
                return route_key_to_id.get(rkey)
            return None
        if target_kind == "route":
            rkey = _normalize_route_key(hint)
            if rkey in route_key_to_id:
                return route_key_to_id[rkey]
            return qname_to_id.get(hint)
        if target_kind == "message":
            return message_key_to_id.get(hint) or qname_to_id.get(hint)
        if target_kind == "file":
            if hint in file_path_to_id:
                return file_path_to_id[hint]
            return qname_to_id.get(hint)
        # Exact qualified name match first
        if hint in qname_to_id:
            return qname_to_id[hint]
        # Module match for Python imports (e.g. `import pyapp.rules`)
        if hint in module_to_file_id:
            return module_to_file_id[hint]
        return None

    for pr in parse_results:
        for pe in pr.pending_edges:
            src_q = pe["source_qualified"]
            src_id = qname_to_id.get(src_q) or file_path_to_id.get(src_q)
            dst_id = _resolve_target(pe["target_hint"], pe["target_kind"], pe.get("metadata") or {})
            if not src_id or not dst_id:
                # If a route node wasn't declared yet for a static client fetch, don't hallucinate a wrong link
                continue
            ev_id = make_evidence_id(pe["path"], pe["start_line"], pe["end_line"], pe["claim"])
            if ev_id not in evidence_by_id:
                evidence_by_id[ev_id] = {
                    "id": ev_id,
                    "path": pe["path"],
                    "start_line": pe["start_line"],
                    "end_line": pe["end_line"],
                    "claim": pe["claim"],
                    "excerpt": redact_text(pe.get("excerpt", "")),
                    "status": STATUS_STATIC_CONFIRMED,
                }
            eid = make_edge_id(src_id, dst_id, pe["relation"])
            if eid not in edges_by_id:
                edges_by_id[eid] = {
                    "id": eid,
                    "from": src_id,
                    "to": dst_id,
                    "type": pe["relation"],
                    "status": STATUS_STATIC_CONFIRMED,
                    "evidence_ids": [ev_id],
                    "properties": dict(pe.get("metadata") or {}),
                }
            else:
                if ev_id not in edges_by_id[eid]["evidence_ids"]:
                    edges_by_id[eid]["evidence_ids"].append(ev_id)

    # Pass 3: Unify synthetic `error:<ShortName>` nodes with uniquely declared error classes
    declared_errors_by_name: dict[str, list[str]] = {}
    for nid, nd in nodes_by_id.items():
        if nd.get("kind") == "error" and nd.get("path") and not str(nd.get("qualified_name", "")).startswith("error:"):
            declared_errors_by_name.setdefault(nd.get("name", ""), []).append(nid)

    remap_err_ids: dict[str, str] = {}
    for nid, nd in list(nodes_by_id.items()):
        if nd.get("kind") == "error" and not nd.get("path") and str(nd.get("qualified_name", "")).startswith("error:"):
            short = nd.get("name", "")
            cands = declared_errors_by_name.get(short, [])
            if len(cands) == 1:
                target_id = cands[0]
                remap_err_ids[nid] = target_id
                target_nd = nodes_by_id[target_id]
                # Merge properties (http_status, diagnostic, etc.) without overwriting declared_qualified_name
                t_props = dict(target_nd.get("properties") or {})
                for pk, pv in (nd.get("properties") or {}).items():
                    if pv is not None and pv != "" and pk not in t_props:
                        t_props[pk] = pv
                target_nd["properties"] = t_props
                for ev_id in nd.get("evidence_ids", []):
                    if ev_id not in target_nd["evidence_ids"]:
                        target_nd["evidence_ids"].append(ev_id)
                del nodes_by_id[nid]

    if remap_err_ids:
        new_edges_by_id: dict[str, dict[str, Any]] = {}
        for ed in edges_by_id.values():
            src = remap_err_ids.get(ed["from"], ed["from"])
            dst = remap_err_ids.get(ed["to"], ed["to"])
            eid = make_edge_id(src, dst, ed["type"])
            if eid not in new_edges_by_id:
                new_edges_by_id[eid] = {**ed, "id": eid, "from": src, "to": dst, "evidence_ids": list(ed.get("evidence_ids", []))}
            else:
                for ev_id in ed.get("evidence_ids", []):
                    if ev_id not in new_edges_by_id[eid]["evidence_ids"]:
                        new_edges_by_id[eid]["evidence_ids"].append(ev_id)
        edges_by_id = new_edges_by_id

    # Coverage stats
    parse_status_counts = Counter(pr.status for pr in parse_results)
    failed_files = sorted(pr.path for pr in parse_results if pr.status == "parse_error")
    inventory_only_files = sorted(pr.path for pr in parse_results if pr.status == "inventory_only")

    nodes_sorted = sorted(nodes_by_id.values(), key=lambda x: (x["kind"], x["qualified_name"], x["id"]))
    edges_sorted = sorted(edges_by_id.values(), key=lambda x: (x["type"], x["from"], x["to"]))
    evidence_sorted = sorted(evidence_by_id.values(), key=lambda x: (x["path"], x["start_line"], x["id"]))
    unresolved_sorted = sorted(unresolved_list, key=lambda x: (x["path"], x["line"], x["target_expression"]))

    coverage = {
        "total_files": len(entries),
        "parsed_ok_files": parse_status_counts["parsed_ok"],
        "inventory_only_files": len(inventory_only_files),
        "failed_parse_files": failed_files,
        "node_count": len(nodes_sorted),
        "edge_count": len(edges_sorted),
        "evidence_count": len(evidence_sorted),
        "unresolved_count": len(unresolved_sorted),
        "limits_hit": limits_hit,
    }
    return {
        "nodes": nodes_sorted,
        "edges": edges_sorted,
        "evidence": evidence_sorted,
        "unresolved": unresolved_sorted,
        "coverage": coverage,
    }
