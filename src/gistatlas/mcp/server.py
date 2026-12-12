"""Hardened read-only JSON-RPC 2.0 MCP server with root binding, strict validation, and protocol negotiation (M1-M3)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from typing import Any

from gistatlas.constants import (
    DEFAULT_CONTEXT_BUDGET,
    EXIT_ERROR,
    EXIT_STALE_STATE,
    VERSION,
)
from gistatlas.graph.model import count_tokens_safe_upper_bound
from gistatlas.graph.store import load_snapshot, resolve_current_index_path
from gistatlas.index.sqlite_index import query_fts_index
from gistatlas.lifecycle.workflow import check_freshness
from gistatlas.retrieval.context import (
    build_context_pack,
    compute_impact,
    expand_context_handle,
    validate_budget_value,
)
from gistatlas.security import validate_relative_repo_path, validate_safe_id

SUPPORTED_PROTOCOL_VERSIONS = ("2026-07-28", "2025-11-25", "2024-11-05")
MAX_FRAME_BYTES = 1_048_576  # 1 MiB cap per JSON-RPC frame

MCP_TOOLS = [
    {
        "name": "gistatlas_status",
        "description": "Check repository snapshot freshness and verification state (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "task_id": {"type": "string"},
                "detailed": {"type": "boolean", "default": False},
            },
            "required": [],
            "additionalProperties": False,
        },
    },
    {
        "name": "gistatlas_search",
        "description": "Search indexed repository symbols and messages without writing to disk.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "query": {"type": "string"},
                "limit": {"type": "integer", "default": 20},
                "historical": {"type": "boolean", "default": False},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "gistatlas_context",
        "description": "Return a hard-budgeted, evidence-backed context bundle (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "task_id": {"type": "string"},
                "request": {"type": "string"},
                "seed": {"oneOf":[{"type":"string"},{"type":"array","maxItems":1,"items":{"type":"string"}}]},
                "budget": {"type": "integer", "default": DEFAULT_CONTEXT_BUDGET},
                "view": {"type": "string", "enum": ["agent", "full", "focus"], "default": "agent"},
                "historical": {"type": "boolean", "default": False},
                "approximate_budget": {"type": "boolean", "default": False},
            },
            "required": ["request"],
            "additionalProperties": False,
        },
    },
    {
        "name": "gistatlas_expand",
        "description": "Expand the next bounded slice of an opaque context handle.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "handle": {"type": "string"},
                "budget": {"type": "integer", "default": DEFAULT_CONTEXT_BUDGET},
                "approximate_budget": {"type": "boolean", "default": False},
            },
            "required": ["handle"],
            "additionalProperties": False,
        },
    },
    {
        "name": "gistatlas_impact",
        "description": "Compute causal blast radius for target files (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "targets": {"type": "array", "items": {"type": "string"}},
                "task_id": {"type": "string"},
                "depth": {"type": "integer", "default": 2},
                "historical": {"type": "boolean", "default": False},
            },
            "required": [],
            "additionalProperties": False,
        },
    },
]


def _fit_mcp_error_text(txt: str, req_budget: int | None, code: int) -> str:
    """Guarantee MCP error text strictly satisfies token cap <= req_budget on ALL budgets."""
    if req_budget is None or req_budget <= 0:
        return ""
    if count_tokens_safe_upper_bound(txt) <= req_budget:
        return txt
    candidates = ["stale", "err", ""] if code == EXIT_STALE_STATE else ["budget", "err", ""]
    for cand in candidates:
        if count_tokens_safe_upper_bound(cand) <= req_budget:
            return cand
    return ""


def _resolve_authorized_repo(raw_repo: Any, authorized_root: Path | None) -> Path:
    """Resolve repo path and enforce authorized_root boundary if configured (M1)."""
    auth = (authorized_root or Path.cwd()).resolve(strict=True)
    if not auth.is_dir():
        raise ValueError("invalid_authorized_root")
    if raw_repo is not None:
        if not isinstance(raw_repo,str) or not raw_repo.strip():
            raise ValueError("invalid_repo_argument")
        if Path(raw_repo).resolve() != auth:
            raise PermissionError("repo_outside_authorized_root")
    return auth


def _concise_status(fresh: dict[str, Any]) -> dict[str, Any]:
    """Concise status projection preserving every blocker and verification fact (T2)."""
    return {
        "version": VERSION,
        "initialized": fresh.get("initialized"),
        "stale": fresh.get("stale"),
        "verified": fresh.get("verified"),
        "ready": fresh.get("ready"),
        "verification_state": fresh.get("verification_state"),
        "active_scope": fresh.get("active_scope"),
        "active_task_id": fresh.get("active_task_id",""),
        "scope_candidates": fresh.get("scope_candidates",[]),
        "current_snapshot_id": fresh.get("current_snapshot_id"),
        "current_generation_id": fresh.get("current_generation_id"),
        "reasons": fresh.get("reasons", []),
        "blockers": fresh.get("blockers", []),
    }


def _negotiate_protocol_version(requested: Any) -> str:
    if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS:
        return requested
    # Legacy fallback per MCP version negotiation
    return "2024-11-05"


def handle_rpc_message(
    msg: Any,
    *,
    authorized_root: Path | None = None,
) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 message. Returns None for valid notifications."""
    if not isinstance(msg, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: frame must be a JSON object."},
        }

    method = msg.get("method")
    has_id = "id" in msg and msg["id"] is not None
    req_id = msg.get("id")

    if not isinstance(method, str) or not method:
        if not has_id:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: missing method string."},
        }

    if not has_id:
        # Notifications (notifications/initialized, notifications/cancelled, etc.) emit no response
        return None

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "initialize":
        params = msg.get("params")
        if params is not None and not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object."},
            }
        req_ver = (params or {}).get("protocolVersion")
        negotiated = _negotiate_protocol_version(req_ver)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "gistatlas", "version": VERSION},
            },
        }

    if method == "server/discover":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "name": "gistatlas",
                "version": VERSION,
                "supportedProtocolVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                "capabilities": {"tools": {"listChanged": False}},
                "readOnly": True,
                "rootBound": authorized_root is not None,
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        params = msg.get("params")
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: tools/call params must be a JSON object."},
            }
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: missing tool name string."},
            }
        args = params.get("arguments", {})
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: tool arguments must be a JSON object."},
            }

        is_budgeted_tool = name in {"gistatlas_context", "gistatlas_expand"}
        parsed_budget: int | None = None

        if is_budgeted_tool:
            raw_budget = args.get("budget", DEFAULT_CONTEXT_BUDGET) if "budget" in args else DEFAULT_CONTEXT_BUDGET
            parsed_budget, b_err = validate_budget_value(raw_budget)
            if b_err is not None or parsed_budget is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": ""}],
                        "isError": True,
                    },
                }

        try:
            env_root = os.environ.get("GISTATLAS_MCP_ROOT")
            eff_root = authorized_root if authorized_root is not None else (Path(env_root) if env_root else None)
            repo = _resolve_authorized_repo(args.get("repo"), eff_root)
            from gistatlas.security import check_state_tree
            check_state_tree(repo)
            for key in ("historical","approximate_budget","detailed"):
                if key in args and not isinstance(args[key],bool):
                    raise ValueError("expected a boolean for "+key)

            if name == "gistatlas_status":
                tid = args.get("task_id")
                if tid is not None:
                    validate_safe_id(str(tid), "task_id")
                fresh = check_freshness(repo, task_id=tid)
                out = fresh if bool(args.get("detailed", False)) else _concise_status(fresh)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, separators=(",", ":"))}]},
                }

            if name == "gistatlas_search":
                historical = bool(args.get("historical", False))
                fresh = check_freshness(repo)
                if not fresh.get("initialized"):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": json.dumps({"error": "not_initialized"}, separators=(",", ":"))}],
                        },
                    }
                if fresh.get("stale") and not historical:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": json.dumps({"error": "stale_snapshot", "reasons": fresh.get("reasons", [])}, separators=(",", ":"))}],
                        },
                    }
                query = args.get("query")
                if not isinstance(query, str) or not query.strip():
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid arguments: query must be a non-empty string."},
                    }
                limit = max(1, min(100, int(args.get("limit", 20))))
                snap = load_snapshot(repo)
                db_path = resolve_current_index_path(repo)
                hits = query_fts_index(
                    db_path,
                    query,
                    limit=limit,
                    read_only=True,
                    fallback_nodes=snap["nodes"],
                    snapshot_id=snap["manifest"]["snapshot_id"],
                )
                out = {
                    "snapshot_id": snap["manifest"]["snapshot_id"],
                    "historical": historical,
                    "results": hits,
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, separators=(",", ":"))}]},
                }

            if name == "gistatlas_context":
                assert parsed_budget is not None
                raw_view = args.get("view", "agent")
                if raw_view not in ("agent", "full", "focus"):
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": f"Invalid arguments: view must be 'agent', 'focus' or 'full', got {raw_view!r}."},
                    }
                req_text = args.get("request")
                if not isinstance(req_text, str) or not req_text.strip():
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid arguments: request must be a non-empty string."},
                    }
                raw_seed = args.get("seed")
                seed_arg: str | None = None
                if raw_seed is not None:
                    if isinstance(raw_seed, str):
                        seed_arg = validate_relative_repo_path(raw_seed)
                    elif isinstance(raw_seed, list) and len(raw_seed)<=1 and all(isinstance(x, str) for x in raw_seed):
                        validated = [validate_relative_repo_path(x) for x in raw_seed]
                        seed_arg = validated[0] if validated else None
                    else:
                        return {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32602, "message": "Invalid arguments: seed must be a relative file path string or list of relative file paths."},
                        }
                tid = str(args.get("task_id", "mcp-query"))
                validate_safe_id(tid, "task_id")
                code, out = build_context_pack(
                    repo,
                    task_id=tid,
                    request=req_text,
                    seed=seed_arg,
                    budget=parsed_budget,
                    historical=bool(args.get("historical", False)),
                    read_only=True,
                    approximate_budget=bool(args.get("approximate_budget", False)),
                    view=raw_view,
                )
                if code != 0:
                    txt = _fit_mcp_error_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), parsed_budget, code)
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": txt}], "isError": True},
                    }
                txt = out["agent_text"] if raw_view in ("agent","focus") else json.dumps(out, ensure_ascii=False, separators=(",", ":"))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": txt}]},
                }

            if name == "gistatlas_expand":
                assert parsed_budget is not None
                handle = args.get("handle")
                if not isinstance(handle, str) or not handle.strip():
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid arguments: handle must be a non-empty string."},
                    }
                code, out = expand_context_handle(
                    repo,
                    handle_id=handle,
                    budget=parsed_budget,
                    approximate_budget=bool(args.get("approximate_budget", False)),
                    read_only=True,
                )
                if code != 0:
                    txt = _fit_mcp_error_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), parsed_budget, code)
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": txt}], "isError": True},
                    }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": out["agent_text"]}]},
                }

            if name == "gistatlas_impact":
                raw_targets = args.get("targets")
                tid = args.get("task_id")
                if raw_targets is not None:
                    if not isinstance(raw_targets, list) or not all(isinstance(x, str) for x in raw_targets):
                        return {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32602, "message": "Invalid arguments: targets must be a list of strings."},
                        }
                    targets = [validate_relative_repo_path(x) for x in raw_targets if x.strip()]
                else:
                    targets = []
                if not targets and not tid:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid arguments: provide non-empty targets or task_id."},
                    }
                if tid is not None:
                    validate_safe_id(str(tid), "task_id")
                code, out = compute_impact(
                    repo,
                    task_id=str(tid) if tid is not None else None,
                    targets=targets or None,
                    depth=int(args.get("depth", 2)),
                    historical=bool(args.get("historical", False)),
                    read_only=True,
                )
                payload = {"exit_code": code, **out}
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": code != 0,
                        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, separators=(",", ":"))}],
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            }
        except PermissionError as exc:
            err_txt = _fit_mcp_error_text(str(exc), parsed_budget, EXIT_ERROR) if is_budgeted_tool else str(exc)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": err_txt}]},
            }
        except Exception as exc:
            err_txt = _fit_mcp_error_text(str(exc), parsed_budget, EXIT_ERROR) if is_budgeted_tool else str(exc)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": err_txt}]},
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(*, authorized_root: Path | None = None) -> int:
    """Serve newline-delimited JSON-RPC 2.0 over stdio with parse-error recovery."""
    authorized_root = (authorized_root or Path(os.environ.get("GISTATLAS_MCP_ROOT") or ".")).resolve(strict=True)
    if not authorized_root.is_dir():
        raise ValueError("MCP root must be a directory")
    stream = sys.stdin.buffer
    while True:
        buf = stream.readline(MAX_FRAME_BYTES+1)
        if not buf:
            break
        if len(buf) > MAX_FRAME_BYTES:
            while buf and not buf.endswith(b"\n"):
                buf=stream.readline(MAX_FRAME_BYTES+1)
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Frame exceeds maximum allowed size."},
            }
            sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        line = buf.strip()
        if not line:
            continue
        try:
            msg = json.loads(line.decode("utf-8"))
        except (ValueError,RecursionError):
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error: invalid JSON."},
            }
            sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        try:
            resp = handle_rpc_message(msg, authorized_root=authorized_root)
        except Exception:
            resp = {"jsonrpc":"2.0","id":None,"error":{"code":-32603,"message":"Internal error"}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp,ensure_ascii=True,separators=(",",":")) + "\n")
            sys.stdout.flush()
    return 0
