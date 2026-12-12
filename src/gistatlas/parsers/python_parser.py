"""AST-based Python parser with lexical scoping, alias resolution, stdlib guards, and test verification."""

from __future__ import annotations

import ast
from pathlib import Path
import re
import sys
from typing import Any

from gistatlas.graph.model import FileParseResult
from gistatlas.inventory import is_test_path
from gistatlas.policy import redact_text
from gistatlas.parsers.base import ParseBuilder

_STDLIB_NAMES: frozenset[str] = getattr(sys, "stdlib_module_names", frozenset({
    "os", "sys", "pathlib", "json", "re", "math", "time", "datetime", "collections",
    "itertools", "functools", "typing", "unittest", "dataclasses", "decimal", "tomllib",
    "hashlib", "subprocess", "tempfile", "shutil", "sqlite3", "logging", "io",
}))

_SQL_SELECT_RE = re.compile(r"\bSELECT\b.*?\bFROM\s+([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE | re.DOTALL)
_SQL_WRITE_RE = re.compile(r"\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+([A-Za-z_][A-Za-z0-9_]*)", re.IGNORECASE)


def _module_name_from_path(rel_path: str) -> str:
    p = Path(rel_path)
    parts = list(p.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _resolve_relative_module(current_module: str, is_init: bool, level: int, module: str | None) -> str:
    parts = current_module.split(".") if current_module else []
    if not is_init and parts:
        parts = parts[:-1]
    up = max(0, level - 1)
    if up and up <= len(parts):
        parts = parts[:-up]
    elif up > len(parts):
        parts = []
    if module:
        parts.extend(module.split("."))
    return ".".join(p for p in parts if p)


def _dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _root_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _root_name(node.value)
    if isinstance(node, ast.Call):
        return _root_name(node.func)
    return None


def parse_python(path: str, text: str, sha256: str) -> FileParseResult:
    b = ParseBuilder(path, "python", sha256, text)
    mod_name = _module_name_from_path(path)
    is_init = Path(path).name == "__init__.py"
    file_is_test = is_test_path(path)

    file_nid = b.add_node(
        "file",
        Path(path).name,
        path,
        1,
        max(1, len(b.lines)),
        claim=f"Python module {path}",
        properties={"module": mod_name, "is_test": file_is_test},
    )

    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError as exc:
        return b.build(status="parse_error", error_message=f"SyntaxError line {exc.lineno}: {exc.msg}")

    # Track imported names: local_name -> (qualified_target, is_stdlib)
    import_map: dict[str, tuple[str, bool]] = {}
    local_defs: dict[str, str] = {}  # module-level name -> qualified_name

    # Pre-scan module-level definitions so forward local calls resolve cleanly
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            qname = f"{mod_name}.{stmt.name}" if mod_name else stmt.name
            local_defs[stmt.name] = qname

    # Pass 1: Imports
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                top = alias.name.split(".")[0]
                is_std = top in _STDLIB_NAMES
                import_map[local] = (alias.name, is_std)
                if not is_std:
                    b.imports[local] = alias.name
                    b.add_pending(
                        path,
                        "file",
                        alias.name,
                        "module_or_symbol",
                        "IMPORTS",
                        node.lineno,
                        node.end_lineno or node.lineno,
                        f"Imports {alias.name}",
                    )
        elif isinstance(node, ast.ImportFrom):
            base_mod = (
                _resolve_relative_module(mod_name, is_init, node.level, node.module)
                if node.level > 0
                else (node.module or "")
            )
            top = base_mod.split(".")[0] if base_mod else ""
            is_std = (node.level == 0) and (top in _STDLIB_NAMES)
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                target = f"{base_mod}.{alias.name}" if base_mod else alias.name
                import_map[local] = (target, is_std)
                if not is_std:
                    b.imports[local] = target
                    b.add_pending(
                        path,
                        "file",
                        target,
                        "symbol",
                        "IMPORTS",
                        node.lineno,
                        node.end_lineno or node.lineno,
                        f"Imports {target} as {local}",
                    )

    # Recursive scope-aware visitor
    def visit_block(
        stmts: list[ast.stmt],
        scope_prefix: str,
        enclosing_kind: str,
        enclosing_nid: str,
        lexical_locals: dict[str, str],
        in_test_class: bool = False,
    ) -> None:
        # Collect sibling definitions in this lexical scope
        scope_locals = dict(lexical_locals)
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                q = f"{scope_prefix}.{stmt.name}" if scope_prefix else stmt.name
                scope_locals[stmt.name] = q

        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                qname = f"{scope_prefix}.{stmt.name}" if scope_prefix else stmt.name
                is_exc = any(
                    (_dotted_name(base) or "").endswith(("Exception", "Error"))
                    for base in stmt.bases
                )
                is_tc = file_is_test or any("TestCase" in (_dotted_name(base) or "") for base in stmt.bases)
                kind = "error" if is_exc else ("test" if is_tc else "class")
                node_qname = qname
                cls_nid = b.add_node(
                    kind,
                    stmt.name,
                    node_qname,
                    stmt.lineno,
                    stmt.end_lineno or stmt.lineno,
                    claim=f"Defines class {qname}",
                    properties={"declared_qualified_name": qname} if is_exc else {},
                )
                b.add_edge(enclosing_nid, cls_nid, "CONTAINS", stmt.lineno, stmt.lineno, f"Contains {qname}")
                for base in stmt.bases:
                    bname = _dotted_name(base)
                    if not bname:
                        continue
                    if bname in scope_locals:
                        target_q = scope_locals[bname]
                        b.add_pending(qname, kind, target_q, "class", "EXTENDS", stmt.lineno, stmt.lineno, f"{qname} extends {target_q}")
                    elif bname in import_map and not import_map[bname][1]:
                        target_q = import_map[bname][0]
                        b.add_pending(qname, kind, target_q, "class", "EXTENDS", stmt.lineno, stmt.lineno, f"{qname} extends {target_q}")
                visit_block(stmt.body, qname, kind, cls_nid, scope_locals, in_test_class=is_tc)

            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = f"{scope_prefix}.{stmt.name}" if scope_prefix else stmt.name
                is_test_fn = (file_is_test or in_test_class) and stmt.name.startswith("test_")
                fn_kind = "test" if is_test_fn else ("method" if enclosing_kind in {"class", "test"} else "function")
                fn_props: dict[str, Any] = {}
                if is_test_fn:
                    asserted_statuses: set[int] = set()
                    asserted_symbols: set[str] = set()
                    # A number in setup, a timeout or an assertion message is not HTTP evidence.
                    status_keys = {"status", "status_code", "http_status"}
                    def is_status(node: ast.AST) -> bool:
                        if isinstance(node, ast.Name):
                            return node.id in status_keys
                        if isinstance(node, ast.Attribute):
                            return node.attr in status_keys
                        return (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant)
                                and node.slice.value in status_keys)

                    for assertion in ast.walk(stmt):
                        if isinstance(assertion, ast.Assert):
                            cmp = assertion.test
                            if not (isinstance(cmp, ast.Compare) and len(cmp.ops) == 1 and isinstance(cmp.ops[0], ast.Eq)):
                                continue
                            pair = (cmp.left, cmp.comparators[0])
                        elif (isinstance(assertion, ast.Call) and isinstance(assertion.func, ast.Attribute)
                              and assertion.func.attr in {"assertEqual", "assertDictEqual", "assertMultiLineEqual"}
                              and len(assertion.args) >= 2):
                            pair = (assertion.args[0], assertion.args[1])
                        else:
                            continue
                        for ref, expected in (pair, pair[::-1]):
                            if isinstance(expected, ast.Dict):
                                literals = [(v, isinstance(k, ast.Constant) and k.value in status_keys)
                                            for k, v in zip(expected.keys, expected.values)]
                            else:
                                literals = [(expected, is_status(ref))]
                            for literal, status_field in literals:
                                if isinstance(literal, ast.Constant):
                                    v = literal.value
                                    if status_field and isinstance(v, int) and 100 <= v <= 599:
                                        asserted_statuses.add(v)
                                    elif isinstance(v, str) and len(v) >= 3:
                                        asserted_symbols.add(redact_text(v)[:80])
                                elif isinstance(literal, ast.Name) and literal.id[0].isupper():
                                    asserted_symbols.add(literal.id)
                    if asserted_statuses:
                        fn_props["asserted_statuses"] = sorted(asserted_statuses)
                    if asserted_symbols:
                        fn_props["asserted_symbols"] = sorted(asserted_symbols)[:20]
                else:
                    for sub in stmt.body:
                        if isinstance(sub, ast.If):
                            try:
                                cond_txt = ast.unparse(sub.test)
                                if cond_txt and "guard_condition" not in fn_props:
                                    fn_props["guard_condition"] = redact_text(cond_txt)[:120]
                            except Exception:
                                pass
                    # Follow only an explicit normal return. Avoid literals in exception handlers,
                    # nested functions, temporary dictionaries and ambiguous conditional exits.
                    tail = stmt.body[-1] if stmt.body else None
                    if isinstance(tail, ast.Try) and tail.body and not tail.finalbody:
                        tail = tail.body[-1]
                    if isinstance(tail, ast.Return):
                        val = tail.value
                        if isinstance(val, ast.Dict):
                            pairs = {k.value: v for k, v in zip(val.keys, val.values) if isinstance(k, ast.Constant)}
                            status = next((pairs[k] for k in ("status", "http_status", "status_code") if k in pairs), None)
                            val = None
                            if (isinstance(status, ast.Constant) and isinstance(status.value, int)
                                    and 200 <= status.value < 300):
                                fn_props["success_http_status"] = status.value
                                val = next((pairs[k] for k in ("message", "result", "body") if k in pairs), None)
                        if isinstance(val, ast.Constant) and isinstance(val.value, str) and len(val.value) <= 128:
                            fn_props["success_return_value"] = redact_text(val.value)
                            fn_props["success_line"] = tail.lineno
                        elif isinstance(val, ast.Call):
                            fn_props["success_callee"] = (_dotted_name(val.func) or "").split(".")[-1]
                fn_nid = b.add_node(
                    fn_kind,
                    stmt.name,
                    qname,
                    stmt.lineno,
                    stmt.end_lineno or stmt.lineno,
                    claim=f"Defines {fn_kind} {qname}",
                    properties=fn_props,
                )
                b.add_edge(enclosing_nid, fn_nid, "CONTAINS", stmt.lineno, stmt.lineno, f"Contains {qname}")

                # Check decorators for dynamic or static routes
                for dec in stmt.decorator_list:
                    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                        method = dec.func.attr.lower()
                        if method in {"get", "post", "put", "patch", "delete", "route"} and dec.args:
                            arg0 = dec.args[0]
                            if isinstance(arg0, ast.JoinedStr):
                                expr_src = ast.unparse(arg0) if hasattr(ast, "unparse") else "f-string"
                                b.add_unresolved(
                                    dec.lineno,
                                    qname,
                                    expr_src,
                                    "HANDLES",
                                    "dynamic_route_prefix",
                                )
                            elif isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                                http_m = method.upper() if method != "route" else "GET"
                                route_q = f"http_api:{http_m} {arg0.value}"
                                rnid = b.add_node("route", f"{http_m} {arg0.value}", route_q, dec.lineno, dec.lineno, claim=f"Route {route_q}")
                                b.add_edge(fn_nid, rnid, "HANDLES", dec.lineno, dec.lineno, f"{qname} handles {route_q}")

                # Collect nested functions first so calls inside this function resolve to its own nested helpers
                fn_locals = dict(scope_locals)
                for sub in stmt.body:
                    if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        fn_locals[sub.name] = f"{qname}.{sub.name}"

                # Analyze expressions inside this function body (excluding nested def bodies, visited recursively)
                _analyze_function_body(stmt.body, qname, fn_kind, fn_nid, fn_locals, is_test_fn)

                # Recurse into nested defs
                nested_defs = [s for s in stmt.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
                if nested_defs:
                    visit_block(nested_defs, qname, fn_kind, fn_nid, fn_locals, in_test_class=in_test_class)

    def _analyze_function_body(
        stmts: list[ast.stmt],
        fn_qname: str,
        fn_kind: str,
        fn_nid: str,
        fn_locals: dict[str, str],
        is_test_fn: bool,
    ) -> None:
        # Walk statements without descending into nested FunctionDef/ClassDef
        stack: list[ast.AST] = list(stmts)
        while stack:
            node = stack.pop(0)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue

            # Config dependency: os.getenv("KEY") / os.environ.get("KEY")
            if isinstance(node, ast.Call):
                callee_dotted = _dotted_name(node.func)
                root_id = _root_name(node.func)

                # Dynamic reflection: getattr(obj, attr)()
                if isinstance(node.func, ast.Call) and isinstance(node.func.func, ast.Name) and node.func.func.id == "getattr":
                    expr_str = ast.unparse(node) if hasattr(ast, "unparse") else "getattr(...)"
                    b.add_unresolved(node.lineno, fn_qname, expr_str, "CALLS", "dynamic_getattr_call")
                elif callee_dotted in {"os.getenv", "os.environ.get"} and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    key = node.args[0].value
                    cfg_q = f"config:{key}"
                    cfg_nid = b.add_node("config", key, cfg_q, node.lineno, node.lineno, path="", claim=f"Reads env {key}")
                    b.add_edge(fn_nid, cfg_nid, "DEPENDS_ON_CONFIG", node.lineno, node.lineno, f"{fn_qname} reads {cfg_q}")
                elif callee_dotted and callee_dotted.endswith(".add_route") and len(node.args) >= 3:
                    m_arg, p_arg, h_arg = node.args[0], node.args[1], node.args[2]
                    if isinstance(m_arg, ast.Constant) and isinstance(p_arg, ast.Constant) and isinstance(m_arg.value, str) and isinstance(p_arg.value, str):
                        route_q = f"http_api:{m_arg.value.upper()} {p_arg.value}"
                        rnid = b.add_node("route", f"{m_arg.value.upper()} {p_arg.value}", route_q, node.lineno, node.lineno, claim=f"Registers route {route_q}")
                        h_name = _dotted_name(h_arg)
                        if h_name:
                            h_target = fn_locals.get(h_name) or (import_map[h_name][0] if h_name in import_map else h_name)
                            b.add_pending(h_target, "function", route_q, "route", "HANDLES", node.lineno, node.lineno, f"{h_target} handles {route_q}")
                elif isinstance(node.func, ast.Name):
                    cname = node.func.id
                    if cname == "getattr":
                        expr_str = ast.unparse(node) if hasattr(ast, "unparse") else "getattr(...)"
                        b.add_unresolved(node.lineno, fn_qname, expr_str, "CALLS", "dynamic_getattr")
                    elif cname in fn_locals:
                        target_q = fn_locals[cname]
                        rel = "VERIFIES" if is_test_fn else "CALLS"
                        b.add_pending(fn_qname, fn_kind, target_q, "symbol", rel, node.lineno, node.lineno, f"{fn_qname} calls {target_q}")
                    elif cname in import_map:
                        target_q, is_std = import_map[cname]
                        if not is_std:
                            rel = "VERIFIES" if is_test_fn else "CALLS"
                            b.add_pending(fn_qname, fn_kind, target_q, "symbol", rel, node.lineno, node.lineno, f"{fn_qname} calls {target_q}")
                elif isinstance(node.func, ast.Attribute):
                    # Check receiver origin: NEVER link stdlib receivers (e.g. PurePosixPath(...).as_posix()) to local methods!
                    if root_id and root_id in import_map:
                        target_base, is_std = import_map[root_id]
                        if not is_std:
                            target_q = f"{target_base}.{node.func.attr}"
                            rel = "VERIFIES" if is_test_fn else "CALLS"
                            b.add_pending(fn_qname, fn_kind, target_q, "symbol", rel, node.lineno, node.lineno, f"{fn_qname} calls {target_q}")
                    elif isinstance(node.func.value, ast.Name) and node.func.value.id == "self":
                        # Skip unittest self.assert* calls as targets; their args are walked below
                        if not node.func.attr.startswith("assert"):
                            pass
                    # Check SQL inside execute(...)
                    if node.func.attr == "execute" and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        sql = node.args[0].value
                        for m in _SQL_SELECT_RE.finditer(sql):
                            tbl = f"db.{m.group(1)}"
                            tnid = b.add_node("table", m.group(1), tbl, node.lineno, node.lineno, path="", claim=f"Reads table {tbl}")
                            b.add_edge(fn_nid, tnid, "READS", node.lineno, node.lineno, f"{fn_qname} reads {tbl}")
                        for m in _SQL_WRITE_RE.finditer(sql):
                            tbl = f"db.{m.group(1)}"
                            tnid = b.add_node("table", m.group(1), tbl, node.lineno, node.lineno, path="", claim=f"Writes table {tbl}")
                            b.add_edge(fn_nid, tnid, "WRITES", node.lineno, node.lineno, f"{fn_qname} writes {tbl}")

            elif isinstance(node, ast.Raise) and node.exc is not None:
                exc_name = None
                diag_msg = ""
                if isinstance(node.exc, ast.Call):
                    exc_name = _dotted_name(node.exc.func)
                    if node.exc.args and isinstance(node.exc.args[0], ast.Constant) and isinstance(node.exc.args[0].value, str):
                        diag_msg = node.exc.args[0].value
                elif isinstance(node.exc, ast.Name):
                    exc_name = node.exc.id
                if exc_name:
                    err_q = f"error:{exc_name.split('.')[-1]}"
                    props = {"diagnostic": redact_text(diag_msg)} if diag_msg else {}
                    enid = b.add_node("error", exc_name.split(".")[-1], err_q, node.lineno, node.lineno, path="", claim=f"Raises {err_q}", properties=props)
                    b.add_edge(fn_nid, enid, "RAISES", node.lineno, node.lineno, f"{fn_qname} raises {err_q}")

            elif isinstance(node, ast.ExceptHandler) and node.type is not None:
                exc_name = _dotted_name(node.type)
                if exc_name:
                    err_q = f"error:{exc_name.split('.')[-1]}"
                    http_status = None
                    locale_keys: list[str] = []
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Dict):
                            for k_node, v_node in zip(sub.keys, sub.values):
                                if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                                    kn = k_node.value.lower()
                                    if kn in {"status", "status_code", "http_status"} and isinstance(v_node, ast.Constant) and isinstance(v_node.value, int):
                                        http_status = v_node.value
                                    if kn in {"code", "message_key", "error_key", "key"} and isinstance(v_node, ast.Constant) and isinstance(v_node.value, str) and "." in v_node.value:
                                        if v_node.value not in locale_keys:
                                            locale_keys.append(v_node.value)
                        elif isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Constant) and isinstance(sub.value.value, str):
                            val = sub.value.value
                            if re.match(r"^[a-zA-Z0-9_-]+\.[a-zA-Z0-9_.-]+$", val) and not val.endswith((".json", ".py", ".toml", ".sql")):
                                if val not in locale_keys:
                                    locale_keys.append(val)
                    props = {"http_status": http_status} if http_status is not None else {}
                    enid = b.add_node("error", exc_name.split(".")[-1], err_q, node.lineno, node.lineno, path="", claim=f"Catches {err_q}", properties=props)
                    b.add_edge(fn_nid, enid, "CATCHES", node.lineno, node.lineno, f"{fn_qname} catches {err_q}")
                    for lk in locale_keys:
                        b.add_pending(
                            err_q,
                            "error",
                            f"locale:{lk}",
                            "message",
                            "MAPS_ERROR_TO",
                            node.lineno,
                            node.end_lineno or node.lineno,
                            f"{err_q} maps to message {lk}" + (f" (HTTP {http_status})" if http_status else ""),
                            metadata={"http_status": http_status} if http_status is not None else {},
                        )

            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                # Detect referenced config/settings file paths like "settings/studio.toml"
                val = node.value
                if "/" in val and val.endswith((".toml", ".json", ".yaml", ".yml", ".sql")):
                    b.add_pending(fn_qname, fn_kind, val, "file", "DEPENDS_ON_CONFIG", getattr(node, "lineno", 1), getattr(node, "lineno", 1), f"References config file {val}")

            for child in ast.iter_child_nodes(node):
                stack.append(child)

    visit_block(tree.body, mod_name, "file", file_nid, local_defs)
    return b.build(status="parsed_ok")
