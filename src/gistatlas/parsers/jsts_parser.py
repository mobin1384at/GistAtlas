"""Comment-safe JS/TS parser with tsconfig path aliases, re-exports, HTTP method detection, and React hooks."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from gistatlas.graph.model import FileParseResult
from gistatlas.inventory import is_test_path
from gistatlas.parsers.base import ParseBuilder


def _strip_js_comments_preserve_lines(text: str) -> str:
    """Replace // and /* */ comments with spaces while preserving strings and exact line numbers."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str: str | None = None
    while i < n:
        ch = text[i]
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _line_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _load_tsconfig_paths(repo_root: Path | None) -> tuple[str, dict[str, list[str]]]:
    if repo_root is None:
        return ".", {}
    ts_path = repo_root / "tsconfig.json"
    if not ts_path.is_file():
        return ".", {}
    try:
        data = json.loads(ts_path.read_text(encoding="utf-8"))
        co = data.get("compilerOptions", {})
        base_url = str(co.get("baseUrl", "."))
        paths = co.get("paths", {})
        if isinstance(paths, dict):
            return base_url, {str(k): [str(x) for x in v] for k, v in paths.items() if isinstance(v, list)}
    except (OSError, ValueError):
        pass
    return ".", {}


def _resolve_import_path(current_path: str, spec: str, base_url: str, ts_paths: dict[str, list[str]], repo_root: Path | None) -> str | None:
    """Resolve relative or tsconfig-aliased import specifier to a repo-relative POSIX path."""
    candidates: list[Path] = []
    cur_dir = Path(current_path).parent

    if spec.startswith("."):
        raw = Path(os_normpath((cur_dir / spec).as_posix()))
        candidates.append(raw)
    else:
        matched_alias = False
        for pattern, targets in ts_paths.items():
            if pattern.endswith("/*") and spec.startswith(pattern[:-1]):
                suffix = spec[len(pattern) - 1:]
                for tgt in targets:
                    if tgt.endswith("/*"):
                        rel = Path(base_url) / (tgt[:-1] + suffix)
                        candidates.append(Path(os_normpath(rel.as_posix())))
                        matched_alias = True
            elif pattern == spec:
                for tgt in targets:
                    rel = Path(base_url) / tgt
                    candidates.append(Path(os_normpath(rel.as_posix())))
                    matched_alias = True
        if not matched_alias:
            return None  # external npm package

    exts = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
    for cand in candidates:
        for ext in exts:
            p = Path(f"{cand.as_posix()}{ext}") if ext else cand
            if repo_root is not None and (repo_root / p).is_file():
                return p.as_posix()
        for ext in (".ts", ".tsx", ".js", ".jsx"):
            p = cand / f"index{ext}"
            if repo_root is not None and (repo_root / p).is_file():
                return p.as_posix()
    # Fallback without filesystem check
    if candidates:
        c = candidates[0].as_posix()
        return c
    return None


def os_normpath(p: str) -> str:
    parts: list[str] = []
    for seg in p.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def _module_prefix(rel_path: str) -> str:
    p = Path(rel_path)
    return p.with_suffix("").as_posix()


_IMPORT_RE = re.compile(
    r"""\b(import|export)\s+(?:\{([^}]+)\}|([A-Za-z_$][A-Za-z0-9_$]*))\s+from\s+["']([^"']+)["']""",
    re.MULTILINE,
)
_CLASS_RE = re.compile(
    r"""\b(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s+extends\s+([A-Za-z_$][A-Za-z0-9_$.]*))?\s*\{""",
)
_FUNC_RE = re.compile(
    r"""\b(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(""",
)
_ARROW_RE = re.compile(
    r"""\b(?:export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>""",
)
_METHOD_RE = re.compile(
    r"""^\s+(?:public\s+|private\s+|protected\s+|async\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)(?:\s*:\s*[^{]+)?\s*\{""",
    re.MULTILINE,
)
_FETCH_RE = re.compile(r"""\bfetch\s*\(\s*([^,)]+)(?:\s*,\s*(\{[^)]*\}))?""", re.DOTALL)
_DYN_IMPORT_RE = re.compile(r"""\bimport\s*\(\s*([^"'`][^)]*)\)""")
_CONST_OBJ_RE = re.compile(r"""\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\{([^}]+)\}""")
_USESTATE_RE = re.compile(r"""\bconst\s*\[\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*,\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\]\s*=\s*useState\b""")
_JSX_ONCLICK_RE = re.compile(r"""onClick\s*=\s*\{\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\}""")


def _find_brace_end(text: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def parse_jsts(path: str, text: str, sha256: str, repo_root: Path | None = None) -> FileParseResult:
    lang = "typescript" if Path(path).suffix.lower() in {".ts", ".tsx"} else "javascript"
    b = ParseBuilder(path, lang, sha256, text)
    file_is_test = is_test_path(path)
    mod_prefix = _module_prefix(path)
    base_url, ts_paths = _load_tsconfig_paths(repo_root)

    file_nid = b.add_node(
        "file",
        Path(path).name,
        path,
        1,
        max(1, len(b.lines)),
        claim=f"{lang} module {path}",
        properties={"module": mod_prefix, "is_test": file_is_test},
    )

    clean = _strip_js_comments_preserve_lines(text)

    # Constant object literals (e.g. export const endpointSpec = {reserve: "/api/v2/holds"})
    for m in _CONST_OBJ_RE.finditer(clean):
        obj_name = m.group(1)
        body = m.group(2)
        for kv in re.finditer(r"""([A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*["']([^"']+)["']""", body):
            b.constants[f"{obj_name}.{kv.group(1)}"] = kv.group(2)

    # Imports and Re-exports
    imported_symbols: dict[str, str] = {}  # local_alias -> target_qualified_symbol
    imported_files: dict[str, str] = {}  # local_alias -> target_file_path
    for m in _IMPORT_RE.finditer(clean):
        kw = m.group(1)
        named_block = m.group(2)
        default_name = m.group(3)
        spec = m.group(4)
        line = _line_at(clean, m.start())
        resolved = _resolve_import_path(path, spec, base_url, ts_paths, repo_root)
        if not resolved:
            continue
        target_mod = _module_prefix(resolved)
        b.add_pending(path, "file", resolved, "file", "IMPORTS", line, line, f"{kw} from {resolved}")
        if default_name:
            imported_symbols[default_name] = f"{target_mod}.{default_name}"
            imported_files[default_name] = resolved
            b.imports[default_name] = f"{target_mod}.{default_name}"
        if named_block:
            for part in named_block.split(","):
                part = part.strip()
                if not part:
                    continue
                if " as " in part:
                    orig, alias = [s.strip() for s in part.split(" as ", 1)]
                else:
                    orig = alias = part
                imported_symbols[alias] = f"{target_mod}.{orig}"
                imported_files[alias] = resolved
                b.imports[alias] = f"{target_mod}.{orig}"

    # Dynamic imports: import(name)
    for m in _DYN_IMPORT_RE.finditer(clean):
        line = _line_at(clean, m.start())
        b.add_unresolved(line, path, f"import({m.group(1).strip()})", "IMPORTS", "dynamic_es_import")

    # Track spans of functions/methods to assign calls & fetch to the right enclosing symbol
    scopes: list[tuple[int, int, str, str, str]] = []  # (start_idx, end_idx, qname, kind, nid)

    # Classes and their methods
    for m in _CLASS_RE.finditer(clean):
        cls_name = m.group(1)
        base_name = m.group(2)
        qname = f"{mod_prefix}.{cls_name}"
        start_line = _line_at(clean, m.start())
        end_idx = _find_brace_end(clean, m.end() - 1)
        end_line = _line_at(clean, end_idx)
        cls_nid = b.add_node("class", cls_name, qname, start_line, end_line, claim=f"Defines class {qname}")
        b.add_edge(file_nid, cls_nid, "CONTAINS", start_line, start_line, f"Contains {qname}")
        if base_name:
            target = imported_symbols.get(base_name, f"{mod_prefix}.{base_name}")
            b.add_pending(qname, "class", target, "class", "EXTENDS", start_line, start_line, f"{qname} extends {target}")

        cls_body = clean[m.end():end_idx]
        for mm in _METHOD_RE.finditer(cls_body):
            mname = mm.group(1)
            if mname in {"if", "for", "while", "switch", "catch", "constructor", "return"}:
                continue
            m_start = m.end() + mm.start()
            m_brace = m.end() + mm.end() - 1
            m_end = _find_brace_end(clean, m_brace)
            mqname = f"{qname}.{mname}"
            ml1 = _line_at(clean, m_start)
            ml2 = _line_at(clean, m_end)
            mnid = b.add_node("method", mname, mqname, ml1, ml2, claim=f"Defines method {mqname}")
            b.add_edge(cls_nid, mnid, "CONTAINS", ml1, ml1, f"Contains {mqname}")
            scopes.append((m_start, m_end, mqname, "method", mnid))

    # Top-level functions
    for m in _FUNC_RE.finditer(clean):
        fname = m.group(1)
        # Skip if inside a class body already
        if any(s[0] <= m.start() <= s[1] for s in scopes):
            continue
        brace = clean.find("{", m.end())
        if brace == -1:
            continue
        end_idx = _find_brace_end(clean, brace)
        qname = f"{mod_prefix}.{fname}"
        l1 = _line_at(clean, m.start())
        l2 = _line_at(clean, end_idx)
        fn_nid = b.add_node("function", fname, qname, l1, l2, claim=f"Defines function {qname}")
        b.add_edge(file_nid, fn_nid, "CONTAINS", l1, l1, f"Contains {qname}")
        scopes.append((m.start(), end_idx, qname, "function", fn_nid))

    # Arrow functions
    for m in _ARROW_RE.finditer(clean):
        fname = m.group(1)
        if any(s[0] <= m.start() <= s[1] for s in scopes):
            continue
        qname = f"{mod_prefix}.{fname}"
        l1 = _line_at(clean, m.start())
        end_idx = clean.find("\n", m.end())
        if end_idx == -1:
            end_idx = len(clean)
        fn_nid = b.add_node("function", fname, qname, l1, l1, claim=f"Defines arrow function {qname}")
        b.add_edge(file_nid, fn_nid, "CONTAINS", l1, l1, f"Contains {qname}")
        scopes.append((m.start(), end_idx, qname, "function", fn_nid))

    def enclosing_for(pos: int) -> tuple[str, str, str]:
        best = None
        for s0, s1, qn, kd, nid in scopes:
            if s0 <= pos <= s1:
                if best is None or (s1 - s0) < (best[1] - best[0]):
                    best = (s0, s1, qn, kd, nid)
        if best:
            return best[2], best[3], best[4]
        return path, "file", file_nid

    # React state & UI actions
    for m in _USESTATE_RE.finditer(clean):
        st_name = m.group(1)
        line = _line_at(clean, m.start())
        b.add_node("state", st_name, f"state:{mod_prefix}.{st_name}", line, line, claim=f"React state {st_name}")
    for m in _JSX_ONCLICK_RE.finditer(clean):
        handler = m.group(1)
        line = _line_at(clean, m.start())
        b.add_node("ui_action", f"onClick:{handler}", f"ui:{mod_prefix}.onClick:{handler}", line, line, claim=f"UI click action {handler}")

    # HTTP fetch(...) invocations
    for m in _FETCH_RE.finditer(clean):
        url_expr = m.group(1).strip()
        opts_expr = m.group(2) or ""
        line = _line_at(clean, m.start())
        src_q, src_k, _ = enclosing_for(m.start())
        method = "GET"
        mm = re.search(r"""method\s*:\s*["']([A-Za-z]+)["']""", opts_expr)
        if mm:
            method = mm.group(1).upper()
        url_lit = None
        sm = re.match(r"""^["']([^"']+)["']$""", url_expr)
        if sm:
            url_lit = sm.group(1)
        elif url_expr in b.constants:
            url_lit = b.constants[url_expr]
        if url_lit:
            route_hint = f"http_api:{method} {url_lit}"
            b.add_pending(src_q, src_k, route_hint, "route", "INVOKES", line, line, f"{src_q} invokes {route_hint}")
        else:
            # May be imported constant like endpointSpec.reserve -> let Pass 2 resolve via constants map
            b.add_pending(
                src_q,
                src_k,
                url_expr,
                "route_const",
                "INVOKES",
                line,
                line,
                f"{src_q} invokes {method} {url_expr}",
                metadata={"http_method": method, "const_expr": url_expr},
            )

    # Calls to imported symbols
    if imported_symbols:
        for alias, target_q in imported_symbols.items():
            pat = re.compile(rf"""(?<![.\w$]){re.escape(alias)}\s*\(""")
            for m in pat.finditer(clean):
                # Skip the import statement itself
                line_start = clean.rfind("\n", 0, m.start()) + 1
                line_txt = clean[line_start:clean.find("\n", m.start()) if clean.find("\n", m.start()) != -1 else len(clean)]
                if re.match(r"^\s*(?:import|export)\b", line_txt):
                    continue
                line = _line_at(clean, m.start())
                src_q, src_k, _ = enclosing_for(m.start())
                rel = "VERIFIES" if file_is_test else "CALLS"
                b.add_pending(src_q, src_k, target_q, "symbol", rel, line, line, f"{src_q} calls {target_q}")

    return b.build(status="parsed_ok")
