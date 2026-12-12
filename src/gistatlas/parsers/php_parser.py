"""Comment-safe PHP / Laravel / LaraGram parser with scoped catch->locale, grouped routes, and i18n extraction."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse

from gistatlas.graph.model import FileParseResult
from gistatlas.inventory import is_test_path
from gistatlas.parsers.base import ParseBuilder


def _strip_php_comments_preserve_lines(text: str) -> str:
    """Replace //, #, and /* */ comments with spaces while preserving strings and exact line numbers."""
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
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if (ch == "/" and i + 1 < n and text[i + 1] == "/") or (ch == "#" and not (i + 1 < n and text[i + 1] == "[")):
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


def _find_paren_end(text: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def _normalize_url_path(prefix: str, route_path: str) -> str:
    parts = [p.strip("/") for p in (prefix, route_path) if p and p.strip("/")]
    return "/" + "/".join(parts)


def _extract_string_list(expr: str) -> list[str]:
    return re.findall(r"""['"]([^'"]+)['"]""", expr)


_NS_RE = re.compile(r"""\bnamespace\s+([A-Za-z_\\][A-Za-z0-9_\\]*)\s*;""")
_USE_RE = re.compile(r"""\buse\s+([A-Za-z_\\][A-Za-z0-9_\\]*)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?\s*;""")
_TYPE_RE = re.compile(
    r"""\b(interface|class)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+extends\s+([A-Za-z_\\][A-Za-z0-9_\\]*))?(?:\s+implements\s+([A-Za-z0-9_\\,\s]+))?\s*\{""",
)
_METHOD_RE = re.compile(
    r"""\b(?:public|protected|private)\s+(?:static\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)(?:\s*:\s*[^{]+)?\s*\{""",
)
_TABLE_PROP_RE = re.compile(r"""protected\s+\$table\s*=\s*['"]([^'"]+)['"]\s*;""")

_ROUTE_GROUP_RE = re.compile(
    r"""Route::((?:(?:prefix|middleware)\s*\([^)]*\)\s*->\s*)+)group\s*\(\s*function\s*\(\s*\)\s*\{""",
    re.DOTALL,
)
_ROUTE_CALL_RE = re.compile(
    r"""Route::(get|post|put|patch|delete|any)\s*\(\s*['"]([^'"]+)['"]\s*,\s*\[\s*([A-Za-z_\\][A-Za-z0-9_\\]*)::class\s*,\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]\s*\)((?:\s*->\s*middleware\s*\([^)]*\))*)""",
    re.DOTALL,
)
_BOT_CMD_RE = re.compile(
    r"""\$bot->onCommand\s*\(\s*['"]([^'"]+)['"]\s*,\s*\[\s*([A-Za-z_\\][A-Za-z0-9_\\]*)::class\s*,\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]\s*\)""",
    re.DOTALL,
)
_BIND_RE = re.compile(
    r"""\$app->(?:singleton|bind)\s*\(\s*([A-Za-z_\\][A-Za-z0-9_\\]*)::class\s*,\s*([A-Za-z_\\][A-Za-z0-9_\\]*)::class\s*\)""",
)
_EVENT_LISTEN_RE = re.compile(
    r"""Event::listen\s*\(\s*([A-Za-z_\\][A-Za-z0-9_\\]*)::class\s*,\s*([A-Za-z_\\][A-Za-z0-9_\\]*)::class\s*\)""",
)
_SCHEDULE_RE = re.compile(r"""Schedule::job\s*\(\s*new\s+([A-Za-z_\\][A-Za-z0-9_\\]*)\s*\(""")
_EMIT_RE = re.compile(r"""\bevent\s*\(\s*new\s+([A-Za-z_\\][A-Za-z0-9_\\]*)\s*\(""")
_DISPATCH_RE = re.compile(r"""\b([A-Za-z_\\][A-Za-z0-9_\\]*)::dispatch\s*\(""")
_DB_TABLE_RE = re.compile(r"""DB::table\s*\(\s*['"]([^'"]+)['"]\s*\)([^;\n]*)""")
_SCHEMA_CREATE_RE = re.compile(r"""Schema::create\s*\(\s*['"]([^'"]+)['"]\s*,\s*function\s*\([^)]*\)\s*\{""", re.DOTALL)
_SCHEMA_FK_RE = re.compile(r"""->foreign\s*\([^)]*\)\s*->references\s*\([^)]*\)\s*->on\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_CONFIG_RE = re.compile(r"""\bconfig\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_HTTP_EXT_RE = re.compile(r"""Http::(?:get|post|put|patch|delete|request)\s*\(\s*['"](https?://[^'"]+)['"]""")
_THROW_RE = re.compile(r"""\bthrow\s+new\s+([A-Za-z_\\][A-Za-z0-9_\\]*)\s*\(""")
_CATCH_RE = re.compile(r"""\bcatch\s*\(\s*([A-Za-z_\\][A-Za-z0-9_\\]*)\s+\$[A-Za-z_][A-Za-z0-9_]*\s*\)\s*\{""")
_LOCALE_CALL_RE = re.compile(r"""\b(?:__|trans)\s*\(\s*['"]([^'"]+)['"]\s*\)""")
_VAR_METHOD_RE = re.compile(r"""(\$[A-Za-z_][A-Za-z0-9_]*->\$[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\))""")


def parse_php(path: str, text: str, sha256: str) -> FileParseResult:
    b = ParseBuilder(path, "php", sha256, text)
    file_is_test = is_test_path(path)
    file_nid = b.add_node(
        "file",
        Path(path).name,
        path,
        1,
        max(1, len(b.lines)),
        claim=f"PHP file {path}",
        properties={"is_test": file_is_test},
    )

    clean = _strip_php_comments_preserve_lines(text)

    # Check if this is a Laravel lang/<locale>/<domain>.php file
    lang_match = re.search(r"""(?:^|/)lang/([A-Za-z0-9_-]+)/([A-Za-z0-9_-]+)\.php$""", path)
    if lang_match:
        locale = lang_match.group(1)
        domain = lang_match.group(2)
        for m in re.finditer(r"""['"]([^'"]+)['"]\s*=>\s*['"]([^'"]*)['"]""", clean):
            key = m.group(1)
            val = m.group(2)
            full_key = f"{domain}.{key}"
            line = _line_at(clean, m.start())
            b.add_node(
                "message",
                full_key,
                f"locale:{full_key}",
                line,
                line,
                path=path,
                locale=locale,
                claim=f"Locale {locale} message {full_key}",
                properties={
                    "locale": locale,
                    "text": val,
                    "translations": {locale: val},
                    "per_locale": {
                        locale: {"text": val, "path": path, "start_line": line, "end_line": line}
                    },
                },
            )
        return b.build(status="parsed_ok")

    ns_m = _NS_RE.search(clean)
    namespace = ns_m.group(1).strip("\\") if ns_m else ""

    uses: dict[str, str] = {}
    for um in _USE_RE.finditer(clean):
        fqn = um.group(1).strip("\\")
        alias = um.group(2) or fqn.split("\\")[-1]
        uses[alias] = fqn
        b.imports[alias] = fqn

    def resolve_class(name: str) -> str:
        raw = name.strip()
        if raw.startswith("\\"):
            return raw.lstrip("\\")
        if raw in uses:
            return uses[raw]
        if "\\" in raw:
            first, rest = raw.split("\\", 1)
            if first in uses:
                return f"{uses[first]}\\{rest}"
            return raw
        return f"{namespace}\\{raw}" if namespace else raw

    # Classes, interfaces, models, methods
    method_spans: list[tuple[int, int, str, str, str]] = []  # (start_idx, end_idx, qname, kind, nid)

    for tm in _TYPE_RE.finditer(clean):
        t_kw = tm.group(1)
        t_name = tm.group(2)
        t_ext = tm.group(3)
        t_impl = tm.group(4)
        qname = f"{namespace}\\{t_name}" if namespace else t_name
        start_line = _line_at(clean, tm.start())
        end_idx = _find_brace_end(clean, tm.end() - 1)
        end_line = _line_at(clean, end_idx)
        body = clean[tm.end():end_idx]

        if t_kw == "interface":
            kind = "contract"
        elif t_ext and t_ext.split("\\")[-1] == "Model":
            kind = "model"
        elif t_name.endswith("Controller"):
            kind = "controller"
        else:
            kind = "class"

        cls_nid = b.add_node(kind, t_name, qname, start_line, end_line, claim=f"Defines PHP {kind} {qname}")
        b.add_edge(file_nid, cls_nid, "CONTAINS", start_line, start_line, f"Contains {qname}")

        if t_ext and t_ext.split("\\")[-1] != "Model":
            base_q = resolve_class(t_ext)
            b.add_pending(qname, kind, base_q, "class", "EXTENDS", start_line, start_line, f"{qname} extends {base_q}")

        if t_impl:
            for iface in t_impl.split(","):
                iface = iface.strip()
                if iface:
                    iface_q = resolve_class(iface)
                    b.add_pending(qname, kind, iface_q, "contract", "IMPLEMENTS", start_line, start_line, f"{qname} implements {iface_q}")

        # Eloquent explicit $table
        tbl_m = _TABLE_PROP_RE.search(body)
        if tbl_m:
            tbl_name = tbl_m.group(1)
            tbl_line = _line_at(clean, tm.end() + tbl_m.start())
            tbl_q = f"db.{tbl_name}"
            tnid = b.add_node("table", tbl_name, tbl_q, tbl_line, tbl_line, path="", claim=f"Model table {tbl_q}")
            b.add_edge(cls_nid, tnid, "READS", tbl_line, tbl_line, f"{qname} maps to {tbl_q}")

        # Methods inside this type
        for mm in _METHOD_RE.finditer(body):
            mname = mm.group(1)
            m_start = tm.end() + mm.start()
            m_brace = tm.end() + mm.end() - 1
            m_end = _find_brace_end(clean, m_brace)
            mqname = f"{qname}::{mname}"
            ml1 = _line_at(clean, m_start)
            ml2 = _line_at(clean, m_end)
            mnid = b.add_node("method", mname, mqname, ml1, ml2, claim=f"Defines method {mqname}")
            b.add_edge(cls_nid, mnid, "CONTAINS", ml1, ml1, f"Contains {mqname}")
            method_spans.append((m_start, m_end, mqname, "method", mnid))

    def enclosing_method(pos: int) -> tuple[str, str, str]:
        for s0, s1, qn, kd, nid in method_spans:
            if s0 <= pos <= s1:
                return qn, kd, nid
        return path, "file", file_nid

    # Route groups (prefix + middleware)
    group_spans: list[tuple[int, int, str, list[str]]] = []
    for gm in _ROUTE_GROUP_RE.finditer(clean):
        chain = gm.group(1)
        g_open = gm.end() - 1
        g_close = _find_brace_end(clean, g_open)
        prefix = ""
        pm = re.search(r"""prefix\s*\(\s*['"]([^'"]+)['"]\s*\)""", chain)
        if pm:
            prefix = pm.group(1)
        mws: list[str] = []
        for mwm in re.finditer(r"""middleware\s*\(([^)]*)\)""", chain):
            mws.extend(_extract_string_list(mwm.group(1)))
        group_spans.append((gm.start(), g_close, prefix, mws))

    # Routes (standalone or inside groups)
    for rm in _ROUTE_CALL_RE.finditer(clean):
        http_method = rm.group(1).upper()
        raw_path = rm.group(2)
        handler_cls = resolve_class(rm.group(3))
        handler_method = rm.group(4)
        tail_mw = rm.group(5) or ""

        prefix = ""
        perms: list[str] = []
        line_start = _line_at(clean, rm.start())
        line_end = _line_at(clean, rm.end())
        for g0, g1, g_pref, g_mws in group_spans:
            if g0 <= rm.start() <= g1:
                prefix = _normalize_url_path(prefix, g_pref)
                perms.extend(g_mws)
                line_start = min(line_start, _line_at(clean, g0))
        if tail_mw:
            perms.extend(_extract_string_list(tail_mw))

        full_path = _normalize_url_path(prefix, raw_path)
        route_q = f"http_api:{http_method} {full_path}"
        rnid = b.add_node("route", f"{http_method} {full_path}", route_q, line_start, line_end, claim=f"HTTP route {route_q}")
        handler_q = f"{handler_cls}::{handler_method}"
        b.add_pending(handler_q, "method", route_q, "route", "HANDLES", _line_at(clean, rm.start()), line_end, f"{handler_q} handles {route_q}")

        for perm in dict.fromkeys(perms):
            perm_q = f"perm:{perm}"
            pnid = b.add_node("permission", perm, perm_q, line_start, line_end, path="", claim=f"Permission {perm_q}")
            b.add_edge(rnid, pnid, "REQUIRES_PERMISSION", line_start, line_end, f"{route_q} requires {perm_q}")

    # Bot commands
    for bm in _BOT_CMD_RE.finditer(clean):
        cmd_path = bm.group(1)
        handler_cls = resolve_class(bm.group(2))
        handler_method = bm.group(3)
        line = _line_at(clean, bm.start())
        bot_q = f"bot:ONCOMMAND {cmd_path}"
        b.add_node("route", f"ONCOMMAND {cmd_path}", bot_q, line, line, claim=f"Bot command {bot_q}")
        b.add_pending(f"{handler_cls}::{handler_method}", "method", bot_q, "route", "HANDLES", line, line, f"{handler_cls}::{handler_method} handles {bot_q}")

    # Container bindings ($app->singleton / bind)
    for bm in _BIND_RE.finditer(clean):
        iface = resolve_class(bm.group(1))
        impl = resolve_class(bm.group(2))
        line = _line_at(clean, bm.start())
        b.add_pending(iface, "contract", impl, "class", "BINDS", line, line, f"Binds {iface} -> {impl}")

    # Event::listen
    for em in _EVENT_LISTEN_RE.finditer(clean):
        evt = resolve_class(em.group(1))
        listener = resolve_class(em.group(2))
        line = _line_at(clean, em.start())
        b.add_pending(listener, "class", evt, "class", "SUBSCRIBES_TO", line, line, f"{listener} subscribes to {evt}")

    # Schedule::job
    for sm in _SCHEDULE_RE.finditer(clean):
        job_cls = resolve_class(sm.group(1))
        line = _line_at(clean, sm.start())
        b.add_node("schedule", job_cls.split("\\")[-1], f"schedule:{job_cls}", line, line, claim=f"Schedules {job_cls}")

    # event(new X())
    for em in _EMIT_RE.finditer(clean):
        evt = resolve_class(em.group(1))
        line = _line_at(clean, em.start())
        src_q, src_k, _ = enclosing_method(em.start())
        b.add_pending(src_q, src_k, evt, "class", "EMITS", line, line, f"{src_q} emits {evt}")

    # Job::dispatch()
    for dm in _DISPATCH_RE.finditer(clean):
        job = resolve_class(dm.group(1))
        line = _line_at(clean, dm.start())
        src_q, src_k, _ = enclosing_method(dm.start())
        b.add_pending(src_q, src_k, job, "class", "DISPATCHES", line, line, f"{src_q} dispatches {job}")

    # DB::table(...)
    for dbm in _DB_TABLE_RE.finditer(clean):
        tbl = dbm.group(1)
        chain = dbm.group(2)
        line = _line_at(clean, dbm.start())
        src_q, _, src_nid = enclosing_method(dbm.start())
        tbl_q = f"db.{tbl}"
        tnid = b.add_node("table", tbl, tbl_q, line, line, path="", claim=f"Database table {tbl_q}")
        if re.search(r"""->(?:insert|update|delete|upsert|truncate)\s*\(""", chain):
            b.add_edge(src_nid, tnid, "WRITES", line, line, f"{src_q} writes {tbl_q}")
        else:
            b.add_edge(src_nid, tnid, "READS", line, line, f"{src_q} reads {tbl_q}")

    # Schema::create migrations
    for sm in _SCHEMA_CREATE_RE.finditer(clean):
        tbl = sm.group(1)
        s_open = sm.end() - 1
        s_close = _find_brace_end(clean, s_open)
        s_line = _line_at(clean, sm.start())
        tbl_q = f"db.{tbl}"
        tnid = b.add_node("table", tbl, tbl_q, s_line, _line_at(clean, s_close), path="", claim=f"Creates table {tbl_q}")
        block = clean[s_open:s_close]
        for fk in _SCHEMA_FK_RE.finditer(block):
            ref_tbl = fk.group(1)
            fk_line = _line_at(clean, s_open + fk.start())
            ref_q = f"db.{ref_tbl}"
            ref_nid = b.add_node("table", ref_tbl, ref_q, fk_line, fk_line, path="", claim=f"Referenced table {ref_q}")
            b.add_edge(tnid, ref_nid, "FOREIGN_KEY_TO", fk_line, fk_line, f"{tbl_q} references {ref_q}")

    # config('...')
    for cm in _CONFIG_RE.finditer(clean):
        key = cm.group(1)
        line = _line_at(clean, cm.start())
        src_q, _, src_nid = enclosing_method(cm.start())
        cfg_q = f"config:{key}"
        cnid = b.add_node("config", key, cfg_q, line, line, path="", claim=f"Config {cfg_q}")
        b.add_edge(src_nid, cnid, "DEPENDS_ON_CONFIG", line, line, f"{src_q} reads {cfg_q}")

    # Http::get('https://...')
    for hm in _HTTP_EXT_RE.finditer(clean):
        url = hm.group(1)
        host = urlparse(url).netloc or url
        line = _line_at(clean, hm.start())
        src_q, _, src_nid = enclosing_method(hm.start())
        ext_q = f"ext:{host}"
        enid = b.add_node("external_service", host, ext_q, line, line, path="", claim=f"External host {host}")
        b.add_edge(src_nid, enid, "CROSSES_BOUNDARY", line, line, f"{src_q} calls {ext_q}")

    # throw new Exception(...)
    for thm in _THROW_RE.finditer(clean):
        exc = thm.group(1).split("\\")[-1]
        line = _line_at(clean, thm.start())
        src_q, _, src_nid = enclosing_method(thm.start())
        err_q = f"error:{exc}"
        enid = b.add_node("error", exc, err_q, line, line, path="", claim=f"Raises {err_q}")
        b.add_edge(src_nid, enid, "RAISES", line, line, f"{src_q} raises {err_q}")

    # Per-branch catch (Exception $e) { ... __('key') ... }
    for cm in _CATCH_RE.finditer(clean):
        exc = cm.group(1).split("\\")[-1]
        c_line = _line_at(clean, cm.start())
        c_open = cm.end() - 1
        c_close = _find_brace_end(clean, c_open)
        src_q, _, src_nid = enclosing_method(cm.start())
        err_q = f"error:{exc}"
        enid = b.add_node("error", exc, err_q, c_line, c_line, path="", claim=f"Catches {err_q}")
        b.add_edge(src_nid, enid, "CATCHES", c_line, c_line, f"{src_q} catches {err_q}")

        # Only map locale keys INSIDE this specific catch block to THIS exception!
        c_body = clean[c_open:c_close]
        for lm in _LOCALE_CALL_RE.finditer(c_body):
            lkey = lm.group(1)
            l_line = _line_at(clean, c_open + lm.start())
            b.add_pending(err_q, "error", f"locale:{lkey}", "message", "MAPS_ERROR_TO", l_line, l_line, f"{err_q} maps to locale:{lkey}")

    # Dynamic variable method calls: $handler->$method()
    for vm in _VAR_METHOD_RE.finditer(clean):
        line = _line_at(clean, vm.start())
        src_q, _, _ = enclosing_method(vm.start())
        b.add_unresolved(line, src_q, vm.group(1), "CALLS", "dynamic_php_method")

    return b.build(status="parsed_ok")
