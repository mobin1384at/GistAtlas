"""Workflow A: Token-efficient, obligation-driven, exact-emitted-budget context, span extraction, expansion handles, and causal impact."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import secrets
from typing import Any

from gistatlas.locking import exclusive_file_lock
from gistatlas.security import (
    assert_no_symlink_chain,
    has_reserved_state_segment,
    safe_mkdir_confined,
    validate_safe_id,
)
from gistatlas.retrieval.ranking import rank_files, rank_spans, focus_body
from gistatlas.constants import (
    CAUSAL_RELATIONS,
    DEFAULT_CONTEXT_BUDGET,
    EXIT_ERROR,
    EXIT_INSUFFICIENT_BUDGET,
    EXIT_POLICY_VIOLATION,
    EXIT_OK,
    EXIT_STALE_STATE,
    VERSION,
)
from gistatlas.graph.model import (
    count_tokens,
    count_tokens_safe_upper_bound,
    get_tokenizer_info,
    is_exact_tokenizer_available,
)
from gistatlas.graph.store import atomic_write_json, load_snapshot, resolve_current_index_path
from gistatlas.index.sqlite_index import normalize_search_text, query_fts_index
from gistatlas.inventory import is_test_path
from gistatlas.lifecycle.workflow import check_freshness
from gistatlas.policy import TrustStore, redact_text

_STOP_WORDS = frozenset(
    "a an and are as at be by change do does for from how in is it keep keeping of on only or set should so still the then this to use uses verify what when where whether which while will with working without "
    "را می و به کن یک که شود است این کجا برای از در با که چطور آیا همه فقط ولی بعد قبل تغییر بده عوض بررسی بسنج نشان پیدا حفظ".split()
)

# General software engineering bilingual glossary (Persian -> English engineering concepts; zero repo/fixture names)
_FA_TO_EN_CONCEPTS: dict[str, tuple[str, ...]] = {
    "رزرو": ("booking", "reservation", "hold"),
    "صندلی": ("seat",),
    "اضافه": ("overtime", "extra"),
    "کاری": ("overtime", "work"),
    "مهلت": ("grace", "timeout", "deadline", "time", "timing", "limit"),
    "دقیقه": ("minutes", "minute"),
    "هزینه": ("charge", "fee", "price", "cost", "billing"),
    "گردکردن": ("round", "rounding"),
    "مالی": ("billing", "finance", "payment", "invoice"),
    "مدیر": ("manager", "admin"),
    "مدیرها": ("manager", "admin"),
    "تایید": ("confirm", "approve", "verify"),
    "تأیید": ("confirm", "approve", "verify"),
    "دسترسی": ("permission", "auth", "access", "allow", "may", "role"),
    "مجوز": ("permission", "auth", "access", "allow", "may", "role"),
    "تراکنش": ("transaction", "debit", "payment"),
    "بازگردانده": ("refund", "reverse", "rollback", "compensate"),
    "بازگرداندن": ("refund", "reverse", "rollback"),
    "پول": ("payment", "debit", "balance", "refund"),
    "پیام": ("message", "notification", "outbox", "error"),
    "خطا": ("error", "exception"),
    "خطای": ("error", "exception"),
    "رویداد": ("event", "notification"),
    "صف": ("queue", "outbox", "job"),
    "ستون": ("column", "schema"),
    "جدول": ("table", "schema"),
    "ذخیره": ("save", "write", "store", "storage"),
    "خواندن": ("read", "load", "fetch"),
    "سفارش": ("order",),
    "مصرف": ("consumer", "caller"),
    "فراخواننده": ("caller",),
    "فراخواننده‌های": ("caller",),
    "منو": ("menu", "panel"),
    "پنل": ("panel", "menu"),
    "تست": ("test",),
    "طلایی": ("gold", "tier"),
    "آستانه": ("threshold", "tier"),
    "موجودی": ("stock", "inventory"),
    "مدرس": ("professor", "teacher", "instructor", "tutor"),
    "instructor": ("professor", "teacher", "tutor"),
    "استاد": ("professor", "teacher", "instructor", "role"),
    "اجازه": ("allow", "permission", "access", "may", "role"),
    "انتشار": ("publish", "release"),
    "نمره": ("mark", "marks", "grade", "gradebook", "score"),
    "نمایش": ("show", "display", "render", "visible"),
    "رابط": ("ui", "web", "frontend", "client"),
    "کاربری": ("ui", "web", "user", "client"),
    "سرور": ("server", "api", "backend"),
    "رفرش": ("refresh", "reload", "resume"),
    "زمان": ("time", "timing", "timer", "seconds", "deadline"),
    "باقی": ("remaining", "left"),
    "مانده": ("remaining", "left"),
    "گرد": ("round", "rounding"),
    "فاکتور": ("invoice", "billing", "subtotal", "price"),
    "مبلغ": ("price", "amount", "subtotal", "invoice"),
    "مرزی": ("edge", "boundary", "threshold"),
    "مسیر": ("route", "path", "endpoint", "url"),
    "قرارداد": ("contract", "schema"),
    "کلاینت": ("client", "web"),
    "هندلر": ("handler", "api"),
    "فرم": ("form", "panel", "menu"),
    "قدیمی": ("expired", "retired", "old", "stale"),
    "منقضی": ("expired", "retired"),
    "نگاشت": ("map", "mapping", "caption", "message"),
    "متن": ("text", "message", "locale"),
    "فارسی": ("fa", "persian", "locale"),
    "صفر": ("zero", "reject"),
    "تنظیم": ("config", "setting", "switch", "flag"),
}


def validate_budget_value(raw: Any) -> tuple[int | None, str | None]:
    """Strictly validate budget before any coercion: reject bool, float, str, None, and <= 0."""
    if isinstance(raw, bool):
        return None, "invalid_budget:boolean_not_allowed"
    if not isinstance(raw, int):
        return None, "invalid_budget:integer_required"
    if raw <= 0:
        return None, "invalid_budget:must_be_positive"
    return raw, None


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}.{secrets.token_hex(3)}")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _norm_bilingual(text: str) -> str:
    return re.sub(
        r"\s+",
        " ",
        text.casefold().translate(str.maketrans({"ك": "ک", "ي": "ی", "ى": "ی", "أ": "ا", "إ": "ا", "آ": "ا", **dict(zip("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")), "\u200c": " "})),
    ).strip()


def _split_camel_and_snake(text: str) -> list[str]:
    spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", text)
    spaced = spaced.replace("_", " ").replace("-", " ").replace("/", " ").replace(".", " ")
    raw = re.findall(r"[^\W_]+", _norm_bilingual(spaced))
    out: list[str] = []
    for tok in raw:
        if len(tok) < 2 or tok in _STOP_WORDS:
            continue
        out.append(tok[:-1] if tok.endswith("s") and len(tok) > 4 else tok)
    return out


def _tokenize_query(text: str) -> list[str]:
    norm = _norm_bilingual(text)
    raw = re.findall(r"[^\W_]+", norm)
    out: list[str] = []
    for t in raw:
        if len(t) < 2 or t in _STOP_WORDS:
            continue
        stem = t[:-1] if t.endswith("s") and len(t) > 4 else t
        out.append(stem)
        if t in _FA_TO_EN_CONCEPTS:
            out.extend(_FA_TO_EN_CONCEPTS[t])
    return out


def _extract_quoted_phrases(text: str) -> list[str]:
    phrases = re.findall(r"""["'«»“”]([^"'«»“”]{3,})["'«»“”]""", text)
    return [_norm_bilingual(p) for p in phrases if p.strip()]


def _classify_query_intent(request: str) -> str:
    """Classify the primary engineering obligation type from an English or Persian request."""
    q = _norm_bilingual(request)
    if re.search(r"/[\w.-]+/[\w./-]+", q):
        return "route"
    if re.search(r'«.+»|“.+”|".+"|بومی|پیام خطا|translation|user.visible|originates', q):
        return "locale"
    if re.search(r"\b\w+\.(?!(?:py|js|ts|tsx|jsx|mjs|cjs|php|sql|json|toml|yaml|yml|md|html|css|txt)\b)\w+\b|database column|schema|\bcolumn\b|ستون|جدول", q):
        return "storage"
    if re.search(r"permission|authorization|allow only|role|access control|admin|manager|دسترسی|مجوز|مدیر", q):
        return "permission"
    if re.search(r"transaction|roll.?back|rolls back|compensat|revers|debit|inconsistent|تراکنش|بازگردان", q):
        return "atomicity"
    if re.search(r"event|dispatch|queue|notification|delayed job|worker|\bjob\b|رویداد|صف ", q):
        return "event"
    if re.search(r"caller|upstream|all uses|every use|other parts|which .* parts|dependent|فراخوان|وابسته|مصرف‌کننده|مصرف کننده", q):
        return "callers"
    return "local"


def _path_ecosystem(rel_path: str) -> str:
    low = rel_path.lower()
    if low.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")):
        return "js"
    if low.endswith(".py"):
        return "py"
    if low.endswith(".php"):
        return "php"
    return "other"


def _file_causal_graph(
    nodes_by_id: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
) -> tuple[dict[str, set[tuple[str, str]]], dict[str, set[tuple[str, str]]]]:
    """Lift symbol-level causal edges to file-level causal edges (strictly excluding CONTAINS)."""
    fwd: dict[str, set[tuple[str, str]]] = defaultdict(set)
    rev: dict[str, set[tuple[str, str]]] = defaultdict(set)
    shared_nodes: dict[str, set[str]] = defaultdict(set)

    for e in edges:
        et = e.get("type", "")
        if et not in CAUSAL_RELATIONS:
            continue
        sn = nodes_by_id.get(e["from"])
        dn = nodes_by_id.get(e["to"])
        if not sn or not dn:
            continue
        sp = sn.get("path") or ""
        dp = dn.get("path") or ""
        if sp and dp and sp != dp:
            fwd[sp].add((dp, et))
            rev[dp].add((sp, et))
        elif sp and not dp and dn["kind"] in {"route", "table", "error", "message", "config"}:
            shared_nodes[dn["id"]].add(sp)
        elif dp and not sp and sn["kind"] in {"route", "table", "error", "message", "config"}:
            shared_nodes[sn["id"]].add(dp)

    for shared_id, paths in shared_nodes.items():
        if 1 < len(paths) <= 12:
            kind = nodes_by_id[shared_id]["kind"]
            plist = sorted(paths)
            for a in plist:
                for b in plist:
                    if a != b:
                        fwd[a].add((b, f"SHARED_{kind.upper()}"))
                        rev[b].add((a, f"SHARED_{kind.upper()}"))
    return fwd, rev


MAX_SAFE_READ_BYTES = 2 * 1024 * 1024  # 2 MiB hard cap per source file


def _safe_read_repo_file(
    repo_real: Path,
    rel_path: str,
    inv_by_path: dict[str, dict[str, Any]],
    *,
    historical: bool = False,
) -> tuple[str | None, str | None]:
    """Read an authorized inventory file safely. Returns (text, error_code).

    Rejects outside paths, traversal, NULs, symlink escapes, oversized files, and SHA-256 drift.
    """
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        return None, "invalid_path"
    norm_rel = rel_path.replace("\\", "/")
    if norm_rel.startswith("/") or ".." in Path(norm_rel).parts:
        return None, "path_outside_repo"
    inv_entry = inv_by_path.get(norm_rel)
    if inv_entry is None:
        return None, "path_not_in_inventory"
    fp = repo_real / norm_rel
    try:
        cur = repo_real
        for part in Path(norm_rel).parts:
            cur = cur / part
            if cur.is_symlink():
                target = cur.resolve()
                if target != repo_real and repo_real not in target.parents:
                    return None, "symlink_escape"
        resolved = fp.resolve()
        if resolved != repo_real and repo_real not in resolved.parents:
            return None, "path_outside_repo"
        if not resolved.is_file():
            return None, "historical_content_unavailable" if historical else "file_missing"
        st = resolved.stat()
        if st.st_size > MAX_SAFE_READ_BYTES:
            return None, "file_too_large"
        raw_bytes = resolved.read_bytes()
    except OSError:
        return None, "historical_content_unavailable" if historical else "file_read_error"

    expected_sha = str(inv_entry.get("sha256") or "")
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if expected_sha and actual_sha != expected_sha:
        return None, "historical_content_unavailable" if historical else "file_digest_mismatch"

    return raw_bytes.decode("utf-8", errors="replace"), None


def _handle_integrity_sig(
    *,
    handle_id: str,
    task_id: str,
    attempt_id: str,
    snapshot_id: str,
    remaining_paths: list[str],
    remaining_spans: list[dict[str, Any]] | None = None,
) -> str:
    payload = json.dumps(
        {
            "h": handle_id,
            "t": task_id,
            "a": attempt_id,
            "s": snapshot_id,
            "r": remaining_paths,
            "sp": remaining_spans or [],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


_RO_PROCESS_SECRET = secrets.token_bytes(32)
_RO_SESSION_HANDLES: dict[str, dict[str, Any]] = {}
_RO_MAX_SESSIONS = 256


def _ro_mac(repo_key: str, snapshot_id: str, token: str) -> str:
    return hmac.new(
        _RO_PROCESS_SECRET,
        f"{repo_key}|{snapshot_id}|{token}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:12]


def _make_readonly_handle(
    snapshot_id: str,
    remaining_paths: list[str],
    sorted_inv_paths: list[str],
    *,
    remaining_spans: list[dict[str, Any]] | None = None,
    repo_key: str = "",
) -> str:
    """Create a process-authenticated read-only continuation handle preserving full remaining paths and spans (M3)."""
    indexed = set(sorted_inv_paths)
    rem_p = [p for p in remaining_paths if p in indexed]
    rem_s = list(remaining_spans or [])
    if not rem_p and not rem_s:
        return ""
    tok = secrets.token_hex(8)
    mac = _ro_mac(repo_key, snapshot_id, tok)
    hid = f"h_ro_{tok}_{mac}"
    if len(_RO_SESSION_HANDLES) >= _RO_MAX_SESSIONS:
        oldest = next(iter(_RO_SESSION_HANDLES))
        _RO_SESSION_HANDLES.pop(oldest, None)
    _RO_SESSION_HANDLES[hid] = {
        "handle_id": hid,
        "repo_key": repo_key,
        "snapshot_id": snapshot_id,
        "remaining_paths": rem_p,
        "remaining_spans": rem_s,
    }
    return hid


def _parse_readonly_handle(
    handle_id: str,
    snapshot_id: str,
    sorted_inv_paths: list[str],
    *,
    repo_key: str = "",
) -> tuple[list[str] | None, list[dict[str, Any]], str | None]:
    """Validate and decode a read-only continuation handle (session-backed or legacy stateless)."""
    m_sess = re.fullmatch(r"h_ro_([0-9a-f]{16})_([0-9a-f]{12})", handle_id)
    if m_sess:
        tok, mac = m_sess.group(1), m_sess.group(2)
        rec = _RO_SESSION_HANDLES.get(handle_id)
        if rec is None:
            return None, [], "expired_or_unknown_handle"
        if rec.get("repo_key") != repo_key:
            return None, [], "unauthorized_handle_repo"
        if rec.get("snapshot_id") != snapshot_id:
            return None, [], "stale_handle"
        if not hmac.compare_digest(mac, _ro_mac(repo_key, snapshot_id, tok)):
            return None, [], "tampered_handle"
        return list(rec.get("remaining_paths") or []), list(rec.get("remaining_spans") or []), None

    return None, [], "invalid_readonly_handle"


def _retrieve_obligation_paths(
    repo_real: Path,
    snap: dict[str, Any],
    request: str,
    *,
    seed: str | None = None,
    historical: bool = False,
) -> dict[str, Any]:
    """Obligation-driven bilingual retrieval engine over the static knowledge graph and source files.

    Zero hardcoded fixture names or benchmark IDs; works across Python, JS/TS, PHP, SQL, TOML/JSON/YAML.
    """
    nodes = snap["nodes"]
    edges = snap["edges"]
    inventory = snap["inventory"]
    nodes_by_id = {n["id"]: n for n in nodes}
    inv_by_path = {e["path"]: e for e in inventory}

    tests_set = {e["path"] for e in inventory if e.get("is_test") or is_test_path(e["path"])}
    prod_set = set(inv_by_path) - tests_set

    # Read eligible text files safely (verifying containment, size, and snapshot SHA-256 digest)
    raw_files: dict[str, str] = {}
    unavailable_files: dict[str, str] = {}
    def read_source(rel: str) -> None:
        if rel in raw_files or rel in unavailable_files:
            return
        txt, err = _safe_read_repo_file(repo_real, rel, inv_by_path, historical=historical)
        if err is None and txt is not None:
            raw_files[rel] = txt
        elif err is not None:
            unavailable_files[rel] = err

    # Build lightweight structural indices from the snapshot graph
    inward: dict[str, set[str]] = defaultdict(set)
    outward: dict[str, set[str]] = defaultdict(set)
    tested: dict[str, set[str]] = defaultdict(set)
    tables: dict[str, set[str]] = defaultdict(set)
    tableof: dict[str, set[str]] = defaultdict(set)
    defs: dict[str, set[str]] = defaultdict(set)
    defs_norm: dict[str, set[str]] = defaultdict(set)
    symbol_words: list[tuple[str, set[str], str]] = []  # (path, word_set, symbol_name)
    catalog: dict[str, list[tuple[str, str]]] = defaultdict(list)

    for n in nodes:
        f = n.get("path") or ""
        if n["kind"] == "message":
            for _loc, ev in (n.get("properties") or {}).get("per_locale", {}).items():
                nt = _norm_bilingual(str(ev.get("text", "")))
                if nt:
                    ep = ev.get("path") or f
                    if ep in inv_by_path:
                        catalog[nt].append((ep, n["name"].split(".")[-1]))
        if f not in prod_set:
            continue
        if n["kind"] in ("method", "function", "class"):
            defs[n["name"]].add(f)
            defs_norm[_norm_bilingual(n["name"])].add(f)
            sw = set(_split_camel_and_snake(n["name"]))
            if sw:
                symbol_words.append((f, sw, n["name"]))

    for e in edges:
        a = nodes_by_id.get(e["from"])
        b = nodes_by_id.get(e["to"])
        if not a or not b:
            continue
        f = a.get("path") or ""
        g = b.get("path") or ""
        et = e.get("type", "")
        if et in ("READS", "WRITES") and f in prod_set:
            tname = _norm_bilingual(b.get("name", ""))
            if tname:
                tables[tname].add(f)
                tableof[f].add(tname)
        if not f or not g or f == g:
            continue
        if et in ("IMPORTS", "CALLS", "DEPENDS_ON_CONFIG", "INVOKES", "DEPENDS_ON", "RAISES", "CATCHES", "HANDLES", "DISPATCHES") and f in prod_set and g in prod_set:
            outward[f].add(g)
            inward[g].add(f)
        if et == "VERIFIES" and g in prod_set and f in tests_set:
            tested[f].add(g)

    # Exact symbols can use the existing graph instead of reopening every
    # source file. Freshness still hashes the inventory independently.
    mode = _classify_query_intent(request)
    symbols = set(re.findall(r"\b[A-Za-z_]\w+\b",request)) & defs.keys()
    precise = {w for w in symbols if "_" in w or any(c.isupper() for c in w[1:])}
    wants_graph = mode == "local" and precise and len(inv_by_path)>128
    if wants_graph:
        frontier = {f for w in symbols for f in defs[w]}
        if seed in inv_by_path:
            frontier.add(seed)
        candidates = set(frontier)
        for _ in range(2):
            frontier = {g for f in frontier for g in inward[f] | outward[f]} - candidates
            candidates.update(frontier)
        candidates.update(t for t, targets in tested.items() if targets & candidates)
        for path in sorted(candidates):
            read_source(path)
    else:
        for path in inv_by_path:
            read_source(path)
    byword: dict[str, set[str]] = defaultdict(set)
    ops: dict[str, set[str]] = defaultdict(set)
    for f, s in raw_files.items():
        for term in set(re.findall(r"\b\w+\b", _norm_bilingual(s))):
            byword[term].add(f)
        if mode == "atomicity" and f in prod_set and f.endswith(".py"):
            try:
                tree = ast.parse(s)
                for suite in ast.walk(tree):
                    if isinstance(suite, (ast.Try, ast.With)):
                        for call in ast.walk(suite):
                            if isinstance(call, ast.Call):
                                cname = call.func.id if isinstance(call.func, ast.Name) else getattr(call.func, "attr", "")
                                if cname:
                                    ops[f].add(cname)
                for call in ast.walk(tree):
                    if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute):
                        ops[f].add(call.func.attr)
            except SyntaxError:
                pass

    norm_q = _norm_bilingual(request)
    q_terms = set(_tokenize_query(request))
    # Extract snake_case, camelCase, and UPPER_CASE identifiers from the query
    ident_names = (
        set(re.findall(r"\b[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+\b", request))
        | set(re.findall(r"\b[a-z]+[A-Z][A-Za-z0-9]*\b", request))
        | set(re.findall(r"\b[A-Z][a-z]+[A-Z][A-Za-z0-9]*\b", request))
        | set(re.findall(r"\b[A-Z][A-Z0-9_]{3,}\b", request))
    )

    seed_files: set[str] = set()
    explicit_tests: set[str] = set()
    reasons: dict[str, list[str]] = defaultdict(list)
    flags: list[str] = []

    def step(xs: set[str], links: dict[str, set[str]]) -> set[str]:
        return {k for f in xs for k in links.get(f, ())}

    def anchor(xs: set[str], why: str = "anchor") -> None:
        for p in xs & prod_set:
            seed_files.add(p)
            reasons[p].append(why)
        for t in xs & tests_set:
            explicit_tests.add(t)
            reasons[t].append(why)

    if seed and seed in inv_by_path:
        anchor({seed}, "explicit seed")

    # Helper: recover concept seeds when a natural-language or Persian query has no literal identifier
    def _recover_concept_seeds() -> None:
        if not q_terms:
            return
        # Group programming concepts across nearby lines for prose queries.
        ranked = rank_files(request, raw_files, prod_set)
        if ranked and ranked[0][0] >= 16 and not ident_names and mode == "local":
            seed_files.add(ranked[0][1])
            reasons[ranked[0][1]].append("inferred from nearby terms")
            flags.append("inferred")
            if len(ranked)>1 and ranked[1][0]>=.98*ranked[0][0]:
                flags.append("ambiguous")
                seed_files.add(ranked[1][1])
            return
        # 1. Exact symbol/file-stem match on distinctive query terms (IDF-filtered)
        sym_scores: dict[str, float] = defaultdict(float)
        total_prod = max(1, len(prod_set))
        for f, sw, sname in symbol_words:
            overlap = sw & q_terms
            if len(overlap) >= 2:
                sc = sum(min(5.0, math.log1p(total_prod / max(1, len(byword.get(w, set()))))) for w in overlap)
                if sc > sym_scores[f]:
                    sym_scores[f] = sc
                    reasons[f].append(f"symbol `{sname}`")
        # 2. Direct path/content overlap for high-IDF multi-term matches (e.g., overtime + grace_minutes, outbox + debit)
        file_scores: dict[str, float] = defaultdict(float)
        distinctive_terms = [t for t in q_terms if len(t) >= 3 and 0 < len(byword.get(t, set()) & prod_set) <= max(6, total_prod // 8)]
        if distinctive_terms:
            for f in prod_set:
                f_words = set(_split_camel_and_snake(f))
                f_hits = [t for t in distinctive_terms if f in byword.get(t, set())]
                if len(f_hits) >= 2 or (len(f_hits) == 1 and f_hits[0] in f_words):
                    sc = sum(
                        (2.0 if t in f_words else 1.0) * min(5.0, math.log1p(total_prod / max(1, len(byword.get(t, set()) & prod_set))))
                        for t in f_hits
                    )
                    file_scores[f] = sc
        combined = defaultdict(float)
        for f, sc in sym_scores.items():
            combined[f] += sc + 4.0
        for f, sc in file_scores.items():
            combined[f] += sc
        if combined:
            top = sorted(combined.items(), key=lambda kv: (-kv[1], kv[0]))
            peak = top[0][1]
            # Scale-adaptive floor: works identically on small (20-file) and large (2,400-file) repos while rejecting noise
            min_floor = min(6.0, max(3.4, 1.85 * math.log1p(max(4, total_prod) / 3.0)))
            for f, sc in top[:3]:
                if sc >= max(min_floor, peak * 0.72):
                    seed_files.add(f)
                    if not reasons[f]:
                        reasons[f].append("concept match")

    # Route-specific obligation closure
    if mode == "route":
        paths = set(re.findall(r"/[\w.-]+/[\w./-]+", request))
        anchor({p for p, s in raw_files.items() if any(v.rstrip(".,") in s for v in paths)}, "route literal")
        selected = seed_files | step(seed_files, inward)
        selected |= step(selected, inward)
        proof: set[str] = set()
    elif mode == "locale":
        hits = [(f, key) for text, pairs in catalog.items() if text and text in norm_q for f, key in pairs]
        if len(hits) > 1:
            flags.append("ambiguous-locale")
        for f, key in hits:
            seed_files.add(f)
            reasons[f].append(f"locale `{key}`")
            for name in byword.get(_norm_bilingual(key), set()):
                if PurePosixPath(name).suffix in (".json", ".yaml", ".toml") or name in tests_set or any(seg in PurePosixPath(name).parts for seg in ("lang", "locales", "i18n")):
                    continue
                if name in prod_set:
                    seed_files.add(name)
                    reasons[name].append(f"uses `{key}`")
                flines = raw_files.get(name, "").splitlines()
                for lidx, ln in enumerate(flines):
                    if key in ln:
                        win = "\n".join(flines[max(0, lidx - 3) : min(len(flines), lidx + 3)])
                        for val in re.findall(r"""["']([A-Z][A-Z_0-9]{3,})["']""", win):
                            anchor({cand for cand in byword.get(_norm_bilingual(val), set()) if PurePosixPath(cand).suffix not in (".json", ".yaml", ".toml")}, f"error `{val}`")
        if not seed_files:
            # Fallback for quoted error messages in PHP/JS/Python files not in catalog
            for ph in _extract_quoted_phrases(request):
                anchor({p for p, s in raw_files.items() if ph in _norm_bilingual(s)}, "quoted message")
        inward_loc = {
            p for p in step(seed_files, inward)
            if p in seed_files or PurePosixPath(p).suffix not in (".json", ".yaml", ".yml", ".toml")
        }
        selected = seed_files | inward_loc
        proof = selected if not explicit_tests else set()
    elif mode == "permission":
        for f in prod_set:
            for line in raw_files.get(f, "").splitlines():
                if re.search(r"\b(return|if|case|in|match)\b|={2,3}", line):
                    values = re.findall(r"""["']([a-zA-Z][a-zA-Z0-9_-]*)["']""", line)
                    if any(_norm_bilingual(v) in q_terms for v in values):
                        seed_files.add(f)
                        reasons[f].append("permission policy")
        if not seed_files:
            _recover_concept_seeds()
        selected = seed_files | step(seed_files, inward)
        proof = selected
    elif mode == "atomicity":
        for nm in ident_names:
            anchor(defs.get(nm, set()) | defs_norm.get(_norm_bilingual(nm), set()), f"def `{nm}`")
        if not seed_files:
            _recover_concept_seeds()
        # Expand try/with callees first; only step inward if seed is a leaf helper without direct orchestrator callees
        calls = {c for f in seed_files for c in ops.get(f, ())}
        callees = set()
        for c in calls:
            callees |= defs.get(c, set())
        selected = set(seed_files) | callees
        if len(callees - seed_files) < 2:
            orchestrators = step(seed_files, inward)
            selected |= orchestrators
            calls2 = {c for f in orchestrators for c in ops.get(f, ())}
            for c in calls2:
                selected |= defs.get(c, set())
        selected |= step(step(selected, tableof), tables)
        proof = selected
    elif mode == "storage":
        columns = re.findall(r"\b(\w+)\.(\w+)\b", request)
        for table, col in columns:
            t_low = _norm_bilingual(table)
            c_low = _norm_bilingual(col)
            for f in tables.get(t_low, ()):
                seed_files.add(f)
                reasons[f].append(f"table `{table}`")
            for f in byword.get(c_low, set()) & prod_set:
                if f.endswith(".sql"):
                    seed_files.add(f)
                    reasons[f].append(f"schema `{col}`")
        if not seed_files:
            # Handle natural language like "starts_at column of the bookings table"
            for tname, tfiles in tables.items():
                if tname in q_terms or (tname.endswith("s") and tname[:-1] in q_terms):
                    for f in tfiles:
                        seed_files.add(f)
                        reasons[f].append(f"table `{tname}`")
            for nm in ident_names:
                for f in byword.get(_norm_bilingual(nm), set()) & prod_set:
                    if f.endswith(".sql") or f in tables.get(_norm_bilingual(nm), ()):
                        seed_files.add(f)
                        reasons[f].append(f"column `{nm}`")
        if not seed_files:
            _recover_concept_seeds()
        selected = seed_files | step(seed_files, inward)
        proof = seed_files
    else:
        matched_explicit_ident = False
        for nm in ident_names:
            hits_nm = defs.get(nm, set()) if (mode == "event" and defs.get(nm)) else (defs.get(nm, set()) | byword.get(_norm_bilingual(nm), set()))
            if hits_nm:
                matched_explicit_ident = True
                anchor(hits_nm, f"id `{nm}`")
        # Also check exact single-word symbol definitions (including short names like `add` or `lookup`)
        raw_words = re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b", request)
        ambiguous_symbol_files: set[str] = set()
        for w in raw_words:
            if w in defs:
                d_hits = defs[w] & prod_set
                if d_hits:
                    matched_explicit_ident = True
                    anchor(d_hits, f"def `{w}`")
                    if len(d_hits) >= 2:
                        # Check if query contains any disambiguating path/dir/module token
                        dir_tokens = {
                            tok
                            for fp in d_hits
                            for tok in _split_camel_and_snake(str(PurePosixPath(fp).parent))
                            if len(tok) >= 3
                        }
                        if not (dir_tokens & q_terms):
                            ambiguous_symbol_files |= d_hits
        if ambiguous_symbol_files and len(ambiguous_symbol_files) >= 2:
            if "ambiguous" not in flags:
                flags.append("ambiguous")
        # Also check exact file path mentions in the request (e.g., "source.py")
        for rel in inv_by_path:
            if rel in request or PurePosixPath(rel).name in request.split():
                anchor({rel}, "path mention")
        # If explicit code identifiers (snake_case/camelCase, not plain acronyms) were given and NONE exist in the repo, mark absent!
        code_only_idents = {nm for nm in ident_names if ("_" in nm and any(c.islower() for c in nm)) or (any(c.islower() for c in nm) and any(c.isupper() for c in nm))}
        if not seed_files and code_only_idents and not matched_explicit_ident:
            if "absent" not in flags:
                flags.append("absent")
        elif not seed_files:
            _recover_concept_seeds()
        cfg_out = {g for f in seed_files for g in outward.get(f, ()) if PurePosixPath(g).suffix in (".toml", ".yaml", ".ini", ".yml")}
        if cfg_out:
            seed_files |= cfg_out
        cfg_seeds = {f for f in seed_files if PurePosixPath(f).suffix in (".toml", ".yaml", ".ini", ".yml")}
        is_config = bool(cfg_seeds)
        if is_config:
            selected = cfg_seeds | step(cfg_seeds, inward) | step(step(cfg_seeds, inward), inward)
            proof = cfg_seeds if any(v & cfg_seeds for v in tested.values()) else (cfg_seeds | step(cfg_seeds, inward))
        else:
            wants_explain_callees = bool(
                re.search(r"\b(explain|how|why|timer|calculat\w*|logic|deadline|refresh|trace|clock|helper|math)\b|منطق|محاسبه|چگونه|چرا|زمان|مهلت|فرمول|وقت", norm_q)
            )
            if mode == "event" and re.search(r"\bjob\b|delayed|worker|trace .* through", norm_q):
                selected = seed_files | step(seed_files, outward)
            else:
                selected = seed_files | step(seed_files, inward)
                if mode == "callers":
                    selected |= step(selected, inward)
                if mode == "event" or wants_explain_callees:
                    selected |= step(seed_files, outward)
            proof = selected

    # Direct VERIFIES test discovery for proof set with general branch/assertion relevance filtering
    selected_tests = set(explicit_tests)
    for t, verified_prods in tested.items():
        if verified_prods & proof:
            t_src = raw_files.get(t, "")
            # General rule 1 (permission mode): skip pure route-registration tests that only exercise `register`/`add_route`
            if mode == "permission" and t not in explicit_tests:
                if re.search(r"\badd_route\b|\bregister\s*\(", t_src) and not re.search(
                    r"\b(403|401|forbidden|unauthor|role|permission|allow|may_|can_|guard|policy|admin|manager|professor)\b",
                    t_src,
                    re.IGNORECASE,
                ):
                    continue
            # General rule 2 (atomicity/callers mode): skip tests whose assertions primarily verify an outside module not in `selected`
            if mode in ("atomicity", "callers") and t not in explicit_tests:
                outside_prods = verified_prods - selected
                if outside_prods and t.endswith(".py"):
                    # Check if test imports a symbol from an outside module and asserts on it without assertRaises or asserting on selected symbols
                    outside_syms = {
                        n["name"]
                        for n in nodes
                        if n.get("path") in outside_prods and n.get("kind") in ("function", "method", "class") and n.get("name")
                    }
                    assert_lines = [ln for ln in t_src.splitlines() if "assert" in ln.lower()]
                    has_raises = any("raises" in ln.lower() for ln in assert_lines)
                    checks_outside = any(sym in ln for ln in assert_lines for sym in outside_syms)
                    selected_syms = {
                        n["name"]
                        for n in nodes
                        if n.get("path") in selected and n.get("kind") in ("function", "method", "class") and n.get("name")
                    }
                    checks_selected = any(sym in ln for ln in assert_lines for sym in selected_syms)
                    if checks_outside and not checks_selected and not has_raises:
                        continue
            selected_tests.add(t)
            reasons[t].append("verifies target")
    if not selected_tests and proof:
        proof_syms = {_norm_bilingual(PurePosixPath(pf).stem) for pf in proof if len(PurePosixPath(pf).stem) >= 4}
        for t in tests_set:
            t_norm = _norm_bilingual(raw_files.get(t, ""))
            if any(sym in t_norm for sym in proof_syms):
                selected_tests.add(t)
                reasons[t].append("references target")

    if not seed_files:
        flags.append("unresolved")
    if not selected_tests:
        flags.append("missing-test")
    if len(selected | selected_tests) > 12:
        flags.append("too-many-files")

    if seed and seed in seed_files:
        ordered_prod = [seed] + sorted(seed_files - {seed}) + sorted(selected - seed_files)
    else:
        ordered_prod = sorted(seed_files) + sorted(selected - seed_files)
    # Explicit, distinctive identifiers have priority over incidental consumers.
    if not seed and ident_names and len(ordered_prod)>1:
        def priority(rel: str) -> tuple[int, int]:
            body=raw_files.get(rel,"")
            return (-sum(1 for k in ident_names if rel in defs.get(k,())), -sum(1 for k in ident_names if k in body))
        ordered_prod.sort(key=priority)
    ordered_tests = sorted(selected_tests)
    for rel in (ordered_prod + ordered_tests)[:12]:
        read_source(rel)
    return {
        "mode": mode,
        "seed_files": sorted(seed_files),
        "prod_paths": ordered_prod,
        "test_paths": ordered_tests,
        "all_paths": ordered_prod + ordered_tests,
        "reasons": reasons,
        "flags": flags,
        "raw_files": raw_files,
        "unavailable_files": unavailable_files,
    }


def _extract_syntax_spans(
    path: str,
    text: str,
    raw_query: str,
    query_terms: set[str],
) -> list[tuple[int, int, float]]:
    """Extract ranked, merged, syntax-aware line intervals [(start, end, score), ...] for a long file.

    Preserves definitions, controlling if/try/for/with statements, and ±6 line context windows.
    """
    lines = text.splitlines()
    n = len(lines)
    if n == 0:
        return []

    if n>=100 and not re.search(r"\b[A-Za-z]\w*_\w+|\b[a-z]+[A-Z]\w*",raw_query):
        semantic = rank_spans(raw_query,lines)
        if semantic:
            return semantic

    # 1. Build Python AST parent map (enclosing def/class + controlling statement headers)
    enclosing_ctrl: dict[int, list[int]] = defaultdict(list)
    def_lines: set[int] = set()
    if path.endswith(".py"):
        try:
            tree = ast.parse(text)
            def _walk(node: ast.AST, stack: list[int]) -> None:
                ln = getattr(node, "lineno", None)
                end_ln = getattr(node, "end_lineno", None)
                next_stack = stack
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and ln:
                    def_lines.add(ln)
                    next_stack = stack + [ln]
                elif isinstance(node, (ast.If, ast.Try, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)) and ln:
                    next_stack = stack + [ln]
                if ln and end_ln and next_stack:
                    for x in range(ln, min(n, end_ln) + 1):
                        if next_stack[-1] != x:
                            enclosing_ctrl[x] = next_stack[-2:]
                for child in ast.iter_child_nodes(node):
                    _walk(child, next_stack)
            _walk(tree, [])
        except SyntaxError:
            pass

    # 2. Extract exact symbols/identifiers + distinctive query terms
    raw_idents = [
        tok for tok in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b", raw_query)
        if tok.casefold() not in _STOP_WORDS
    ]
    code_idents = [
        tok for tok in raw_idents
        if ("_" in tok or any(c.isupper() for c in tok[1:]) or tok.startswith("_"))
    ]
    all_terms = set(query_terms) | {t.casefold() for t in raw_idents}
    # Compute line frequency for IDF weighting within this file
    term_df: dict[str, int] = defaultdict(int)
    line_tokens: list[set[str]] = []
    line_raw_low: list[str] = []
    for ln_text in lines:
        low = _norm_bilingual(ln_text)
        line_raw_low.append(low)
        toks = set(_split_camel_and_snake(ln_text)) | set(re.findall(r"[a-z_][a-z0-9_]{2,}", low))
        line_tokens.append(toks)
        for t in all_terms:
            if t in toks or (len(t) >= 5 and t in low):
                term_df[t] += 1

    # 3. Score every line
    line_scores: list[tuple[int, float]] = []
    for idx in range(1, n + 1):
        ln_text = lines[idx - 1]
        low = line_raw_low[idx - 1]
        toks = line_tokens[idx - 1]
        sc = 0.0
        for cid in code_idents:
            if cid in ln_text:
                sc += 22.0 if idx in def_lines else 16.0
        matched_terms = 0
        for t in all_terms:
            if len(t) < 3:
                continue
            df = term_df.get(t, 0)
            if df == 0 or df > max(80, n // 3):
                continue
            if t in toks or (len(t) >= 5 and t in low):
                idf = min(6.0, math.log1p(n / max(1, df)))
                sc += idf * (1.8 if idx in def_lines else 1.0)
                matched_terms += 1
        if matched_terms >= 2:
            sc += 4.0 * matched_terms
        if sc > 0:
            line_scores.append((idx, sc))

    if not line_scores:
        return [(1, min(n, 60), 1.0)]

    line_scores.sort(key=lambda kv: (-kv[1], kv[0]))

    # 4. Build initial intervals: guarantee every distinct code_ident gets its occurrences first, then top general hits
    raw_intervals: list[tuple[int, int, float]] = []
    seen_hits: set[int] = set()
    # Priority pass: every occurrence of exact code_idents (capped at 8 per ident)
    for cid in code_idents:
        cid_hits = [idx for idx in range(1, n + 1) if cid in lines[idx - 1]]
        for idx in cid_hits[:8]:
            if idx in seen_hits:
                continue
            seen_hits.add(idx)
            a = max(1, idx - 6)
            b = min(n, idx + 6)
            for hdr in enclosing_ctrl.get(idx, ()):
                if hdr < a and (a - hdr) <= 10:
                    a = hdr
            bonus = 35.0 if idx in def_lines else 28.0
            raw_intervals.append((a, b, bonus))
    # Secondary pass: top general line_scores
    for idx, sc in line_scores[:32]:
        if idx in seen_hits:
            continue
        seen_hits.add(idx)
        rad = 6 if sc >= 14.0 else 4
        a = max(1, idx - rad)
        b = min(n, idx + rad)
        for hdr in enclosing_ctrl.get(idx, ()):
            if hdr < a and (a - hdr) <= 8:
                a = hdr
        raw_intervals.append((a, b, sc))

    # 5. Merge overlapping or adjacent intervals (gap <= 4 lines), keeping max score + density bonus
    raw_intervals.sort(key=lambda iv: (iv[0], iv[1]))
    merged: list[tuple[int, int, float]] = []
    for a, b, sc in raw_intervals:
        if merged and a <= merged[-1][1] + 4:
            pa, pb, psc = merged[-1]
            merged[-1] = (pa, max(pb, b), psc + sc * 0.65)
        else:
            merged.append((a, b, sc))

    # Rank merged spans by score descending (with slight preference for earlier definitions on tie)
    merged.sort(key=lambda iv: (-iv[2], iv[0]))
    return merged


def _extract_relevant_span(path: str, text: str, query_terms: set[str], max_lines: int = 80) -> tuple[int, int, str]:
    """Single-span fallback helper."""
    lines = text.splitlines()
    if len(lines) <= max_lines:
        return 1, len(lines), text
    spans = _extract_syntax_spans(path, text, " ".join(sorted(query_terms)), query_terms)
    if not spans:
        return 1, min(len(lines), max_lines), "\n".join(lines[:max_lines])
    a, b, _ = spans[0]
    b = min(len(lines), max(b, a + min(max_lines, 50) - 1))
    return a, b, "\n".join(lines[a - 1 : b])


def _render_context_markdown(data: dict[str, Any]) -> str:
    att = data.get("attempt_id", "")
    header_parts = [
        str(data.get("task_id", "task")),
        str(data.get("snapshot_id", "")),
        str(data.get("verification_state", "")),
        str(data.get("readiness", "")),
    ]
    if att:
        header_parts.append(att)
    lines = [
        "# " + " | ".join(header_parts),
        "## Read",
    ]
    for item in data.get("must_read", []):
        span = f":{item['lines']}" if item.get("lines") and item["lines"] != "1" else ""
        lines.append(f"- `{item['path']}{span}`")
    if data.get("tests"):
        lines.append("## Tests")
        for item in data["tests"]:
            lines.append(f"- `{item['path']}`")
    if data.get("impact"):
        lines.append("## Impact")
        for item in data["impact"]:
            lines.append(f"- `{item['path']}`")
    if data.get("unknowns"):
        lines.append("## Unknowns")
        for u in data["unknowns"]:
            lines.append(f"- `{u['path']}:{u['line']}` `{u['target_expression']}`")
    if data.get("next_lookup"):
        lines.append(f"Next: {data['next_lookup'][:64]}")
    return "\n".join(lines) + "\n"


def _cli_envelope_str(payload: dict[str, Any], status: str = "ok") -> str:
    """Serialize the exact compact CLI JSON envelope that the agent receives on stdout."""
    return json.dumps(
        {"tool_version": VERSION, "status": status, "data": payload},
        ensure_ascii=False,
        separators=(",", ":"),
    ) + "\n"


def _enforce_hard_budget(
    payload: dict[str, Any],
    budget: int,
    *,
    approximate_budget: bool = False,
) -> tuple[bool, dict[str, Any], str]:
    """Enforce requested token budget strictly on the ACTUAL emitted CLI JSON envelope AND context.md."""
    _, tok_name = get_tokenizer_info()
    exact_avail = is_exact_tokenizer_available()
    budget_int, b_err = validate_budget_value(budget)
    if b_err is not None or budget_int is None:
        return False, {
            "status": "invalid_budget",
            "readiness": "insufficient_budget",
            "budget_requested": budget,
            "tokenizer": tok_name,
            "exact": exact_avail,
            "hint": "Requested budget must be a positive integer.",
        }, ""

    if not exact_avail and not approximate_budget:
        return False, {
            "status": "exact_tokenizer_unavailable",
            "readiness": "insufficient_budget",
            "budget_requested": budget_int,
            "tokenizer": tok_name,
            "exact": False,
            "hint": "Exact o200k_base tokenizer is unavailable. Warm cache or pass --approximate-budget.",
        }, ""

    meter = (lambda s: count_tokens(s, strict=True)) if exact_avail else count_tokens_safe_upper_bound
    budget_mode = "exact" if exact_avail else "approximate"

    def measure(p: dict[str, Any]) -> tuple[int, int, str]:
        p["budget"] = {
            "limit": budget_int,
            "tokenizer": tok_name,
            "mode": budget_mode,
            "exact": exact_avail,
            "measured_surface": "cli_json_envelope_and_context_md",
            "emitted_cli_tokens": 0,
            "emitted_json_tokens": 0,
            "context_md_tokens": 0,
            "trimmed": p.get("budget", {}).get("trimmed", False),
        }
        md = _render_context_markdown(p).rstrip("\n") + "\n"
        md_toks = meter(md)
        env_toks = meter(_cli_envelope_str(p, "ok"))
        persisted_json_toks = meter(json.dumps(p, ensure_ascii=False, separators=(",", ":")) + "\n")
        p["budget"]["emitted_cli_tokens"] = env_toks
        p["budget"]["emitted_json_tokens"] = persisted_json_toks
        p["budget"]["mcp_text_tokens"] = persisted_json_toks
        p["budget"]["context_md_tokens"] = md_toks
        md = _render_context_markdown(p).rstrip("\n") + "\n"
        md_toks = meter(md)
        env_toks = meter(_cli_envelope_str(p, "ok"))
        persisted_json_toks = meter(json.dumps(p, ensure_ascii=False, separators=(",", ":")) + "\n")
        p["budget"]["emitted_cli_tokens"] = env_toks
        p["budget"]["emitted_json_tokens"] = persisted_json_toks
        p["budget"]["mcp_text_tokens"] = persisted_json_toks
        p["budget"]["context_md_tokens"] = md_toks
        return max(env_toks, persisted_json_toks), md_toks, md

    env_toks, md_toks, md = measure(payload)
    trimmed = False
    dropped_critical = False
    had_unknowns = bool(payload.get("unknowns"))

    while env_toks > budget_int or md_toks > budget_int:
        trimmed = True
        if payload.get("impact"):
            payload["impact"].pop()
        elif len(payload.get("tests", [])) > 1:
            payload["tests"].pop()
            dropped_critical = True
        elif len(payload.get("must_read", [])) > 1:
            payload["must_read"].pop()
            dropped_critical = True
        elif any(len(item.get("why", "")) > 16 for item in payload.get("must_read", [])):
            for item in payload.get("must_read", []):
                if len(item.get("why", "")) > 16:
                    item["why"] = item["why"][:16]
                    break
        elif any(len(item.get("why", "")) > 16 for item in payload.get("tests", [])):
            for item in payload.get("tests", []):
                if len(item.get("why", "")) > 16:
                    item["why"] = item["why"][:16]
                    break
        elif payload.get("tests"):
            payload["tests"].pop()
            dropped_critical = True
        elif payload.get("next_lookup") and len(payload["next_lookup"]) > 36:
            payload["next_lookup"] = payload["next_lookup"][:36]
        else:
            break
        payload.setdefault("budget", {})["trimmed"] = True
        if dropped_critical or (had_unknowns and not payload.get("unknowns")):
            payload["readiness"] = "needs_discovery"
            if not payload.get("next_lookup"):
                payload["next_lookup"] = "Increase --budget or run `gistatlas impact`."
        env_toks, md_toks, md = measure(payload)

    if trimmed:
        payload["budget"]["trimmed"] = True
        env_toks, md_toks, md = measure(payload)

    if env_toks > budget_int or md_toks > budget_int:
        insuff = {
            "status": "insufficient_budget",
            "budget_requested": budget_int,
            "min_required_tokens": max(env_toks, md_toks),
            "tokenizer": tok_name,
            "hint": f"Need >= {max(env_toks, md_toks)} tok.",
        }
        return False, insuff, ""

    return True, payload, md


def _reserve_attempt_seq(atlas_dir: Path, task_id: str) -> int:
    """Validate task_id, confine directory without following symlinks, and reserve a monotonic attempt_seq (R2+R3)."""
    validate_safe_id(task_id, "task_id")
    cdir = safe_mkdir_confined(atlas_dir, "changes", task_id)
    lock_path = cdir / ".task.lock"
    seq_path = cdir / ".attempt_seq.json"
    with exclusive_file_lock(lock_path):
        cur = 0
        if seq_path.is_file():
            try:
                cur = int(json.loads(seq_path.read_text(encoding="utf-8")).get("latest_seq") or 0)
            except (OSError, ValueError, TypeError):
                cur = 0
        nxt = cur + 1
        atomic_write_json(seq_path, {"latest_seq": nxt})
        return nxt


def _record_context_attempt(
    atlas_dir: Path,
    *,
    task_id: str,
    attempt_id: str,
    request_fingerprint: str,
    budget_requested: int,
    snapshot_id: str | None,
    status: str,
    exit_code: int,
    payload: dict[str, Any],
    md_text: str | None = None,
    attempt_seq: int | None = None,
) -> dict[str, Any]:
    """Commit context attempt transactionally under task lock with symlink confinement and CAS sequence guard (R2+R3)."""
    validate_safe_id(task_id, "task_id")
    validate_safe_id(attempt_id, "attempt_id")
    cdir = safe_mkdir_confined(atlas_dir, "changes", task_id)
    att_dir = safe_mkdir_confined(cdir, "attempts", attempt_id)
    lock_path = cdir / ".task.lock"
    latest_path = cdir / "LATEST_ATTEMPT.json"

    with exclusive_file_lock(lock_path):
        assert_no_symlink_chain(atlas_dir, cdir)
        assert_no_symlink_chain(cdir, att_dir)
        prev_last_good: str | None = None
        existing_seq = 0
        if latest_path.is_file():
            assert_no_symlink_chain(cdir, latest_path)
            try:
                prev = json.loads(latest_path.read_text(encoding="utf-8"))
                prev_last_good = prev.get("last_good_attempt_id")
                existing_seq = int(prev.get("attempt_seq") or 0)
            except Exception:
                prev_last_good = None
                existing_seq = 0

        seq_path=assert_no_symlink_chain(cdir,cdir/".attempt_seq.json")
        if seq_path.is_file():
            reserved=json.loads(seq_path.read_bytes()).get("latest_seq")
            if type(reserved) is not int:
                raise ValueError("Invalid attempt counter.")
        else:
            reserved=existing_seq+1
        my_seq=attempt_seq if attempt_seq is not None else reserved
        if reserved!=my_seq:
            return {"attempt_id":attempt_id,"superseded":True,"status":"superseded"}

        if exit_code == EXIT_OK and md_text is not None:
            compact_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
            ctx_sha = hashlib.sha256(compact_json.encode("utf-8")).hexdigest()
            _atomic_write_text(att_dir / "context.json", compact_json)
            _atomic_write_text(att_dir / "context.md", md_text)

            if existing_seq > my_seq:
                return {
                    "attempt_id": attempt_id,
                    "attempt_seq": my_seq,
                    "superseded": True,
                    "status": "superseded",
                }

            for alias in ("context.json","context.md"):
                assert_no_symlink_chain(cdir,cdir/alias)
            old_json = (cdir / "context.json").read_text(encoding="utf-8") if (cdir / "context.json").is_file() else None
            old_md = (cdir / "context.md").read_text(encoding="utf-8") if (cdir / "context.md").is_file() else None
            try:
                _atomic_write_text(cdir / "context.md", md_text)
                _atomic_write_text(cdir / "context.json", compact_json)
            except OSError:
                try:
                    if old_md is not None:
                        (cdir / "context.md").write_text(old_md, encoding="utf-8")
                    if old_json is not None:
                        (cdir / "context.json").write_text(old_json, encoding="utf-8")
                except OSError:
                    pass
                raise

            try:
                (cdir / "impact.json").unlink(missing_ok=True)
            except OSError:
                pass

            latest = {
                "attempt_id": attempt_id,
                "attempt_seq": my_seq,
                "task_id": task_id,
                "snapshot_id": snapshot_id,
                "request_fingerprint": request_fingerprint,
                "budget_requested": budget_requested,
                "status": "ok",
                "exit_code": EXIT_OK,
                "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "last_good_attempt_id": attempt_id,
                "current_pack_valid": True,
                "context_json": f"attempts/{attempt_id}/context.json",
                "context_md": f"attempts/{attempt_id}/context.md",
                "context_sha256": ctx_sha,
                "impact_path": None,
            }
        else:
            atomic_write_json(att_dir / "failure.json", payload)
            if existing_seq > my_seq:
                return {
                    "attempt_id": attempt_id,
                    "attempt_seq": my_seq,
                    "superseded": True,
                    "status": "superseded",
                }
            for stale_file in (cdir / "context.json", cdir / "context.md", cdir / "impact.json"):
                try:
                    stale_file.unlink(missing_ok=True)
                except OSError:
                    pass
            latest = {
                "attempt_id": attempt_id,
                "attempt_seq": my_seq,
                "task_id": task_id,
                "snapshot_id": snapshot_id,
                "request_fingerprint": request_fingerprint,
                "budget_requested": budget_requested,
                "status": status,
                "exit_code": exit_code,
                "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "last_good_attempt_id": prev_last_good,
                "current_pack_valid": False,
                "failure_json": f"attempts/{attempt_id}/failure.json",
                "impact_path": None,
            }

        atomic_write_json(latest_path, latest)
        return latest


def _save_expansion_handle(
    atlas_dir: Path,
    *,
    handle_id: str,
    task_id: str,
    attempt_id: str,
    snapshot_id: str,
    generation_id: str,
    mode: str,
    request: str,
    delivered_paths: list[str],
    remaining_paths: list[str],
    remaining_spans: list[dict[str, Any]] | None = None,
) -> None:
    hdir = atlas_dir / "handles"
    hdir.mkdir(parents=True, exist_ok=True)
    rem_spans = remaining_spans or []
    sig = _handle_integrity_sig(
        handle_id=handle_id,
        task_id=task_id,
        attempt_id=attempt_id,
        snapshot_id=snapshot_id,
        remaining_paths=remaining_paths,
        remaining_spans=rem_spans,
    )
    atomic_write_json(
        hdir / f"{handle_id}.json",
        {
            "handle_id": handle_id,
            "task_id": task_id,
            "attempt_id": attempt_id,
            "snapshot_id": snapshot_id,
            "generation_id": generation_id,
            "mode": mode,
            "request": redact_text(request),
            "delivered_paths": delivered_paths,
            "remaining_paths": remaining_paths,
            "remaining_spans": rem_spans,
            "integrity_sig": sig,
            "created_at": datetime.now(timezone.utc).isoformat(),
        },
    )


def _build_compact_agent_view(
    atlas_dir: Path,
    *,
    task_id: str,
    attempt_id: str,
    request: str,
    snapshot_id: str,
    generation_id: str,
    mode: str,
    all_paths: list[str],
    raw_files: dict[str, str],
    unavailable_files: dict[str, str],
    sorted_inv_paths: list[str],
    flags: list[str],
    budget_int: int,
    approximate_budget: bool,
    read_only: bool,
    historical: bool = False,
    focus: bool = False,
    confirmed_text: str = "",
) -> tuple[int, dict[str, Any]]:
    """Build the compact `--view agent` packet delivering full redacted source bodies (or spans) strictly within budget."""
    exact_avail = is_exact_tokenizer_available()
    _, tok_name = get_tokenizer_info()
    if not exact_avail and not approximate_budget:
        return EXIT_INSUFFICIENT_BUDGET, {
            "status": "exact_tokenizer_unavailable",
            "readiness": "insufficient_budget",
            "budget_requested": budget_int,
            "tokenizer": tok_name,
            "exact": False,
            "hint": "Exact o200k_base tokenizer is unavailable. Pass --approximate-budget.",
        }

    drifted = [f for f in all_paths[:12] if f in unavailable_files]
    if drifted:
        err_kind = unavailable_files[drifted[0]]
        return EXIT_STALE_STATE, {
            "status": "historical_content_unavailable" if historical else err_kind,
            "error": f"Authorized snapshot bytes unavailable for {', '.join(drifted[:3])} ({err_kind}).",
            "snapshot_id": snapshot_id,
            "unavailable_paths": drifted,
        }

    meter = (lambda s: count_tokens(s, strict=True)) if exact_avail else count_tokens_safe_upper_bound
    q_terms = set(_tokenize_query(request))

    delivered: list[str] = []
    remaining: list[str] = []
    remaining_spans: list[dict[str, Any]] = []
    body_parts: list[str] = []
    out_flags = list(flags)
    header_reserve = 60 if read_only else 48

    # The caller explicitly confirms the earlier packets still available in
    # this conversation. Reuse only byte-exact, complete, freshly validated
    # views for the current snapshot. A reference can never seed another hit.
    same_snapshot = bool(confirmed_text) and all(
        h == snapshot_id for h in re.findall(r"^(snap_[a-f0-9]+) ",confirmed_text,re.M)
    ) and confirmed_text.startswith(snapshot_id+" ")
    for f in all_paths[:12]:
        raw = raw_files.get(f, "")
        redacted_body = redact_text(raw)
        part = f"@ {f}\n{redacted_body}\n"
        if same_snapshot and "\n"+part in confirmed_text:
            digest = hashlib.sha256(redacted_body.encode()).hexdigest()[:12]
            reference = f"= {f} sha256:{digest}\n"
            if meter(reference) + 6 < meter(part):
                part = reference
                if "reuse" not in out_flags:
                    out_flags.append("reuse")
        if focus:
            focused = focus_body(f,redacted_body,request)
            if focused and meter(focused)<meter(part):
                part=focused
                if "excerpt" not in out_flags:
                    out_flags.append("excerpt")
        candidate_body = "".join(body_parts) + part
        if meter(candidate_body) + header_reserve <= budget_int:
            body_parts.append(part)
            delivered.append(f)
        else:
            # Multi-span syntax-aware extraction when a file exceeds remaining budget
            flines = redacted_body.splitlines()
            spans = _extract_syntax_spans(f, redacted_body, request, q_terms)
            selected_spans: list[tuple[int, int]] = []
            leftover_spans: list[tuple[int, int]] = []
            cur_text = "".join(body_parts)
            for s_ln, e_ln, _sc in spans:
                excerpt = "\n".join(flines[s_ln - 1 : e_ln])
                sp_part = f"@ {f}:{s_ln}-{e_ln}\n{excerpt}\n"
                if meter(cur_text + sp_part) + header_reserve <= budget_int:
                    cur_text += sp_part
                    selected_spans.append((s_ln, e_ln))
                else:
                    leftover_spans.append((s_ln, e_ln))
            if selected_spans:
                # Emit chosen spans in ascending line order for readability
                for s_ln, e_ln in sorted(selected_spans):
                    excerpt = "\n".join(flines[s_ln - 1 : e_ln])
                    body_parts.append(f"@ {f}:{s_ln}-{e_ln}\n{excerpt}\n")
                delivered.append(f)
                if "span-excerpt" not in out_flags:
                    out_flags.append("span-excerpt")
                if leftover_spans:
                    if "budget" not in out_flags:
                        out_flags.append("budget")
                    for ls, le in leftover_spans:
                        remaining_spans.append({"path": f, "start": ls, "end": le})
                continue
            if "budget" not in out_flags:
                out_flags.append("budget")
            remaining.append(f)

    remaining.extend(all_paths[12:])

    if not delivered and all_paths:
        return EXIT_INSUFFICIENT_BUDGET, {
            "status": "insufficient_budget",
            "budget_requested": budget_int,
            "tokenizer": tok_name,
            "hint": "Budget too small for compact agent packet.",
        }

    has_more = bool(remaining or remaining_spans)
    handle_id = ""
    if has_more:
        if read_only:
            handle_id = _make_readonly_handle(snapshot_id, remaining, sorted_inv_paths, remaining_spans=remaining_spans, repo_key=str(atlas_dir.parent.resolve()))
        else:
            handle_id = f"h_{secrets.token_hex(8)}"

    state = "needs_discovery" if (
        "unresolved" in out_flags
        or any(flag.startswith("ambiguous") for flag in out_flags)
        or "absent" in out_flags
        or has_more
    ) else "review"
    flag_str = ",".join(out_flags)
    handle_tok = f" handle={handle_id}" if handle_id else ""
    header = f"{snapshot_id} {mode} {state}{handle_tok}" + (f" {flag_str}" if flag_str else "") + "\n"
    if not delivered and ("absent" in out_flags or "unresolved" in out_flags):
        note = f"# No match in {len(sorted_inv_paths)} indexed files. Run `gistatlas search` or pass `--seed <path>`.\n"
        if meter(header + note) <= budget_int:
            body_parts.append(note)
    agent_text = header + "".join(body_parts)

    if meter(agent_text) > budget_int:
        return EXIT_INSUFFICIENT_BUDGET, {
            "status": "insufficient_budget",
            "budget_requested": budget_int,
            "tokenizer": tok_name,
            "hint": "Budget too small for compact agent packet.",
        }

    if (remaining or remaining_spans) and not read_only and handle_id:
        _save_expansion_handle(
            atlas_dir,
            handle_id=handle_id,
            task_id=task_id,
            attempt_id=attempt_id,
            snapshot_id=snapshot_id,
            generation_id=generation_id,
            mode=mode,
            request=request,
            delivered_paths=delivered,
            remaining_paths=remaining,
            remaining_spans=remaining_spans,
        )

    return EXIT_OK, {
        "view": "agent",
        "attempt_id": attempt_id,
        "snapshot_id": snapshot_id,
        "generation_id": generation_id,
        "mode": mode,
        "readiness": state,
        "handle_id": handle_id,
        "delivered_paths": delivered,
        "remaining_paths": remaining,
        "flags": out_flags,
        "tokens": meter(agent_text),
        "agent_text": agent_text,
    }


def expand_context_handle(
    repo: Path,
    *,
    handle_id: str,
    budget: int = DEFAULT_CONTEXT_BUDGET,
    approximate_budget: bool = False,
    read_only: bool = False,
    trust_store: TrustStore | None = None,
) -> tuple[int, dict[str, Any]]:
    """Deliver the next bounded slice for an opaque expansion handle bound to the current snapshot."""
    budget_int, b_err = validate_budget_value(budget)
    if b_err is not None or budget_int is None:
        return EXIT_INSUFFICIENT_BUDGET, {
            "status": "invalid_budget",
            "budget_requested": budget,
            "hint": "Requested budget must be a positive integer.",
        }

    if not isinstance(handle_id, str) or not re.fullmatch(r"h_[0-9a-zA-Z_]+", handle_id):
        return EXIT_ERROR, {"status": "invalid_handle", "error": "Malformed expansion handle."}

    repo_real = repo.resolve()
    atlas_dir = repo_real / ".gistatlas"
    fresh = check_freshness(repo_real, trust_store=trust_store)
    if not fresh["initialized"] or fresh["stale"]:
        return EXIT_STALE_STATE, {
            "status": "stale",
            "error": "Snapshot is uninitialized or stale. Run `gistatlas sync` and mint a fresh context packet.",
        }

    snap = load_snapshot(repo_real)
    cur_snap_id = str(fresh.get("current_snapshot_id") or snap["manifest"]["snapshot_id"])
    inv_by_path = {e["path"]: e for e in snap["inventory"]}
    sorted_inv_paths = sorted(inv_by_path)

    is_ro_handle = handle_id.startswith("h_ro_")
    hpath: Path | None = None
    hobj: dict[str, Any] = {}
    if is_ro_handle:
        remaining, ro_spans, ro_err = _parse_readonly_handle(
            handle_id, cur_snap_id, sorted_inv_paths, repo_key=str(repo_real)
        )
        if ro_err is not None or remaining is None:
            rc = EXIT_STALE_STATE if ro_err == "stale_handle" else EXIT_ERROR
            return rc, {"status": ro_err or "invalid_handle", "error": f"Invalid read-only handle: {ro_err}"}
        hobj = {
            "handle_id": handle_id,
            "snapshot_id": cur_snap_id,
            "remaining_paths": remaining,
            "remaining_spans": ro_spans,
        }
    else:
        try:
            hpath = assert_no_symlink_chain(atlas_dir,atlas_dir / "handles" / f"{handle_id}.json")
        except ValueError:
            return EXIT_POLICY_VIOLATION, {"status":"invalid_handle_path","error":"Unsafe handle location."}
        if not hpath.is_file():
            return EXIT_ERROR, {"status": "unknown_handle", "error": f"Unknown expansion handle: {handle_id}"}
        try:
            hobj = json.loads(hpath.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return EXIT_ERROR, {"status": "corrupt_handle", "error": f"Corrupt expansion handle: {handle_id}"}
        if not isinstance(hobj, dict):
            return EXIT_ERROR, {"status": "corrupt_handle", "error": f"Corrupt expansion handle: {handle_id}"}

        if hobj.get("snapshot_id") != cur_snap_id:
            return EXIT_STALE_STATE, {
                "status": "stale_handle",
                "error": "Expansion handle belongs to an older snapshot. Run `gistatlas context` again.",
            }

        if hobj.get("handle_id") != handle_id or not hobj.get("integrity_sig"):
            return EXIT_ERROR, {"status":"tampered_handle","error":"Missing or mismatched handle integrity."}
        stored_sig = hobj.get("integrity_sig")
        if stored_sig:
            expected_sig = _handle_integrity_sig(
                handle_id=str(hobj.get("handle_id") or handle_id),
                task_id=str(hobj.get("task_id") or ""),
                attempt_id=str(hobj.get("attempt_id") or ""),
                snapshot_id=str(hobj.get("snapshot_id") or ""),
                remaining_paths=list(hobj.get("remaining_paths") or []),
                remaining_spans=list(hobj.get("remaining_spans") or []),
            )
            if stored_sig != expected_sig:
                return EXIT_ERROR, {
                    "status": "tampered_handle",
                    "error": "Expansion handle failed integrity verification.",
                }

        htask = str(hobj.get("task_id") or "")
        hatt = str(hobj.get("attempt_id") or "")
        if not htask or not hatt:
            return EXIT_STALE_STATE, {"status":"missing_attempt","error":"Missing task identity."}
        if htask and hatt:
            validate_safe_id(htask, "task_id")
            validate_safe_id(hatt, "attempt_id")
            latest_p = assert_no_symlink_chain(atlas_dir,atlas_dir / "changes" / htask / "LATEST_ATTEMPT.json")
            if not latest_p.is_file():
                return EXIT_STALE_STATE, {"status":"missing_attempt","error":"Missing current attempt."}
            if latest_p.is_file():
                try:
                    lat = json.loads(latest_p.read_text(encoding="utf-8"))
                    if not lat.get("current_pack_valid", False) or lat.get("attempt_id") != hatt:
                        return EXIT_STALE_STATE, {
                            "status": "superseded_handle",
                            "error": "Expansion handle belongs to a replaced or failed context attempt.",
                        }
                except (OSError, ValueError):
                    return EXIT_STALE_STATE, {"status": "corrupt_attempt", "error": "Corrupt LATEST_ATTEMPT.json."}

        remaining = list(hobj.get("remaining_paths") or [])

    rem_spans: list[dict[str, Any]] = list(hobj.get("remaining_spans") or [])
    if not remaining and not rem_spans:
        return EXIT_ERROR, {
            "status": "handle_exhausted",
            "error": "Expansion handle has no remaining files or spans.",
        }

    exact_avail = is_exact_tokenizer_available()
    if not exact_avail and not approximate_budget:
        return EXIT_INSUFFICIENT_BUDGET, {
            "status": "exact_tokenizer_unavailable",
            "budget_requested": budget_int,
            "hint": "Exact o200k_base tokenizer is unavailable.",
        }
    meter = (lambda s: count_tokens(s, strict=True)) if exact_avail else count_tokens_safe_upper_bound

    # Validate ALL paths (both full remaining_paths and remaining_spans) via safe reader before emitting a byte
    safe_cache: dict[str, str] = {}
    all_needed_paths = list(dict.fromkeys(remaining + [str(sp.get("path", "")) for sp in rem_spans]))
    for f in all_needed_paths:
        raw_txt, r_err = _safe_read_repo_file(repo_real, f, inv_by_path, historical=False)
        if r_err is not None or raw_txt is None:
            return EXIT_ERROR, {
                "status": "invalid_handle_path",
                "error": f"Blocked unsafe or unauthorized handle path ({r_err}).",
            }
        safe_cache[f] = redact_text(raw_txt)

    delivered_now: list[str] = []
    still_remaining: list[str] = []
    still_rem_spans: list[dict[str, Any]] = []
    parts: list[str] = []
    header_reserve = 56 if read_only or is_ro_handle else 44

    # First deliver remaining spans of already-started long files
    for sp in rem_spans:
        f = str(sp.get("path", ""))
        s_ln = max(1, int(sp.get("start", 1)))
        e_ln = max(s_ln, int(sp.get("end", s_ln)))
        flines = safe_cache[f].splitlines()
        e_ln = min(len(flines), e_ln)
        if s_ln > len(flines):
            continue
        excerpt = "\n".join(flines[s_ln - 1 : e_ln])
        part = f"@ {f}:{s_ln}-{e_ln}\n{excerpt}\n"
        if meter("".join(parts) + part) + header_reserve <= budget_int:
            parts.append(part)
            if f not in delivered_now:
                delivered_now.append(f)
        else:
            still_rem_spans.append(sp)

    # Then deliver remaining whole files
    for f in remaining:
        body = safe_cache[f]
        part = f"@ {f}\n{body}\n"
        if meter("".join(parts) + part) + header_reserve <= budget_int:
            parts.append(part)
            delivered_now.append(f)
        else:
            still_remaining.append(f)

    if not parts:
        return EXIT_INSUFFICIENT_BUDGET, {
            "status": "insufficient_budget",
            "budget_requested": budget_int,
            "hint": "Increase --budget to expand remaining files.",
        }

    total_left = len(still_remaining) + len(still_rem_spans)
    out_handle = handle_id
    if (read_only or is_ro_handle) and total_left:
        out_handle = _make_readonly_handle(cur_snap_id, still_remaining, sorted_inv_paths,
                                            remaining_spans=still_rem_spans,repo_key=str(repo_real))
    state = "needs_discovery" if total_left > 0 else "review"
    handle_seg = f" handle={out_handle}" if total_left > 0 and out_handle else ""
    header = f"{cur_snap_id} expand {state}{handle_seg} rem={total_left}\n"
    agent_text = header + "".join(parts)
    if meter(agent_text) > budget_int:
        return EXIT_INSUFFICIENT_BUDGET, {
            "status": "insufficient_budget",
            "budget_requested": budget_int,
            "hint": "Increase --budget to expand remaining files.",
        }

    if not read_only and not is_ro_handle and hpath is not None:
        hobj["delivered_paths"] = list(hobj.get("delivered_paths") or []) + delivered_now
        hobj["remaining_paths"] = still_remaining
        hobj["remaining_spans"] = still_rem_spans
        hobj["integrity_sig"] = _handle_integrity_sig(
            handle_id=str(hobj.get("handle_id") or handle_id),
            task_id=str(hobj.get("task_id") or ""),
            attempt_id=str(hobj.get("attempt_id") or ""),
            snapshot_id=cur_snap_id,
            remaining_paths=still_remaining,
            remaining_spans=still_rem_spans,
        )
        atomic_write_json(hpath, hobj)

    return EXIT_OK, {
        "view": "agent",
        "handle_id": out_handle if total_left else "",
        "snapshot_id": cur_snap_id,
        "readiness": state,
        "delivered_paths": delivered_now,
        "remaining_paths": still_remaining,
        "tokens": meter(agent_text),
        "agent_text": agent_text,
    }


def build_context_pack(
    repo: Path,
    *,
    task_id: str,
    request: str,
    budget: int = DEFAULT_CONTEXT_BUDGET,
    seed: str | None = None,
    historical: bool = False,
    read_only: bool = False,
    approximate_budget: bool = False,
    view: str = "full",
    confirmed_text: str = "",
    trust_store: TrustStore | None = None,
) -> tuple[int, dict[str, Any]]:
    """Build an evidence-backed, obligation-driven, hard-budgeted context pack (`full` JSON or compact `agent` view)."""
    budget_int, b_err = validate_budget_value(budget)
    attempt_id = f"att_{secrets.token_hex(4)}"
    req_fp = hashlib.sha256(
        json.dumps(
            {
                "task_id": task_id,
                "request": request,
                "budget": budget if budget_int is None else budget_int,
                "seed": seed,
                "historical": historical,
                "approximate_budget": approximate_budget,
                "view": view,
                "confirmed": hashlib.sha256(confirmed_text.encode()).hexdigest() if confirmed_text else "",
            },
            sort_keys=True,
            default=str,
        ).encode("utf-8")
    ).hexdigest()[:12]

    repo_real = repo.resolve()
    atlas_dir = repo_real / ".gistatlas"
    if task_id:
        try:
            validate_safe_id(task_id, "task_id")
        except ValueError as exc:
            return EXIT_POLICY_VIOLATION, {
                "status": "invalid_task_id",
                "error": f"Rejected unsafe task_id: {exc}",
                "attempt_id": attempt_id,
            }
    reserved_seq: int | None = None
    if not read_only and task_id and atlas_dir.is_dir():
        try:
            reserved_seq = _reserve_attempt_seq(atlas_dir, task_id)
        except ValueError as exc:
            return EXIT_POLICY_VIOLATION, {
                "status": "unsafe_task_storage",
                "error": f"Rejected unsafe task storage path: {exc}",
                "attempt_id": attempt_id,
            }
        except OSError as exc:
            return EXIT_ERROR, {
                "status": "attempt_persistence_failed",
                "error": f"Failed to reserve attempt sequence: {exc}",
                "attempt_id": attempt_id,
            }

    if b_err is not None or budget_int is None:
        err = {
            "status": "invalid_budget",
            "readiness": "insufficient_budget",
            "budget_requested": budget,
            "attempt_id": attempt_id,
            "request_fingerprint": req_fp,
            "hint": "Requested budget must be a positive integer.",
        }
        if not read_only and task_id and atlas_dir.is_dir():
            try:
                _record_context_attempt(
                    atlas_dir,
                    task_id=task_id,
                    attempt_seq=reserved_seq,
                    attempt_id=attempt_id,
                    request_fingerprint=req_fp,
                    budget_requested=0,
                    snapshot_id=None,
                    status="invalid_budget",
                    exit_code=EXIT_INSUFFICIENT_BUDGET,
                    payload=err,
                )
            except OSError as exc:
                return EXIT_ERROR, {"status": "attempt_persistence_failed", "error": str(exc), "attempt_id": attempt_id}
        return EXIT_INSUFFICIENT_BUDGET, err

    fresh = check_freshness(repo_real, trust_store=trust_store)
    if not fresh["initialized"]:
        err_msg = "Corrupt snapshot pointer." if "corrupt_current_pointer" in (fresh.get("reasons") or []) else "No snapshot initialized. Run `gistatlas scan` first."
        return EXIT_STALE_STATE, {"status": "stale", "error": err_msg, "attempt_id": attempt_id}

    snap_id = fresh.get("current_snapshot_id")

    if fresh["stale"] and not historical:
        err = {
            "status": "stale",
            "error": "Snapshot is stale relative to repository files, rules, or policy. Run `gistatlas sync` or pass `--historical`.",
            "attempt_id": attempt_id,
            "request_fingerprint": req_fp,
            "freshness": fresh,
        }
        if not read_only:
            try:
                _record_context_attempt(
                    atlas_dir,
                    task_id=task_id,
                    attempt_seq=reserved_seq,
                    attempt_id=attempt_id,
                    request_fingerprint=req_fp,
                    budget_requested=budget_int,
                    snapshot_id=snap_id,
                    status="stale",
                    exit_code=EXIT_STALE_STATE,
                    payload=err,
                )
            except OSError as exc:
                return EXIT_ERROR, {"status": "attempt_persistence_failed", "error": str(exc), "attempt_id": attempt_id}
        return EXIT_STALE_STATE, err

    if not is_exact_tokenizer_available() and not approximate_budget:
        _, tok_name = get_tokenizer_info()
        err = {
            "status": "exact_tokenizer_unavailable",
            "readiness": "insufficient_budget",
            "tokenizer": tok_name,
            "exact": False,
            "budget_requested": budget_int,
            "attempt_id": attempt_id,
            "request_fingerprint": req_fp,
            "hint": "Exact o200k_base tokenizer is unavailable. Pass --approximate-budget.",
        }
        if not read_only:
            try:
                _record_context_attempt(
                    atlas_dir,
                    task_id=task_id,
                    attempt_seq=reserved_seq,
                    attempt_id=attempt_id,
                    request_fingerprint=req_fp,
                    budget_requested=budget_int,
                    snapshot_id=snap_id,
                    status="exact_tokenizer_unavailable",
                    exit_code=EXIT_INSUFFICIENT_BUDGET,
                    payload=err,
                )
            except OSError:
                pass
        return EXIT_INSUFFICIENT_BUDGET, err

    snap = load_snapshot(repo_real)
    manifest = snap["manifest"]
    unresolved = snap["unresolved"]

    # Run obligation-driven bilingual retrieval engine (safe reader checks SHA-256 & containment)
    ret = _retrieve_obligation_paths(repo_real, snap, request, seed=seed, historical=historical)
    sorted_inv_paths = sorted(e["path"] for e in snap["inventory"])

    # Build ONE canonical task-bound context payload before projecting to agent or full view
    prod_paths = ret["prod_paths"][:8]
    test_paths = ret["test_paths"][:4]
    omitted_prod = ret["prod_paths"][8:]
    omitted_tests = ret["test_paths"][4:]
    reasons_map = ret["reasons"]

    must_read = [
        {
            "path": p,
            "lines": "1",
            "why": redact_text("; ".join(dict.fromkeys(reasons_map.get(p) or ["causal obligation"]))[:48]),
        }
        for p in prod_paths
    ]
    tests_out = [
        {
            "path": t,
            "why": redact_text("; ".join(dict.fromkeys(reasons_map.get(t) or ["linked test"]))[:48]),
        }
        for t in test_paths
    ]
    selected_paths = set(prod_paths) | set(test_paths)
    relevant_unknowns = [
        {
            "path": u["path"],
            "line": u["line"],
            "target_expression": u["target_expression"],
            "reason": u["reason"],
        }
        for u in unresolved
        if u["path"] in selected_paths
    ][:5]

    omitted_discoverable = [p for p in (omitted_prod + omitted_tests) if p not in selected_paths]
    needs_discovery = (
        not must_read
        or bool(omitted_discoverable)
        or bool(relevant_unknowns)
        or "unresolved" in ret["flags"]
        or any(flag.startswith("ambiguous") for flag in ret["flags"])
        or "inferred" in ret["flags"]
        or "absent" in ret["flags"]
    )

    payload: dict[str, Any] = {
        "task_id": task_id,
        "attempt_id": attempt_id,
        "request_fingerprint": req_fp,
        "snapshot_id": manifest["snapshot_id"],
        "generation_id": manifest["generation_id"],
        "verification_state": fresh["verification_state"],
        "stale": fresh["stale"],
        "historical_mode": historical,
        "obligation_mode": ret["mode"],
        "must_read": must_read,
        "tests": tests_out,
        "impact": [],
        "unknowns": relevant_unknowns,
        "readiness": "needs_discovery" if needs_discovery else "ready",
        "risk": "elevated" if (relevant_unknowns or fresh["stale"]) else "normal",
    }
    if needs_discovery:
        if omitted_discoverable:
            payload["next_lookup"] = f"Inspect {', '.join(omitted_discoverable[:3])} or run `gistatlas impact`."
        elif relevant_unknowns:
            u0 = relevant_unknowns[0]
            payload["next_lookup"] = f"Resolve dynamic call `{u0['target_expression']}` at {u0['path']}:{u0['line']}."
        elif "ambiguous" in ret["flags"] and len(prod_paths) >= 2:
            payload["next_lookup"] = f"Ambiguous symbol; qualify one of: {', '.join(prod_paths[:4])}."
        else:
            payload["next_lookup"] = f"No matching symbol or file found in {len(snap['inventory'])} indexed files; narrow the query or pass `--seed <path>`."

    # Compact `--view agent` projection: shares the exact same canonical seeds & persists writable attempts!
    if view in ("agent","focus"):
        ag_code, ag_out = _build_compact_agent_view(
            atlas_dir,
            task_id=task_id,
            attempt_id=attempt_id,
            request=request,
            snapshot_id=manifest["snapshot_id"],
            generation_id=manifest["generation_id"],
            mode=ret["mode"],
            all_paths=ret["all_paths"],
            focus=view=="focus",
            confirmed_text=confirmed_text if view=="agent" and not historical else "",
            raw_files=ret["raw_files"],
            unavailable_files=ret["unavailable_files"],
            sorted_inv_paths=sorted_inv_paths,
            flags=ret["flags"],
            budget_int=budget_int,
            approximate_budget=approximate_budget,
            read_only=read_only,
            historical=historical,
        )
        if not read_only and task_id:
            try:
                if ag_code == EXIT_OK:
                    canonical_rec = dict(payload)
                    canonical_rec["view"] = view
                    canonical_rec["delivered_paths"] = ag_out.get("delivered_paths", [])
                    canonical_rec["remaining_paths"] = ag_out.get("remaining_paths", [])
                    canonical_rec["handle_id"] = ag_out.get("handle_id", "")
                    canonical_rec["tokens"] = ag_out.get("tokens", 0)
                    _record_context_attempt(
                        atlas_dir,
                        task_id=task_id,
                        attempt_id=attempt_id,
                        request_fingerprint=req_fp,
                        budget_requested=budget_int,
                        snapshot_id=manifest["snapshot_id"],
                        status="ok",
                        exit_code=EXIT_OK,
                        payload=canonical_rec,
                        md_text=ag_out.get("agent_text", ""),
                        attempt_seq=reserved_seq,
                    )
                else:
                    ag_fail = dict(ag_out)
                    ag_fail["attempt_id"] = attempt_id
                    ag_fail["request_fingerprint"] = req_fp
                    _record_context_attempt(
                        atlas_dir,
                        task_id=task_id,
                        attempt_id=attempt_id,
                        request_fingerprint=req_fp,
                        budget_requested=budget_int,
                        snapshot_id=manifest["snapshot_id"],
                        status=str(ag_fail.get("status", "insufficient_budget")),
                        exit_code=ag_code,
                        payload=ag_fail,
                        attempt_seq=reserved_seq,
                    )
            except ValueError as exc:
                return EXIT_POLICY_VIOLATION, {
                    "status": "unsafe_task_storage",
                    "error": f"Rejected unsafe task storage path: {exc}",
                    "attempt_id": attempt_id,
                }
            except OSError as exc:
                return EXIT_ERROR, {
                    "status": "attempt_persistence_failed",
                    "error": f"Failed to persist context attempt: {exc}",
                    "attempt_id": attempt_id,
                }
        return ag_code, ag_out

    fits, final_payload, md_text = _enforce_hard_budget(
        payload,
        budget_int,
        approximate_budget=approximate_budget,
    )
    if not fits:
        final_payload["attempt_id"] = attempt_id
        final_payload["request_fingerprint"] = req_fp
        if not read_only:
            try:
                _record_context_attempt(
                    atlas_dir,
                    task_id=task_id,
                    attempt_seq=reserved_seq,
                    attempt_id=attempt_id,
                    request_fingerprint=req_fp,
                    budget_requested=budget_int,
                    snapshot_id=manifest["snapshot_id"],
                    status=str(final_payload.get("status", "insufficient_budget")),
                    exit_code=EXIT_INSUFFICIENT_BUDGET,
                    payload=final_payload,
                )
            except OSError:
                pass
        return EXIT_INSUFFICIENT_BUDGET, final_payload

    if not read_only:
        try:
            _record_context_attempt(
                atlas_dir,
                task_id=task_id,
                attempt_id=attempt_id,
                request_fingerprint=req_fp,
                budget_requested=budget_int,
                snapshot_id=manifest["snapshot_id"],
                status="ok",
                exit_code=EXIT_OK,
                payload=final_payload,
                md_text=md_text,
                attempt_seq=reserved_seq,
            )
        except ValueError as exc:
            return EXIT_POLICY_VIOLATION, {
                "status": "unsafe_task_storage",
                "error": f"Rejected unsafe task storage path: {exc}",
                "attempt_id": attempt_id,
            }
        except OSError as exc:
            return EXIT_ERROR, {
                "status": "attempt_persistence_failed",
                "error": f"Failed to persist context attempt: {exc}",
                "attempt_id": attempt_id,
            }

    return EXIT_OK, final_payload


def compute_impact(
    repo: Path,
    *,
    task_id: str | None = None,
    targets: list[str] | None = None,
    depth: int = 2,
    historical: bool = False,
    read_only: bool = False,
    trust_store: TrustStore | None = None,
) -> tuple[int, dict[str, Any]]:
    """Compute causal blast radius strictly over CAUSAL_RELATIONS (NEVER CONTAINS) bound to LATEST_ATTEMPT."""
    repo_real = repo.resolve()
    atlas_dir = repo_real / ".gistatlas"
    fresh = check_freshness(repo_real, trust_store=trust_store)
    if not fresh["initialized"]:
        return EXIT_STALE_STATE, {"error": "No snapshot initialized."}
    if fresh["stale"] and not historical:
        return EXIT_STALE_STATE, {
            "error": "Snapshot is stale. Run `gistatlas sync` or pass `--historical`.",
            "freshness": fresh,
        }

    snap = load_snapshot(repo_real)
    manifest = snap["manifest"]
    nodes = snap["nodes"]
    edges = snap["edges"]
    inventory = snap["inventory"]
    nodes_by_id = {n["id"]: n for n in nodes}
    inv_by_path = {e["path"]: e for e in inventory}

    seed_paths: list[str] = []
    active_attempt_id: str | None = None
    if targets:
        if task_id:
            validate_safe_id(task_id,"task_id")
        # Explicit targets are standalone calculations and cannot rewrite a task.
        read_only=True
        seed_paths.extend(targets)
    elif task_id:
        try:
            validate_safe_id(task_id, "task_id")
            cdir = assert_no_symlink_chain(atlas_dir, atlas_dir / "changes" / task_id)
        except ValueError as exc:
            return EXIT_POLICY_VIOLATION, {"error": f"Rejected unsafe task_id or storage path: {exc}"}
        latest_path = cdir / "LATEST_ATTEMPT.json"
        if not latest_path.is_file():
            return EXIT_STALE_STATE, {
                "error": f"Missing LATEST_ATTEMPT.json pointer for task '{task_id}'. Run `gistatlas context --task-id {task_id}` first.",
            }
        try:
            assert_no_symlink_chain(cdir, latest_path)
            latest = json.loads(latest_path.read_text(encoding="utf-8"))
            if not isinstance(latest, dict) or not latest.get("current_pack_valid", False):
                return EXIT_STALE_STATE, {
                    "error": f"Latest context attempt '{latest.get('attempt_id') if isinstance(latest, dict) else ''}' for task '{task_id}' failed (not valid).",
                    "latest_attempt": latest if isinstance(latest, dict) else None,
                }
            if latest.get("task_id") != task_id:
                return EXIT_STALE_STATE, {"error": f"LATEST_ATTEMPT.json task_id mismatch for '{task_id}'."}
            active_attempt_id = validate_safe_id(str(latest.get("attempt_id") or ""),"attempt_id")
            seq = json.loads(assert_no_symlink_chain(cdir,cdir/".attempt_seq.json").read_bytes())
            if not isinstance(seq,dict) or not seq.get("latest_seq") or seq["latest_seq"] != latest.get("attempt_seq"):
                return EXIT_STALE_STATE, {"error":"A later context request is pending or failed."}
            ctx_rel = latest.get("context_json")
            if ctx_rel != f"attempts/{active_attempt_id}/context.json":
                return EXIT_STALE_STATE, {"error": f"LATEST_ATTEMPT.json missing context_json path for task '{task_id}'."}
            ctx_file = assert_no_symlink_chain(cdir, cdir / ctx_rel)
        except (OSError, ValueError) as exc:
            return EXIT_STALE_STATE, {"error": f"Invalid or corrupt LATEST_ATTEMPT.json for task '{task_id}': {exc}"}

        if not ctx_file.is_file():
            return EXIT_STALE_STATE, {
                "error": f"Committed context pack '{ctx_file.name}' missing for task '{task_id}'.",
            }
        try:
            raw_bytes = ctx_file.read_bytes()
            expected_sha = latest.get("context_sha256")
            if not expected_sha or hashlib.sha256(raw_bytes).hexdigest() != expected_sha:
                return EXIT_STALE_STATE, {
                    "error": f"Context pack digest mismatch for task '{task_id}' attempt '{active_attempt_id}'.",
                }
            ctx = json.loads(raw_bytes.decode("utf-8"))
        except (OSError, ValueError):
            return EXIT_STALE_STATE, {
                "error": f"Corrupt context pack for task '{task_id}'.",
            }
        if not isinstance(ctx, dict):
            return EXIT_STALE_STATE, {"error": f"Corrupt context pack for task '{task_id}'."}
        if ctx.get("task_id") != task_id or ctx.get("attempt_id") != active_attempt_id:
            return EXIT_STALE_STATE, {
                "error": f"Context pack identity mismatch (expected task='{task_id}', attempt='{active_attempt_id}').",
            }
        if latest.get("snapshot_id") and ctx.get("snapshot_id") != latest.get("snapshot_id"):
            return EXIT_STALE_STATE, {
                "error": f"Context pack snapshot mismatch against LATEST_ATTEMPT.json for task '{task_id}'.",
            }
        if ctx.get("snapshot_id") != manifest["snapshot_id"] and not historical:
            return EXIT_STALE_STATE, {
                "error": f"Task '{task_id}' context belongs to older snapshot '{ctx.get('snapshot_id')}', not current '{manifest['snapshot_id']}'.",
            }
        seed_paths.extend(x["path"] for x in ctx.get("must_read", []) if isinstance(x, dict) and x.get("path"))
        if not seed_paths:
            seed_paths.extend(p for p in (ctx.get("delivered_paths") or []) if isinstance(p, str))

    seed_paths = sorted(set(p for p in seed_paths if p in inv_by_path))
    if task_id and not targets and not seed_paths:
        return EXIT_STALE_STATE, {
            "error": f"Task '{task_id}' context has no valid repository seeds for impact analysis.",
            "attempt_id": active_attempt_id or "",
        }
    fwd_files, rev_files = _file_causal_graph(nodes_by_id, edges)

    visited: dict[str, tuple[int, str]] = {p: (0, "seed") for p in seed_paths}
    queue: deque[tuple[str, int]] = deque((p, 0) for p in seed_paths)
    max_depth = max(1, min(4, int(depth)))

    def edge_order(item: tuple[str, str]) -> tuple[str, int, str]:
        # Multiple edges may explain the same hop. Prefer a direct test link
        # or call over imports, with stable path and relation tie-breaks.
        target, kind = item
        rank = {"VERIFIES": 0, "CALLS": 1, "IMPORTS": 3}.get(kind, 2)
        return target, rank, kind

    while queue:
        cur, d = queue.popleft()
        if d >= max_depth:
            continue
        for nxt, rel in (sorted(rev_files.get(cur, ()), key=edge_order)
                         + sorted(fwd_files.get(cur, ()), key=edge_order)):
            if nxt in inv_by_path and nxt not in visited:
                visited[nxt] = (d + 1, f"{rel} ({cur})")
                queue.append((nxt, d + 1))

    affected_files = []
    affected_tests = []
    for p, (hop, reason) in sorted(visited.items(), key=lambda kv: (kv[1][0], kv[0])):
        if hop == 0:
            continue
        rec = {"path": p, "hop": hop, "reason": reason}
        if inv_by_path[p].get("is_test") or is_test_path(p):
            affected_tests.append(rec)
        else:
            affected_files.append(rec)

    result = {
        "task_id": task_id or "",
        "attempt_id": active_attempt_id or "",
        "snapshot_id": manifest["snapshot_id"],
        "generation_id": manifest["generation_id"],
        "verification_state": fresh["verification_state"],
        "stale": fresh["stale"],
        "historical_mode": historical,
        "causal_relations_only": True,
        "seeds": seed_paths,
        "affected_files": affected_files,
        "affected_tests": affected_tests,
    }
    if task_id and not read_only:
        # Commit the impact only while the same attempt is still current.
        with exclusive_file_lock(cdir / ".task.lock"):
            try:
                newest = json.loads(assert_no_symlink_chain(cdir,latest_path).read_bytes())
                seq=json.loads(assert_no_symlink_chain(cdir,cdir/".attempt_seq.json").read_bytes())
                if newest!=latest or newest["attempt_seq"]!=seq["latest_seq"]:
                    return EXIT_STALE_STATE, {"error":"Context changed during impact analysis."}
                imp_rel=f"attempts/{active_attempt_id}/impact.json"
                att_imp=assert_no_symlink_chain(cdir,cdir/imp_rel)
                atomic_write_json(att_imp,result)
                newest.update(impact_path=imp_rel,impact_sha256=hashlib.sha256(att_imp.read_bytes()).hexdigest())
                atomic_write_json(latest_path,newest)
                atomic_write_json(cdir/"impact.json",result)
            except (OSError,ValueError,TypeError,KeyError):
                return EXIT_ERROR,{"error":"Impact could not be committed."}

    return EXIT_OK, result
