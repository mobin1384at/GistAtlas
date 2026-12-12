"""Parsers for SQL migrations, Docker Compose, GitHub Actions, JSON/TOML configs, and JSON i18n locales."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any
import yaml

from gistatlas.graph.model import FileParseResult
from gistatlas.parsers.base import ParseBuilder

_SQL_CREATE_RE = re.compile(r"""CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?\s*\(""", re.IGNORECASE)
_SQL_FK_RE = re.compile(r"""FOREIGN\s+KEY\s*\([^)]+\)\s*REFERENCES\s+[`"']?([A-Za-z_][A-Za-z0-9_]*)[`"']?""", re.IGNORECASE)


def _line_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def parse_sql(path: str, text: str, sha256: str) -> FileParseResult:
    b = ParseBuilder(path, "sql", sha256, text)
    b.add_node("file", Path(path).name, path, 1, max(1, len(b.lines)), claim=f"SQL file {path}")

    for m in _SQL_CREATE_RE.finditer(text):
        tbl = m.group(1)
        start_line = _line_at(text, m.start())
        # Find closing paren of CREATE TABLE
        depth = 0
        end_idx = len(text) - 1
        for i in range(m.end() - 1, len(text)):
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
                if depth == 0:
                    end_idx = i
                    break
        tbl_q = f"db.{tbl}"
        tnid = b.add_node("table", tbl, tbl_q, start_line, _line_at(text, end_idx), path="", claim=f"SQL table {tbl_q}")
        body = text[m.end():end_idx]
        for fk in _SQL_FK_RE.finditer(body):
            ref = fk.group(1)
            fk_line = _line_at(text, m.end() + fk.start())
            ref_q = f"db.{ref}"
            rnid = b.add_node("table", ref, ref_q, fk_line, fk_line, path="", claim=f"Referenced table {ref_q}")
            b.add_edge(tnid, rnid, "FOREIGN_KEY_TO", fk_line, fk_line, f"{tbl_q} foreign key to {ref_q}")
    return b.build(status="parsed_ok")


def parse_yaml(path: str, text: str, sha256: str) -> FileParseResult:
    b = ParseBuilder(path, "yaml", sha256, text)
    b.add_node("file", Path(path).name, path, 1, max(1, len(b.lines)), claim=f"YAML file {path}")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return b.build(status="parse_error", error_message=str(exc))

    if not isinstance(data, dict):
        return b.build(status="parsed_ok")

    fname = Path(path).name.lower()
    # docker-compose.yml
    if "compose" in fname and isinstance(data.get("services"), dict):
        svc_nids: dict[str, str] = {}
        for svc_name, svc_cfg in data["services"].items():
            line = 1
            for idx, ln in enumerate(b.lines, 1):
                if re.match(rf"^\s+{re.escape(str(svc_name))}\s*:", ln):
                    line = idx
                    break
            infra_q = f"infra:{svc_name}"
            snid = b.add_node("runtime_component", str(svc_name), infra_q, line, line, claim=f"Compose service {svc_name}")
            svc_nids[str(svc_name)] = snid
            b.add_pending("$repo", "repository", infra_q, "runtime_component", "DEPLOYS", line, line, f"Deploys {infra_q}")

        for svc_name, svc_cfg in data["services"].items():
            if not isinstance(svc_cfg, dict):
                continue
            deps = svc_cfg.get("depends_on")
            dep_list = list(deps.keys()) if isinstance(deps, dict) else (deps if isinstance(deps, list) else [])
            for dep in dep_list:
                dep_line = 1
                in_svc = False
                for idx, ln in enumerate(b.lines, 1):
                    if re.match(rf"^\s+{re.escape(str(svc_name))}\s*:", ln):
                        in_svc = True
                    elif in_svc and re.search(rf"\b{re.escape(str(dep))}\b", ln):
                        dep_line = idx
                        break
                b.add_pending(
                    f"infra:{svc_name}",
                    "runtime_component",
                    f"infra:{dep}",
                    "runtime_component",
                    "DEPENDS_ON",
                    dep_line,
                    dep_line,
                    f"infra:{svc_name} depends on infra:{dep}",
                )

    # GitHub Actions workflows
    if path.startswith(".github/workflows/"):
        wf_name = str(data.get("name") or Path(path).stem)
        wf_line = 1
        for idx, ln in enumerate(b.lines, 1):
            if ln.strip().startswith("name:"):
                wf_line = idx
                break
        infra_q = f"infra:{wf_name}"
        b.add_node("runtime_component", wf_name, infra_q, wf_line, wf_line, claim=f"CI workflow {wf_name}")
        b.add_pending("$repo", "repository", infra_q, "runtime_component", "DEPLOYS", wf_line, wf_line, f"CI workflow {infra_q}")

    return b.build(status="parsed_ok")


def parse_json(path: str, text: str, sha256: str) -> FileParseResult:
    b = ParseBuilder(path, "json", sha256, text)
    b.add_node("file", Path(path).name, path, 1, max(1, len(b.lines)), claim=f"JSON file {path}")
    try:
        data = json.loads(text)
    except ValueError as exc:
        return b.build(status="parse_error", error_message=str(exc))

    # Detect locale JSON files: locales/fa.json, i18n/en.json, lang/fa.json, web/locales/fa.json
    loc_m = re.search(r"""(?:^|/)(?:locales|lang|i18n)/([A-Za-z0-9_-]+)\.json$""", path)
    if loc_m and isinstance(data, dict):
        locale = loc_m.group(1)

        def walk_dict(prefix: str, obj: dict[str, Any]) -> None:
            for k, v in obj.items():
                full_key = f"{prefix}.{k}" if prefix else str(k)
                if isinstance(v, dict):
                    walk_dict(full_key, v)
                elif isinstance(v, str):
                    line = 1
                    for idx, ln in enumerate(b.lines, 1):
                        if f'"{k}"' in ln:
                            line = idx
                            break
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
                            "text": v,
                            "translations": {locale: v},
                            "per_locale": {
                                locale: {"text": v, "path": path, "start_line": line, "end_line": line}
                            },
                        },
                    )

        walk_dict("", data)

    # Detect API contract JSON files (contracts/rest.json)
    if "contract" in path.lower() and isinstance(data, dict):
        for k in data.keys():
            m = re.match(r"^(GET|POST|PUT|PATCH|DELETE)\s+(/\S+)$", str(k).strip())
            if m:
                route_q = f"http_api:{m.group(1)} {m.group(2)}"
                b.add_node("contract", str(k), f"contract:{k}", 1, max(1, len(b.lines)), claim=f"API contract {k}")
                b.add_pending(f"contract:{k}", "contract", route_q, "route", "DEPENDS_ON", 1, 1, f"Contract for {route_q}")

    return b.build(status="parsed_ok")


def parse_generic_text(path: str, language: str, text: str, sha256: str) -> FileParseResult:
    b = ParseBuilder(path, language, sha256, text)
    b.add_node("file", Path(path).name, path, 1, max(1, len(b.lines)), claim=f"{language} file {path}")
    return b.build(status="parsed_ok")
