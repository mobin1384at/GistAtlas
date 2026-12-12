"""Lifecycle workflow: generation freshness, durable change plans, canonical test-ID verification, scoped release authority, and handoff."""

from __future__ import annotations

from datetime import datetime, timezone
from gistatlas.locking import exclusive_file_lock
from gistatlas.security import assert_no_symlink_chain, safe_mkdir_confined, validate_safe_id
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any

from gistatlas.constants import (
    EXIT_OK,
    EXIT_STALE_STATE,
    EXIT_UNTRUSTED_CONFIG,
    EXIT_VERIFICATION_FAILED,
)
from gistatlas.graph.store import atomic_write_json, load_snapshot
from gistatlas.inventory import scan_inventory
from gistatlas.policy import (
    TrustStore,
    compute_rules_fingerprint,
    load_policy,
    redact_text,
    safe_git_run,
    sha256_json,
)

# Built-in safe verification profiles (never read arbitrary shell commands from untrusted repo config!)
BUILTIN_VERIFY_PROFILES: dict[str, list[str]] = {
    "python-unittest": [sys.executable, "-m", "unittest", "discover", "-s", ".", "-p", "test*.py", "-v"],
    "pytest": [sys.executable, "-m", "pytest", "-v"],
    "node-test": ["node", "--test"],
}

# Explicit allowlist for runner subprocess environments (aligned with security documentation, F02)
ALLOWED_RUNNER_ENV_KEYS: frozenset[str] = frozenset({
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "COMSPEC",
    "TERM",
    "VIRTUAL_ENV",
    "PYTHONUTF8",
    "PYTHONUSERBASE",
    "NO_COLOR",
})

REQUIRED_RECEIPT_KEYS: frozenset[str] = frozenset({
    "verification_kind",
    "scope_key",
    "generation_id",
    "snapshot_id",
    "passed",
    "verified_at",
    "profile",
    "returncode",
})


def _safe_runner_env(repo_root: Path | None = None) -> dict[str, str]:
    """Return a strict allowlisted environment for test runner subprocesses (F02)."""
    env: dict[str, str] = {}
    for k in ALLOWED_RUNNER_ENV_KEYS:
        if k == "PYTHONPATH":
            continue
        val = os.environ.get(k)
        if val is not None:
            env[k] = val
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if repo_root is not None:
        env["PYTHONPATH"] = str(repo_root)
    return env


def _get_git_head(repo_real: Path) -> str:
    """Return current git HEAD commit SHA when inside a git repository, else empty string."""
    if not (repo_real / ".git").exists():
        return ""
    try:
        res = safe_git_run(repo_real, ["rev-parse", "HEAD"])
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return ""


def _scope_dir(atlas_dir: Path, scope_key: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", scope_key).strip("_") or "repo"
    return atlas_dir / "scopes" / safe


def _compute_plan_hash(plan_obj: dict[str, Any]) -> str:
    """Recompute the canonical normalized plan hash directly from live plan fields."""
    return sha256_json({
        "task_id": str(plan_obj.get("task_id") or ""),
        "planned_paths": sorted({str(x) for x in (plan_obj.get("planned_paths") or [])}),
        "planned_tests": sorted({str(x) for x in (plan_obj.get("planned_tests") or [])}),
        "base_generation_id": str(plan_obj.get("base_generation_id") or ""),
    })


def _read_active_plans_registry(atlas_dir: Path) -> dict[str, Any]:
    reg_path = atlas_dir / "ACTIVE_PLANS.json"
    if not reg_path.is_file():
        return {"active_tasks": {}, "_corrupt": False}
    try:
        obj = json.loads(reg_path.read_text(encoding="utf-8"))
        if isinstance(obj, dict) and isinstance(obj.get("active_tasks"), dict):
            return {"active_tasks": obj["active_tasks"], "_corrupt": False}
        return {"active_tasks": {}, "_corrupt": True}
    except (OSError, ValueError):
        return {"active_tasks": {}, "_corrupt": True}


def _write_active_plans_registry(atlas_dir: Path, active_tasks: dict[str, Any]) -> None:
    atomic_write_json(
        atlas_dir / "ACTIVE_PLANS.json",
        {
            "active_tasks": active_tasks,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        },
    )


def _discover_active_plans(atlas_dir: Path) -> tuple[list[dict[str, Any]], list[str]]:
    """Discover all durable active change plans across generations, flagging missing/corrupt registered plans."""
    plans_by_id: dict[str, dict[str, Any]] = {}
    errors: list[str] = []

    reg = _read_active_plans_registry(atlas_dir)
    if reg.get("_corrupt"):
        errors.append("corrupt_active_plans_registry")
    reg_tasks: dict[str, Any] = reg.get("active_tasks") or {}

    # 1. Inspect registered active plans (missing or corrupt files MUST block fallback to repo scope)
    for tid, meta in sorted(reg_tasks.items()):
        if not isinstance(meta, dict):
            errors.append(f"corrupt_active_plan_entry:{tid}")
            continue
        if meta.get("status", "active") != "active":
            continue
        pfile = atlas_dir / "changes" / tid / "plan.json"
        if not pfile.is_file():
            errors.append(f"active_task_plan_deleted:{tid}")
            continue
        try:
            obj = json.loads(pfile.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            errors.append(f"corrupt_task_plan:{tid}")
            continue
        if not isinstance(obj, dict) or obj.get("task_id") != tid:
            errors.append(f"corrupt_task_plan:{tid}")
            continue
        if obj.get("status", "active") in {"closed", "superseded"}:
            continue
        plans_by_id[tid] = obj

    # 2. Also discover any active plans on disk under changes/*/plan.json not yet in registry
    changes_dir = atlas_dir / "changes"
    if changes_dir.is_dir():
        for pfile in sorted(changes_dir.glob("*/plan.json")):
            tid = pfile.parent.name
            if tid in plans_by_id:
                continue
            if tid in reg_tasks and isinstance(reg_tasks[tid], dict) and reg_tasks[tid].get("status") in {"closed", "superseded"}:
                continue
            try:
                obj = json.loads(pfile.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                errors.append(f"corrupt_task_plan:{tid}")
                continue
            if not isinstance(obj, dict) or not obj.get("task_id"):
                continue
            if obj.get("status", "active") in {"closed", "superseded"}:
                continue
            plans_by_id[str(obj["task_id"])] = obj

    return [plans_by_id[k] for k in sorted(plans_by_id)], list(dict.fromkeys(errors))


def _resolve_active_scope(
    atlas_dir: Path,
    current_gen_id: str | None,
    requested_task_id: str | None = None,
) -> dict[str, Any]:
    """Resolve authoritative release scope deterministically with durable active-plan lifecycle.

    - Active plans survive source edits and `sync` generation changes until explicitly closed/superseded.
    - Deleted or corrupt registered active plans NEVER fall back to generic `repo` scope.
    """
    if requested_task_id:
        pfile = atlas_dir / "changes" / requested_task_id / "plan.json"
        if not pfile.is_file():
            return {
                "scope_key": f"task:{requested_task_id}",
                "task_id": requested_task_id,
                "plan": None,
                "error": f"unknown_or_missing_task_plan:{requested_task_id}",
                "errors": [f"unknown_or_missing_task_plan:{requested_task_id}"],
                "candidates": [],
            }
        try:
            plan = json.loads(pfile.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {
                "scope_key": f"task:{requested_task_id}",
                "task_id": requested_task_id,
                "plan": None,
                "error": f"corrupt_task_plan:{requested_task_id}",
                "errors": [f"corrupt_task_plan:{requested_task_id}"],
                "candidates": [],
            }
        if not isinstance(plan, dict) or plan.get("task_id") != requested_task_id:
            return {
                "scope_key": f"task:{requested_task_id}",
                "task_id": requested_task_id,
                "plan": None,
                "error": f"corrupt_task_plan:{requested_task_id}",
                "errors": [f"corrupt_task_plan:{requested_task_id}"],
                "candidates": [],
            }
        p_status = str(plan.get("status", "active"))
        if p_status in {"closed", "superseded"}:
            err_code = f"terminal_task_plan:{p_status}:{requested_task_id}"
            return {
                "scope_key": f"task:{requested_task_id}",
                "task_id": requested_task_id,
                "plan": plan,
                "error": err_code,
                "errors": [err_code],
                "candidates": [],
            }
        return {
            "scope_key": f"task:{requested_task_id}",
            "task_id": requested_task_id,
            "plan": plan,
            "error": None,
            "errors": [],
            "candidates": [requested_task_id],
        }

    active_plans, plan_errors = _discover_active_plans(atlas_dir)
    if plan_errors:
        return {
            "scope_key": "blocked",
            "task_id": "",
            "plan": None,
            "error": plan_errors[0],
            "errors": plan_errors,
            "candidates": [p["task_id"] for p in active_plans],
        }
    if len(active_plans) == 0:
        return {
            "scope_key": "repo",
            "task_id": "",
            "plan": None,
            "error": None,
            "errors": [],
            "candidates": [],
        }
    if len(active_plans) == 1:
        pl = active_plans[0]
        return {
            "scope_key": f"task:{pl['task_id']}",
            "task_id": pl["task_id"],
            "plan": pl,
            "error": None,
            "errors": [],
            "candidates": [pl["task_id"]],
        }
    return {
        "scope_key": "ambiguous",
        "task_id": "",
        "plan": None,
        "error": "multiple_active_plans_require_explicit_scope",
        "errors": ["multiple_active_plans_require_explicit_scope"],
        "candidates": [p["task_id"] for p in active_plans],
    }


def _validate_receipt_schema(obj: Any) -> tuple[bool, str]:
    """Validate that an on-disk receipt JSON object is non-empty and structurally complete."""
    if not isinstance(obj, dict) or not obj:
        return False, "empty_or_non_object_receipt"
    missing = [k for k in REQUIRED_RECEIPT_KEYS if k not in obj]
    if missing:
        return False, f"missing_receipt_fields:{','.join(sorted(missing))}"
    if not isinstance(obj.get("passed"), bool):
        return False, "invalid_receipt_passed_type"
    if not isinstance(obj.get("generation_id"), str) or not obj["generation_id"]:
        return False, "invalid_receipt_generation_id"
    if not isinstance(obj.get("snapshot_id"), str) or not obj["snapshot_id"]:
        return False, "invalid_receipt_snapshot_id"
    if not isinstance(obj.get("scope_key"), str) or not obj["scope_key"]:
        return False, "invalid_receipt_scope_key"
    return True, "ok"


def _parse_test_counts(
    profile_name: str,
    stdout: str,
    stderr: str,
    returncode: int = 0,
) -> dict[str, int | None]:
    """Extract structured {discovered, executed, passed, failed, skipped, xfailed, xpassed, deselected} counts reliably."""
    combined = f"{stdout}\n{stderr}"

    m_exp = re.search(r"GISTATLAS_TEST_COUNT=(\d+)", combined)
    if m_exp:
        total = int(m_exp.group(1))
        m_sk = re.search(r"GISTATLAS_TEST_SKIPPED=(\d+)", combined)
        m_fl = re.search(r"GISTATLAS_TEST_FAILED=(\d+)", combined)
        sk = int(m_sk.group(1)) if m_sk else 0
        fl = int(m_fl.group(1)) if m_fl else 0
        ps = max(0, total - fl - sk)
        return {
            "discovered": total,
            "executed": total,
            "passed": ps,
            "failed": fl,
            "skipped": sk,
            "xfailed": 0,
            "xpassed": 0,
            "deselected": 0,
        }

    m_uni = re.search(r"\bRan\s+(\d+)\s+tests?\s+in\b", combined)
    if m_uni:
        total = int(m_uni.group(1))
        fails = sum(int(fm.group(1)) for fm in re.finditer(r"(?:failures|errors)=(\d+)", combined))
        skipped = sum(int(sm.group(1)) for sm in re.finditer(r"skipped=(\d+)", combined))
        xfailed = sum(int(xm.group(1)) for xm in re.finditer(r"expected failures=(\d+)", combined))
        xpassed = sum(int(xpm.group(1)) for xpm in re.finditer(r"unexpected successes=(\d+)", combined))
        passed = max(0, total - fails - skipped - xfailed - xpassed)
        return {
            "discovered": total,
            "executed": total,
            "passed": passed,
            "failed": fails,
            "skipped": skipped + xfailed,
            "xfailed": xfailed,
            "xpassed": xpassed,
            "deselected": 0,
        }

    if re.search(r"\bno tests ran\b|\bcollected\s+0\s+items\b", combined, re.IGNORECASE):
        return {
            "discovered": 0,
            "executed": 0,
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "xfailed": 0,
            "xpassed": 0,
            "deselected": 0,
        }

    # Pytest summary line(s)
    m_p = re.search(r"(\d+)\s+passed", combined)
    m_f = re.search(r"(\d+)\s+failed", combined)
    m_e = re.search(r"(\d+)\s+errors?", combined)
    m_s = re.search(r"(\d+)\s+skipped", combined)
    m_xf = re.search(r"(\d+)\s+xfailed", combined)
    m_xp = re.search(r"(\d+)\s+xpassed", combined)
    m_des = re.search(r"(\d+)\s+deselected", combined)
    if m_p or m_f or m_e or m_s or m_xf or m_xp:
        p = int(m_p.group(1)) if m_p else 0
        f = (int(m_f.group(1)) if m_f else 0) + (int(m_e.group(1)) if m_e else 0)
        xf = int(m_xf.group(1)) if m_xf else 0
        s = (int(m_s.group(1)) if m_s else 0) + xf
        xp = int(m_xp.group(1)) if m_xp else 0
        des = int(m_des.group(1)) if m_des else 0
        tot = p + f + s + xp
        return {
            "discovered": tot + des,
            "executed": tot,
            "passed": p,
            "failed": f,
            "skipped": s,
            "xfailed": xf,
            "xpassed": xp,
            "deselected": des,
        }

    # Node --test (TAP `# tests N` OR Node 20/22/24 spec `ℹ tests N`)
    m_nt = re.search(r"(?:#|ℹ)\s*tests\s+(\d+)", combined)
    if m_nt:
        total = int(m_nt.group(1))
        mp = re.search(r"(?:#|ℹ)\s*pass\s+(\d+)", combined)
        mf = re.search(r"(?:#|ℹ)\s*fail\s+(\d+)", combined)
        ms = re.search(r"(?:#|ℹ)\s*skipped\s+(\d+)", combined)
        mc = re.search(r"(?:#|ℹ)\s*cancelled\s+(\d+)", combined)
        mt = re.search(r"(?:#|ℹ)\s*todo\s+(\d+)", combined)
        return {
            "discovered": total,
            "executed": total,
            "passed": int(mp.group(1)) if mp else 0,
            "failed": (int(mf.group(1)) if mf else 0) + (int(mc.group(1)) if mc else 0),
            "skipped": (int(ms.group(1)) if ms else 0) + (int(mt.group(1)) if mt else 0),
            "xfailed": 0,
            "xpassed": 0,
            "deselected": 0,
        }

    if returncode == 5:
        return {
            "discovered": 0,
            "executed": 0,
            "passed": 0,
            "failed": 0,
            "skipped": 0,
            "xfailed": 0,
            "xpassed": 0,
            "deselected": 0,
        }

    return {
        "discovered": None,
        "executed": None,
        "passed": None,
        "failed": None,
        "skipped": None,
        "xfailed": None,
        "xpassed": None,
        "deselected": None,
    }


def _parse_per_test_outcomes(stdout: str, stderr: str, *, unittest_start_dir: str = ".") -> list[dict[str, str]]:
    """Parse canonical runner-qualified per-test outcomes preserving file, class/suite, function, and space/Unicode param IDs."""
    combined = f"{stdout}\n{stderr}"
    outcomes: list[dict[str, str]] = []
    seen_keys: set[tuple[str, str]] = set()
    sd_prefix = unittest_start_dir.strip("./").replace("\\", "/")

    def _add(tid: str, file_hint: str, module_hint: str, class_hint: str, test_name: str, status: str) -> None:
        tid_clean = tid.replace("\\", "/").lstrip("./").strip()
        f_clean = file_hint.replace("\\", "/").lstrip("./").strip()
        key = (tid_clean, status)
        if key not in seen_keys:
            seen_keys.add(key)
            outcomes.append({
                "id": tid_clean,
                "file_hint": f_clean,
                "module_hint": module_hint,
                "class_hint": class_hint,
                "test_name": test_name,
                "status": status,
            })

    # 1. Explicit structured marker: GISTATLAS_TEST_RESULT=<canonical_id>:<status>
    for m in re.finditer(
        r"GISTATLAS_TEST_RESULT=(.+?)\s*:\s*(passed|failed|skipped|deselected|xfail|xpass)\s*$",
        combined,
        re.IGNORECASE | re.MULTILINE,
    ):
        tid = m.group(1).strip()
        st = m.group(2).lower()
        fhint = tid.split("::")[0] if "::" in tid else (tid if tid.endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".php")) else "")
        parts = tid.split("::")
        chint = parts[1] if len(parts) >= 3 else ""
        tname = parts[-1]
        _add(tid, fhint, "", chint, tname, st)

    # 2. Pytest verbose lines (supports spaces and Unicode inside [...] parameter IDs!)
    pytest_re = re.compile(
        r"^([^\s:]+\.py::.+?)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)(?:\s|$)",
        re.MULTILINE,
    )
    for m in pytest_re.finditer(combined):
        tid = m.group(1).strip()
        raw_st = m.group(2).upper()
        st_map = {
            "PASSED": "passed",
            "FAILED": "failed",
            "ERROR": "failed",
            "SKIPPED": "skipped",
            "XFAIL": "xfail",
            "XPASS": "xpass",
        }
        st = st_map.get(raw_st, "unknown")
        parts = tid.split("::")
        fhint = parts[0]
        mod_hint = fhint[:-3].replace("/", ".") if fhint.endswith(".py") else ""
        chint = parts[1] if len(parts) >= 3 else ""
        tname = parts[-1]
        _add(tid, fhint, mod_hint, chint, tname, st)

    # 3. Python unittest -v lines (single-line and docstring-wrapped)
    uni_header_re = re.compile(
        r"^(test[^\s(]*)\s+\(([^)]+)\)(?:\s+\.\.\.\s+(ok|FAIL|ERROR|skipped.*|expected failure|unexpected success))?$"
    )
    uni_tail_re = re.compile(r"\.\.\.\s+(ok|FAIL|ERROR|skipped.*|expected failure|unexpected success)\s*$")
    lines = combined.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        mh = uni_header_re.match(line)
        if mh:
            tname = mh.group(1)
            qual = mh.group(2).strip()
            raw_st = mh.group(3)
            if raw_st is None and i + 1 < len(lines):
                mt = uni_tail_re.search(lines[i + 1].strip())
                if mt:
                    raw_st = mt.group(1)
                    i += 1
            if raw_st is not None:
                low_st = raw_st.lower()
                if low_st == "ok":
                    st = "passed"
                elif low_st.startswith("skipped"):
                    st = "skipped"
                elif low_st == "expected failure":
                    st = "xfail"
                elif low_st == "unexpected success":
                    st = "xpass"
                else:
                    st = "failed"
                parts = qual.split(".")
                if len(parts) >= 3 and parts[-1] == tname:
                    mod_parts = parts[:-2]
                    chint = parts[-2]
                    canon_id = qual
                elif len(parts) >= 2:
                    mod_parts = parts[:-1]
                    chint = parts[-1]
                    canon_id = f"{qual}.{tname}"
                else:
                    mod_parts = parts
                    chint = ""
                    canon_id = f"{qual}.{tname}"
                mod_hint = ".".join(mod_parts)
                rel_py = mod_hint.replace(".", "/") + ".py" if mod_hint else ""
                if sd_prefix and rel_py and not rel_py.startswith(sd_prefix + "/"):
                    fhint = f"{sd_prefix}/{rel_py}"
                else:
                    fhint = rel_py
                _add(canon_id, fhint, mod_hint, chint, tname, st)
        i += 1

    # 4. Node --test (TAP & Node 20/22/24 spec output)
    cur_node_file = ""
    for line in lines:
        s = line.strip()
        m_file_hdr = re.match(r"^GISTATLAS_NODE_FILE=(.+)$", s)
        if m_file_hdr:
            cur_node_file = m_file_hdr.group(1).strip()
            continue
        m_sub = re.match(r"^#\s*Subtest:\s+(.+\.(?:js|mjs|cjs|ts))$", s)
        if m_sub:
            cur_node_file = m_sub.group(1).strip()
            continue
        m_spec = re.match(r"^[▶▸]\s+(.+\.(?:js|mjs|cjs|ts))\b", s)
        if m_spec:
            cur_node_file = m_spec.group(1).strip()
            continue
        m_tap = re.match(r"^(not ok|ok)\s+\d+\s*-\s*(.+)$", s)
        if m_tap:
            ok_tok = m_tap.group(1)
            desc = m_tap.group(2).strip()
            is_skip = bool(re.search(r"#\s*(?:SKIP|TODO)\b", desc, re.IGNORECASE))
            clean_desc = re.sub(r"\s*#.*$", "", desc).strip()
            st = "skipped" if is_skip else ("passed" if ok_tok == "ok" else "failed")
            fhint = cur_node_file or (clean_desc if re.search(r"\.(?:js|mjs|cjs|ts)$", clean_desc) else "")
            tid = f"{fhint}::{clean_desc}" if fhint and clean_desc != fhint else clean_desc
            _add(tid, fhint, "", "", clean_desc, st)
            continue
        m_sym = re.match(r"^([✔✖⊘])\s+(.+?)(?:\s+\([\d.]+m?s\))?$", s)
        if m_sym:
            sym, desc = m_sym.group(1), m_sym.group(2).strip()
            st = "passed" if sym == "✔" else ("skipped" if sym == "⊘" else "failed")
            fhint = cur_node_file or (desc if re.search(r"\.(?:js|mjs|cjs|ts)$", desc) else "")
            tid = f"{fhint}::{desc}" if fhint and desc != fhint else desc
            _add(tid, fhint, "", "", desc, st)

    return outcomes


def _is_pytest_invocation(profile_name: str, argv: list[str]) -> bool:
    if profile_name == "pytest":
        return True
    if not argv:
        return False
    first = Path(argv[0]).name.lower()
    if first in {"pytest", "pytest.exe", "py.test"}:
        return True
    for idx, tok in enumerate(argv[:-1]):
        if tok == "-m" and argv[idx + 1] == "pytest":
            return True
    return False


def _parse_collected_ids(stdout: str, collected: list[dict[str, str]], seen: set[str]) -> None:
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("=", "-", "no tests ran")):
            continue
        if re.match(r"^\d+\s+tests?\s+collected", line):
            continue
        if "::" in line and ".py::" in line:
            tid = line.replace("\\", "/").lstrip("./")
            if tid not in seen:
                seen.add(tid)
                parts = tid.split("::")
                fhint = parts[0]
                mod_hint = fhint[:-3].replace("/", ".") if fhint.endswith(".py") else ""
                chint = parts[1] if len(parts) >= 3 else ""
                tname = parts[-1]
                collected.append({
                    "id": tid,
                    "file_hint": fhint,
                    "module_hint": mod_hint,
                    "class_hint": chint,
                    "test_name": tname,
                    "status": "collected",
                })


def _collect_pytest_universe(
    repo_real: Path,
    planned_tests: list[str] | None = None,
) -> tuple[list[dict[str, str]] | None, bool, str]:
    """Independently collect pytest node IDs neutralizing addopts, testpaths, and conftest deselection hooks (R1)."""
    env = _safe_runner_env(repo_real)
    env["PYTEST_ADDOPTS"] = ""
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-o", "addopts=", "--import-mode=importlib", "--collect-only", "-q"],
            cwd=str(repo_real),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except Exception as exc:
        return None, False, f"pytest_collection_error:{type(exc).__name__}"
    if proc.returncode not in (0, 5):
        return None, False, f"pytest_collection_failed:exit_{proc.returncode}"
    collected: list[dict[str, str]] = []
    seen: set[str] = set()
    _parse_collected_ids(proc.stdout, collected, seen)

    # Second pass: independently target every explicit required Python file with --noconftest and -o testpaths=
    # so project conftest.py deselection hooks or restrictive testpaths cannot hide failing tests!
    explicit_py_files: list[str] = []
    for req in (planned_tests or []):
        fpart = str(req).replace("\\", "/").split("::", 1)[0].lstrip("./")
        if fpart.endswith(".py") and (repo_real / fpart).is_file() and fpart not in explicit_py_files:
            explicit_py_files.append(fpart)
    if explicit_py_files:
        try:
            proc2 = subprocess.run(
                [
                    sys.executable, "-m", "pytest",
                    "--noconftest", "-p", "no:cacheprovider",
                    "-o", "addopts=", "-o", "testpaths=",
                    "--import-mode=importlib", "--collect-only", "-q",
                    *explicit_py_files,
                ],
                cwd=str(repo_real),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
        except Exception as exc:
            return None, False, f"pytest_collection_error:{type(exc).__name__}"
        if proc2.returncode not in (0, 5):
            return None, False, f"pytest_collection_failed:exit_{proc2.returncode}"
        _parse_collected_ids(proc2.stdout, collected, seen)

    return collected, True, ""


def _discover_node_test_files(repo_real: Path) -> list[str]:
    """Discover Node test files using Node's standard test filename conventions."""
    skip_dirs = {".git", ".gistatlas", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
    pat = re.compile(r"(?:(?:\.test|\.spec|_test)\.(?:js|mjs|cjs)$|^test-.*\.(?:js|mjs|cjs)$)")
    found: list[str] = []
    for root, dirs, files in os.walk(repo_real):
        dirs[:] = sorted(d for d in dirs if d not in skip_dirs and not d.startswith("."))
        for fname in sorted(files):
            if pat.search(fname):
                rel = (Path(root) / fname).relative_to(repo_real).as_posix()
                found.append(rel)
    return found


def _run_structured_node_tests(repo_real: Path, timeout_s: int = 120) -> tuple[int, str, str, dict[str, int]]:
    """Run built-in node-test per discovered file with TAP reporter so file attribution works across Node 18/20/22/24."""
    files = _discover_node_test_files(repo_real)
    if not files:
        return 0, "# tests 0\n# pass 0\n# fail 0\n# skipped 0\n", "", {
            "discovered": 0, "executed": 0, "passed": 0, "failed": 0, "skipped": 0,
            "xfailed": 0, "xpassed": 0, "deselected": 0,
        }
    out_chunks: list[str] = []
    err_chunks: list[str] = []
    worst_rc = 0
    tot_tests = tot_pass = tot_fail = tot_skip = 0
    for rel in files:
        proc = subprocess.run(
            ["node", "--test", "--test-reporter=tap", rel],
            cwd=str(repo_real),
            env=_safe_runner_env(repo_real),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode != 0 and worst_rc == 0:
            worst_rc = proc.returncode
        out_chunks.append(f"GISTATLAS_NODE_FILE={rel}\n{proc.stdout}")
        if proc.stderr:
            err_chunks.append(proc.stderr)
        c = _parse_test_counts("node-test", proc.stdout, proc.stderr, returncode=proc.returncode)
        tot_tests += int(c["executed"] or 0)
        tot_pass += int(c["passed"] or 0)
        tot_fail += int(c["failed"] or 0)
        tot_skip += int(c["skipped"] or 0)
    agg_counts = {
        "discovered": tot_tests,
        "executed": tot_tests,
        "passed": tot_pass,
        "failed": tot_fail,
        "skipped": tot_skip,
        "xfailed": 0,
        "xpassed": 0,
        "deselected": 0,
    }
    return worst_rc, "\n".join(out_chunks), "\n".join(err_chunks), agg_counts


def _resolve_required_matches(
    req: str,
    per_test_outcomes: list[dict[str, str]],
) -> tuple[list[dict[str, str]], bool]:
    """Resolve canonical matches for a declared required test. Returns (matched_outcomes, is_ambiguous).

    Never collapses distinct classes, parameter variants, or distinct directory paths!
    """
    req_norm = req.replace("\\", "/").lstrip("./").strip()
    if not req_norm:
        return [], False

    # 1. Pytest-style canonical node ID (contains '::'): exact file + class + function + param identity
    if "::" in req_norm:
        exact = [o for o in per_test_outcomes if o["id"] == req_norm]
        if exact:
            return exact, False
        # Unparameterized node ID matching parameterized variants of the EXACT same file::[Class::]func[...]
        param_variants = [o for o in per_test_outcomes if o["id"].startswith(req_norm + "[")]
        if param_variants:
            return param_variants, False
        # Check if user omitted class name (e.g. "tests/test_a.py::test_x") and multiple classes define test_x
        parts = req_norm.split("::")
        if len(parts) == 2:
            req_file, req_fn = parts
            in_file = [
                o for o in per_test_outcomes
                if o["file_hint"] == req_file
                and (o["test_name"] == req_fn or o["test_name"].startswith(req_fn + "["))
            ]
            if len(in_file) > 1:
                distinct_classes = {o["class_hint"] for o in in_file}
                if len(distinct_classes) > 1:
                    return in_file, True
                return in_file, False
            if len(in_file) == 1:
                return in_file, False
        return [], False

    # 2. Exact file requirement (repo-relative path; never merge a/test_x.py with b/test_x.py!)
    if req_norm.endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".php")):
        by_exact_file = [o for o in per_test_outcomes if o["file_hint"] == req_norm]
        if by_exact_file:
            return by_exact_file, False
        if "/" not in req_norm:
            by_base = [o for o in per_test_outcomes if Path(o["file_hint"]).name == req_norm]
            distinct_files = {o["file_hint"] for o in by_base}
            if len(distinct_files) > 1:
                return by_base, True
            return by_base, False
        return [], False

    # 3. Dotted unittest canonical ID (e.g. tests.test_a.TestA.test_x or test_a.TestA.test_x)
    if "." in req_norm:
        exact = [o for o in per_test_outcomes if o["id"] == req_norm]
        if exact:
            return exact, False
        suff = [o for o in per_test_outcomes if o["id"].endswith("." + req_norm)]
        if len(suff) > 1:
            return suff, True
        return suff, False

    # 4. Bare short alias (e.g. "test_x"): permitted ONLY if unique in the entire collected & executed suite!
    short_hits = [
        o for o in per_test_outcomes
        if o["test_name"] == req_norm
        or o["test_name"].startswith(req_norm + "[")
        or o["id"] == req_norm
    ]
    distinct_ids = {o["id"] for o in short_hits}
    if len(distinct_ids) > 1:
        return short_hits, True
    return short_hits, False


def _verify_required_planned_tests(
    planned_tests: list[str],
    per_test_outcomes: list[dict[str, str]],
    *,
    collected_universe: list[dict[str, str]] | None = None,
) -> tuple[bool, list[dict[str, Any]], list[str]]:
    """Verify every required test in plan['planned_tests'] against both independent collection and executed outcomes.

    Group policy (file/parameterized suite): all collected members must execute and pass (0 failed, 0 skipped,
    0 xfail, 0 xpass, 0 deselected, >=1 passed).
    """
    if not planned_tests:
        return True, [], []

    results: list[dict[str, Any]] = []
    blockers: list[str] = []
    executed_by_id: dict[str, list[dict[str, str]]] = {}
    for o in per_test_outcomes:
        executed_by_id.setdefault(o["id"], []).append(o)

    for req in planned_tests:
        # Step A: Reconcile against independent unfiltered collection when available (catches filtered_alias & deselections)
        deselected_ids: list[str] = []
        if collected_universe is not None:
            col_matched, col_ambig = _resolve_required_matches(req, collected_universe)
            if col_ambig:
                cands = sorted({o["id"] for o in col_matched})
                results.append({
                    "required_test": req,
                    "status": "ambiguous",
                    "matched_count": len(col_matched),
                    "candidates": cands,
                    "reason": "required_test_ambiguous_in_collected_suite",
                })
                blockers.append(f"required_test_ambiguous:{req}")
                continue
            if col_matched:
                for co in col_matched:
                    if co["id"] not in executed_by_id:
                        deselected_ids.append(co["id"])

        matched, is_ambig = _resolve_required_matches(req, per_test_outcomes)
        if is_ambig:
            cands = sorted({o["id"] for o in matched})
            results.append({
                "required_test": req,
                "status": "ambiguous",
                "matched_count": len(matched),
                "candidates": cands,
                "reason": "required_test_ambiguous_alias",
            })
            blockers.append(f"required_test_ambiguous:{req}")
            continue

        if deselected_ids:
            results.append({
                "required_test": req,
                "status": "deselected",
                "matched_ids": [o["id"] for o in matched],
                "deselected_ids": sorted(deselected_ids),
                "matched_count": len(matched),
                "deselected_count": len(deselected_ids),
                "reason": "required_test_members_deselected",
            })
            blockers.append(f"required_test_deselected:{req}")
            continue

        if not matched:
            results.append({
                "required_test": req,
                "status": "missing",
                "matched_count": 0,
                "passed_count": 0,
                "failed_count": 0,
                "skipped_count": 0,
                "reason": "required_test_not_reported_by_runner",
            })
            blockers.append(f"required_test_missing:{req}")
            continue

        p_cnt = sum(1 for o in matched if o["status"] == "passed")
        f_cnt = sum(1 for o in matched if o["status"] == "failed")
        s_cnt = sum(1 for o in matched if o["status"] == "skipped")
        xf_cnt = sum(1 for o in matched if o["status"] == "xfail")
        xp_cnt = sum(1 for o in matched if o["status"] == "xpass")
        d_cnt = sum(1 for o in matched if o["status"] == "deselected")

        if f_cnt > 0:
            st, reason = "failed", "required_test_failed"
            blockers.append(f"required_test_failed:{req}")
        elif s_cnt > 0:
            st, reason = "skipped", "required_test_skipped"
            blockers.append(f"required_test_skipped:{req}")
        elif xf_cnt > 0:
            st, reason = "xfail", "required_test_xfailed"
            blockers.append(f"required_test_xfail:{req}")
        elif xp_cnt > 0:
            # Strict policy: XPASS inside a required test or file blocks readiness even when other tests pass!
            st, reason = "xpass", "required_test_xpassed"
            blockers.append(f"required_test_xpass:{req}")
        elif d_cnt > 0:
            st, reason = "deselected", "required_test_deselected"
            blockers.append(f"required_test_deselected:{req}")
        elif p_cnt > 0:
            st, reason = "passed", "ok"
        else:
            st, reason = "unknown", "required_test_unknown_outcome"
            blockers.append(f"required_test_unknown:{req}")

        results.append({
            "required_test": req,
            "status": st,
            "matched_ids": [o["id"] for o in matched],
            "matched_count": len(matched),
            "passed_count": p_cnt,
            "failed_count": f_cnt,
            "skipped_count": s_cnt,
            "xfail_count": xf_cnt,
            "xpass_count": xp_cnt,
            "reason": reason,
        })

    return len(blockers) == 0, results, blockers


def _detect_conflicting_runner_counts(
    counts: dict[str, int | None],
    per_test_outcomes: list[dict[str, str]],
) -> str | None:
    """Detect contradictions between reported summary counts and parsed per-test outcomes."""
    t_exec = counts.get("executed")
    t_pass = counts.get("passed")
    t_fail = counts.get("failed")
    t_skip = counts.get("skipped")
    t_xp = counts.get("xpassed") or 0

    if isinstance(t_exec, int) and isinstance(t_pass, int) and isinstance(t_fail, int) and isinstance(t_skip, int):
        if t_pass + t_fail + t_skip + t_xp > t_exec:
            return "conflicting_runner_counts:sum_exceeds_executed"

    if per_test_outcomes:
        # Check for same canonical ID reporting conflicting statuses
        by_id: dict[str, set[str]] = {}
        for o in per_test_outcomes:
            by_id.setdefault(o["id"], set()).add(o["status"])
        for tid, sts in by_id.items():
            if len(sts) > 1:
                return f"conflicting_runner_outcomes:{tid}"

        non_deselected = [o for o in per_test_outcomes if o["status"] != "deselected"]
        if isinstance(t_exec, int) and len(non_deselected) > t_exec:
            return f"conflicting_runner_counts:outcomes_{len(non_deselected)}_exceed_executed_{t_exec}"
        parsed_passed = sum(1 for o in non_deselected if o["status"] == "passed")
        if isinstance(t_pass, int) and parsed_passed > t_pass:
            return f"conflicting_runner_counts:passed_{parsed_passed}_exceed_summary_{t_pass}"
    return None


def _resolve_profile_argv(
    repo_real: Path,
    policy: Any,
    profile_name: str,
) -> tuple[list[str] | None, str, str | None]:
    """Resolve (argv, profile_source, error_reason) for a verification profile."""
    if profile_name in policy.verify_profiles:
        if not policy.config_trusted:
            return None, "untrusted_repo_config", "untrusted_repo_verify_profile"
        prof_cfg = policy.verify_profiles[profile_name]
        raw_argv = prof_cfg.get("argv")
        if not isinstance(raw_argv, list) or not all(isinstance(x, str) for x in raw_argv) or not raw_argv:
            return None, "trusted_repo_config", "invalid_profile_argv"
        return list(raw_argv), "trusted_repo_config", None
    if profile_name in BUILTIN_VERIFY_PROFILES:
        if profile_name == "python-unittest":
            start_dir = "tests" if (repo_real / "tests").is_dir() else "."
            return [sys.executable, "-m", "unittest", "discover", "-s", start_dir, "-p", "test*.py", "-v"], "builtin", None
        return list(BUILTIN_VERIFY_PROFILES[profile_name]), "builtin", None
    return None, "unknown", f"unknown_verify_profile:{profile_name}"


def _is_receipt_eligible_for_candidate(
    receipt: dict[str, Any] | None,
    current: dict[str, Any],
    live_source_fp: str,
    live_rules_sha: str,
    live_policy_sha: str,
    *,
    repo_real: Path | None = None,
    live_git_head: str = "",
    policy: Any | None = None,
    expected_scope_key: str | None = None,
) -> tuple[bool, list[str]]:
    """Strictly revalidate a verification receipt against live checkout, HEAD, generation, scope, config, profile, live plan_hash, and required tests."""
    if receipt is None:
        return False, ["missing_verified_receipt"]
    if receipt.get("_corrupt"):
        return False, [str(receipt.get("_corrupt_reason") or "corrupt_verified_receipt")]
    ok_schema, schema_reason = _validate_receipt_schema(receipt)
    if not ok_schema:
        return False, [schema_reason]

    reasons: list[str] = []

    if receipt.get("verification_kind") == "baseline" or receipt.get("profile_source") in {"baseline_approved", "baseline_recorded"}:
        reasons.append("baseline_cannot_verify_candidate")
    if receipt.get("verification_kind") == "exploratory":
        reasons.append("exploratory_cannot_verify_candidate")
    if receipt.get("smoke_only") is True:
        reasons.append("smoke_run_cannot_satisfy_active_plan_scope")
    if receipt.get("superseded_by_newer_run") is True:
        reasons.append("superseded_by_newer_verification_run")
    if receipt.get("candidate_mutated_during_run") is True:
        reasons.append("candidate_changed_during_verification")
    if expected_scope_key and receipt.get("scope_key", "repo") != expected_scope_key:
        reasons.append(f"verified_scope_mismatch:{receipt.get('scope_key', 'repo')}!={expected_scope_key}")
    if receipt.get("generation_id") != current.get("generation_id"):
        reasons.append("verified_generation_mismatch")
    if receipt.get("snapshot_id") != current.get("snapshot_id"):
        reasons.append("verified_snapshot_mismatch")
    if receipt.get("source_fingerprint") != live_source_fp:
        reasons.append("verified_source_mismatch")
    if receipt.get("rules_sha256") != live_rules_sha:
        reasons.append("verified_rules_mismatch")
    if receipt.get("policy_sha256") != live_policy_sha:
        reasons.append("verified_policy_mismatch")

    if repo_real is not None and receipt.get("repo_checkout") and receipt.get("repo_checkout") != str(repo_real):
        reasons.append("verified_checkout_mismatch")
    rec_head = receipt.get("git_head", "")
    if live_git_head or rec_head:
        if rec_head != live_git_head:
            reasons.append("verified_head_mismatch")

    if policy is not None:
        if receipt.get("config_sha256", "") != getattr(policy, "config_sha256", ""):
            reasons.append("verified_config_mismatch")
        prof_name = receipt.get("profile", "")
        prof_src = receipt.get("profile_source", "")
        if prof_name and repo_real is not None:
            live_argv, live_src, live_err = _resolve_profile_argv(repo_real, policy, prof_name)
            if live_err is not None or live_argv is None:
                reasons.append("verified_profile_untrusted_or_missing")
            else:
                live_prof_hash = sha256_json({"profile": prof_name, "source": live_src, "argv": live_argv})
                if receipt.get("profile_hash") and receipt.get("profile_hash") != live_prof_hash:
                    reasons.append("verified_profile_changed")
                if prof_src == "trusted_repo_config" and not getattr(policy, "config_trusted", False):
                    reasons.append("verified_profile_approval_revoked")

    if repo_real is not None:
        atlas_dir = repo_real / ".gistatlas"
        tid = receipt.get("task_id") or ""
        if tid:
            plan_path = atlas_dir / "changes" / tid / "plan.json"
            if plan_path.is_file():
                try:
                    live_plan = json.loads(plan_path.read_text(encoding="utf-8"))
                    if not isinstance(live_plan, dict):
                        reasons.append("corrupt_plan_for_verified_task")
                    else:
                        # Live recomputation of normalized plan_hash catches direct edits to plan.json!
                        live_computed_hash = _compute_plan_hash(live_plan)
                        if live_computed_hash != receipt.get("plan_hash", ""):
                            reasons.append("verified_plan_changed")
                        elif live_plan.get("plan_hash") and live_plan.get("plan_hash") != live_computed_hash:
                            reasons.append("verified_plan_hash_tampered")
                        if str(live_plan.get("status", "active")) in {"closed", "superseded"}:
                            reasons.append(f"terminal_task_plan:{live_plan.get('status')}")
                        if live_plan.get("planned_tests") and receipt.get("required_tests_satisfied") is not True:
                            reasons.append("required_planned_tests_unsatisfied")
                except (OSError, ValueError):
                    reasons.append("corrupt_plan_for_verified_task")
            else:
                reasons.append("verified_plan_deleted")

    if receipt.get("planned_tests") and receipt.get("required_tests_satisfied") is not True:
        reasons.append("required_planned_tests_unsatisfied")
        for b in receipt.get("required_test_blockers") or []:
            reasons.append(str(b))

    if receipt.get("passed") is not True:
        reasons.append("verification_not_passed")
    if receipt.get("diff_review_status") != "clean" or receipt.get("review_required") is True:
        reasons.append("unreviewed_out_of_plan_diff")

    tests_exec = receipt.get("tests_executed")
    tests_pass = receipt.get("tests_passed")
    tests_fail = receipt.get("tests_failed")
    tests_skip = receipt.get("tests_skipped", 0)
    if not isinstance(tests_exec, int) or tests_exec <= 0:
        reasons.append("missing_or_zero_test_execution")
    if not isinstance(tests_pass, int) or tests_pass <= 0:
        reasons.append("no_passing_tests_recorded")
    if isinstance(tests_fail, int) and tests_fail > 0:
        reasons.append("recorded_test_failures")
    if isinstance(tests_exec, int) and isinstance(tests_skip, int) and tests_exec > 0 and tests_skip >= tests_exec:
        reasons.append("all_tests_skipped")

    return len(reasons) == 0, list(dict.fromkeys(reasons))


def _load_scope_receipts(atlas_dir: Path, scope_key: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Load and schema-validate (verified_receipt, latest_receipt) strictly for the authoritative scope."""
    sdir = _scope_dir(atlas_dir, scope_key)
    ver_path = sdir / "VERIFIED.json"
    lat_path = sdir / "LATEST_VERIFY.json"
    if scope_key == "repo":
        if not ver_path.is_file() and (atlas_dir / "VERIFIED.json").is_file():
            ver_path = atlas_dir / "VERIFIED.json"
        if not lat_path.is_file() and (atlas_dir / "LATEST_VERIFY.json").is_file():
            lat_path = atlas_dir / "LATEST_VERIFY.json"

    def _read(p: Path, label: str) -> dict[str, Any] | None:
        if not p.is_file():
            return None
        try:
            obj = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"_corrupt": True, "_corrupt_reason": f"corrupt_{label}_receipt"}
        ok_schema, reason = _validate_receipt_schema(obj)
        if not ok_schema:
            return {"_corrupt": True, "_corrupt_reason": f"corrupt_{label}_receipt:{reason}"}
        return obj

    return _read(ver_path, "verified"), _read(lat_path, "latest_verify")


def check_freshness(
    repo: Path,
    trust_store: TrustStore | None = None,
    *,
    task_id: str | None = None,
) -> dict[str, Any]:
    """Single authoritative evaluator comparing live repo state against CURRENT and scoped VERIFIED/LATEST_VERIFY receipts."""
    repo_real = repo.resolve()
    atlas_dir = repo_real / ".gistatlas"
    if task_id is not None:
        validate_safe_id(task_id,"task_id")
        assert_no_symlink_chain(atlas_dir, atlas_dir/"changes"/task_id)
    cur_path = assert_no_symlink_chain(atlas_dir,atlas_dir / "CURRENT.json")

    if not cur_path.is_file():
        return {
            "initialized": False,
            "stale": True,
            "verified": False,
            "ready": False,
            "verification_state": "uninitialized",
            "active_scope": "uninitialized",
            "active_task_id": "",
            "scope_candidates": [],
            "reasons": ["missing_current_snapshot"],
            "active_receipt": None,
        }

    try:
        current = json.loads(cur_path.read_text(encoding="utf-8"))
        if not isinstance(current, dict) or not current.get("snapshot_id"):
            raise ValueError("invalid CURRENT.json")
    except (OSError, ValueError):
        return {
            "initialized": False,
            "stale": True,
            "verified": False,
            "ready": False,
            "verification_state": "failed",
            "active_scope": "corrupt",
            "active_task_id": "",
            "scope_candidates": [],
            "reasons": ["corrupt_current_pointer"],
            "active_receipt": None,
        }

    ts = trust_store or TrustStore()
    policy = load_policy(repo_real, trust_store=ts)
    live_policy_sha = policy.policy_fingerprint()
    live_rules_sha, _ = compute_rules_fingerprint(repo_real)
    live_git_head = _get_git_head(repo_real)
    _, live_source_fp, _ = scan_inventory(repo_real, policy, verify_content=True)

    reasons: list[str] = []
    if live_source_fp != current.get("source_fingerprint"):
        reasons.append("source_files_changed")
    if live_rules_sha != current.get("rules_sha256"):
        reasons.append("constraint_rules_changed")
    if live_policy_sha != current.get("policy_sha256"):
        reasons.append("scan_policy_changed")

    stale = bool(reasons)
    scope_info = _resolve_active_scope(atlas_dir, current.get("generation_id"), requested_task_id=task_id)
    scope_key = scope_info["scope_key"]
    if scope_info["error"]:
        reasons.extend(scope_info.get("errors") or [scope_info["error"]])

    verified = False
    latest_failed = False
    verified_receipt: dict[str, Any] | None = None
    latest_receipt: dict[str, Any] | None = None

    if not scope_info["error"]:
        verified_receipt, latest_receipt = _load_scope_receipts(atlas_dir, scope_key)
        if verified_receipt and verified_receipt.get("_corrupt"):
            reasons.append(str(verified_receipt.get("_corrupt_reason") or "corrupt_verified_receipt"))
            latest_failed = True
            verified_receipt = None
        if latest_receipt and latest_receipt.get("_corrupt"):
            reasons.append(str(latest_receipt.get("_corrupt_reason") or "corrupt_latest_verify_receipt"))
            latest_failed = True
            latest_receipt = None

        if (
            not stale
            and latest_receipt is not None
            and latest_receipt.get("generation_id") == current.get("generation_id")
            and latest_receipt.get("snapshot_id") == current.get("snapshot_id")
            and latest_receipt.get("verification_kind", "required") == "required"
            and (
                latest_receipt.get("passed") is not True
                or latest_receipt.get("review_required") is True
                or latest_receipt.get("required_tests_satisfied") is False
                or latest_receipt.get("candidate_mutated_during_run") is True
                or latest_receipt.get("superseded_by_newer_run") is True
                or latest_receipt.get("smoke_only") is True
            )
        ):
            latest_failed = True
            reasons.append("latest_required_run_failed")
            if latest_receipt.get("reason") and latest_receipt["reason"] != "ok":
                reasons.append(str(latest_receipt["reason"]))
            for b in latest_receipt.get("required_test_blockers") or []:
                reasons.append(str(b))

    ver_reasons: list[str] = []
    if not stale and not latest_failed and not scope_info["error"]:
        ok_ver, ver_reasons = _is_receipt_eligible_for_candidate(
            verified_receipt,
            current,
            live_source_fp,
            live_rules_sha,
            live_policy_sha,
            repo_real=repo_real,
            live_git_head=live_git_head,
            policy=policy,
            expected_scope_key=scope_key,
        )
        if ok_ver:
            verified = True

    if stale:
        vstate = "stale"
    elif latest_failed or scope_info["error"]:
        vstate = "failed"
    elif verified:
        vstate = "verified"
    else:
        vstate = "unverified"

    active_rec = verified_receipt if verified else (latest_receipt or verified_receipt)
    all_reasons = list(dict.fromkeys(reasons + (ver_reasons if verified_receipt and not verified else [])))
    return {
        "initialized": True,
        "stale": stale,
        "verified": verified,
        "ready": verified and not stale and not latest_failed and not scope_info["error"],
        "verification_state": vstate,
        "active_scope": scope_key,
        "active_task_id": scope_info["task_id"],
        "scope_candidates": scope_info["candidates"],
        "reasons": all_reasons,
        "current_snapshot_id": current.get("snapshot_id"),
        "current_generation_id": current.get("generation_id"),
        "verified_snapshot_id": verified_receipt.get("snapshot_id") if verified_receipt else None,
        "verified_generation_id": verified_receipt.get("generation_id") if verified_receipt else None,
        "latest_verify_passed": latest_receipt.get("passed") if latest_receipt else None,
        "latest_verify_generation_id": latest_receipt.get("generation_id") if latest_receipt else None,
        "active_receipt": active_rec,
        "live_source_fingerprint": live_source_fp,
        "live_rules_sha256": live_rules_sha,
        "live_policy_sha256": live_policy_sha,
        "live_git_head": live_git_head,
        "live_config_sha256": policy.config_sha256,
    }


def save_change_plan(
    repo: Path,
    task_id: str,
    goal: str,
    planned_paths: list[str],
    tests: list[str] | None = None,
) -> dict[str, Any]:
    """Record a durable active change plan bound to the current generation and register it in ACTIVE_PLANS.json."""
    fresh = check_freshness(repo)
    if not fresh["initialized"]:
        raise RuntimeError("Repository has no GistAtlas snapshot. Run `gistatlas scan` first.")
    repo_real = repo.resolve()
    atlas_dir = repo_real / ".gistatlas"
    validate_safe_id(task_id,"task_id")
    plan_dir = safe_mkdir_confined(atlas_dir,"changes",task_id)
    plan = {
        "task_id": task_id,
        "status": "active",
        "goal": redact_text(goal),
        "planned_paths": sorted(set(planned_paths)),
        "planned_tests": sorted(set(tests or [])),
        "base_snapshot_id": fresh["current_snapshot_id"],
        "base_generation_id": fresh["current_generation_id"],
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    plan["plan_hash"] = _compute_plan_hash(plan)
    atomic_write_json(plan_dir / "plan.json", plan)

    reg = _read_active_plans_registry(atlas_dir)
    active_tasks = dict(reg.get("active_tasks") or {})
    active_tasks[task_id] = {
        "task_id": task_id,
        "status": "active",
        "plan_hash": plan["plan_hash"],
        "base_generation_id": plan["base_generation_id"],
        "base_snapshot_id": plan["base_snapshot_id"],
        "registered_at": plan["created_at"],
    }
    _write_active_plans_registry(atlas_dir, active_tasks)
    return plan


def close_change_plan(repo: Path, task_id: str, *, status: str = "closed") -> dict[str, Any]:
    """Explicitly close or supersede an active change plan."""
    if status not in {"closed", "superseded"}:
        raise ValueError(f"Unsupported plan transition status: {status}")
    repo_real = repo.resolve()
    atlas_dir = repo_real / ".gistatlas"
    validate_safe_id(task_id,"task_id")
    pfile = assert_no_symlink_chain(atlas_dir,atlas_dir / "changes" / task_id / "plan.json")
    now = datetime.now(timezone.utc).isoformat()
    plan_obj: dict[str, Any] = {"task_id": task_id, "status": status, "closed_at": now}
    if pfile.is_file():
        try:
            loaded = json.loads(pfile.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                loaded["status"] = status
                loaded["closed_at"] = now
                atomic_write_json(pfile, loaded)
                plan_obj = loaded
        except (OSError, ValueError):
            pass
    reg = _read_active_plans_registry(atlas_dir)
    active_tasks = dict(reg.get("active_tasks") or {})
    entry = dict(active_tasks.get(task_id) or {"task_id": task_id})
    entry["status"] = status
    entry["closed_at"] = now
    active_tasks[task_id] = entry
    _write_active_plans_registry(atlas_dir, active_tasks)
    return plan_obj


def _detect_changed_files_since_base(repo: Path, base_snapshot_id: str | None) -> list[str]:
    """Compare current snapshot inventory against base snapshot (or git status) to detect modified paths."""
    if base_snapshot_id:
        try:
            base_snap = load_snapshot(repo, base_snapshot_id)
            cur_snap = load_snapshot(repo)
            base_map = {r["path"]: r["sha256"] for r in base_snap["inventory"]}
            cur_map = {r["path"]: r["sha256"] for r in cur_snap["inventory"]}
            return [
                p for p in sorted(set(base_map) | set(cur_map))
                if base_map.get(p) != cur_map.get(p)
            ]
        except Exception:
            pass
    if (repo / ".git").exists():
        res = safe_git_run(repo, ["status", "--porcelain"])
        if res.returncode == 0:
            out: list[str] = []
            for line in res.stdout.splitlines():
                if len(line) >= 4:
                    p = line[3:].strip()
                    if not p.startswith(".gistatlas/"):
                        out.append(p)
            return sorted(set(out))
    return []


def _append_verification_history(atlas_dir: Path, receipt: dict[str, Any]) -> None:
    hist_path = atlas_dir / "verification_history.jsonl"
    hist_path.parent.mkdir(parents=True, exist_ok=True)
    with hist_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(receipt, ensure_ascii=False, sort_keys=True) + "\n")


def _reserve_run_seq(sdir: Path) -> int:
    """Atomically reserve the next monotonic run_seq for a verification scope."""
    sdir.mkdir(parents=True, exist_ok=True)
    lock_path = sdir / ".verify.lock"
    seq_path = sdir / ".run_seq.json"
    with exclusive_file_lock(lock_path):
        if True:
            cur = 0
            if seq_path.is_file():
                try:
                    cur = int(json.loads(seq_path.read_text(encoding="utf-8")).get("latest_started_seq") or 0)
                except (OSError, ValueError, TypeError):
                    cur = 0
            nxt = cur + 1
            atomic_write_json(seq_path, {"latest_started_seq": nxt})
            return nxt



def run_verify(
    repo: Path,
    *,
    task_id: str | None = None,
    profile: str | None = None,
    baseline: bool = False,
    exploratory: bool = False,
    allow_untrusted_baseline: bool = False,
    trust_store: TrustStore | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run trusted verification with durable active-plan scope, independent test collection, monotonic run_seq CAS, and candidate binding."""
    repo_real = repo.resolve()
    atlas_dir = repo_real / ".gistatlas"
    ts = trust_store or TrustStore()
    policy = load_policy(repo_real, trust_store=ts)
    pre_git_head = _get_git_head(repo_real)

    fresh = check_freshness(repo_real, trust_store=ts, task_id=task_id)
    if not fresh["initialized"] or fresh["stale"]:
        return EXIT_STALE_STATE, {
            "passed": False,
            "promoted": False,
            "reason": "stale_or_uninitialized_snapshot",
            "freshness": fresh,
        }

    # Strict task-scope validation: an explicit task_id MUST have a valid saved plan!
    plan: dict[str, Any] | None = None
    review_required = False
    out_of_plan_files: list[str] = []
    if task_id:
        plan_path = atlas_dir / "changes" / task_id / "plan.json"
        if not plan_path.is_file():
            return EXIT_VERIFICATION_FAILED, {
                "passed": False,
                "promoted": False,
                "task_id": task_id,
                "scope_key": f"task:{task_id}",
                "reason": f"unknown_or_missing_task_plan:{task_id}",
            }
        try:
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
            if not isinstance(plan, dict) or plan.get("task_id") != task_id:
                raise ValueError("invalid plan object")
        except (OSError, ValueError):
            return EXIT_VERIFICATION_FAILED, {
                "passed": False,
                "promoted": False,
                "task_id": task_id,
                "scope_key": f"task:{task_id}",
                "reason": f"corrupt_task_plan:{task_id}",
            }
        p_status = str(plan.get("status", "active"))
        if p_status in {"closed", "superseded"}:
            return EXIT_VERIFICATION_FAILED, {
                "passed": False,
                "promoted": False,
                "task_id": task_id,
                "scope_key": f"task:{task_id}",
                "plan_status": p_status,
                "reason": f"terminal_task_plan:{p_status}:{task_id}",
            }
        changed = _detect_changed_files_since_base(repo_real, plan.get("base_snapshot_id"))
        planned = set(plan.get("planned_paths", [])) | set(plan.get("planned_tests", []))
        out_of_plan_files = [p for p in changed if p not in planned]
        if out_of_plan_files:
            review_required = True

    active_plans, active_plan_errors = _discover_active_plans(atlas_dir)
    scope_key = f"task:{task_id}" if task_id else "repo"
    is_smoke_under_active_plan = (not task_id) and (len(active_plans) > 0 or bool(active_plan_errors))

    if baseline:
        if not policy.config_trusted and not allow_untrusted_baseline:
            return EXIT_UNTRUSTED_CONFIG, {
                "passed": False,
                "promoted": False,
                "verification_kind": "baseline",
                "scope_key": scope_key,
                "reason": "baseline_requires_external_trust_approval",
                "hint": "Approve the repository config via `gistatlas trust approve-config` or run a built-in profile.",
            }
        if review_required:
            return EXIT_VERIFICATION_FAILED, {
                "passed": False,
                "promoted": False,
                "verification_kind": "baseline",
                "scope_key": scope_key,
                "review_required": True,
                "out_of_plan_files": out_of_plan_files,
                "reason": "out_of_plan_changes_require_review",
            }
        baseline_rec = {
            "verification_kind": "baseline",
            "scope_key": "baseline",
            "repo_checkout": str(repo_real),
            "git_head": pre_git_head,
            "snapshot_id": fresh["current_snapshot_id"],
            "generation_id": fresh["current_generation_id"],
            "source_fingerprint": fresh["live_source_fingerprint"],
            "rules_sha256": fresh["live_rules_sha256"],
            "policy_sha256": fresh["live_policy_sha256"],
            "config_sha256": policy.config_sha256,
            "task_id": task_id or "",
            "profile": "baseline",
            "profile_source": "baseline_recorded",
            "returncode": 1,
            "tests_discovered": 0,
            "tests_executed": 0,
            "tests_passed": 0,
            "tests_failed": 0,
            "tests_skipped": 0,
            "passed": False,
            "promoted": False,
            "baseline_recorded": True,
            "reason": "baseline_does_not_verify_candidate",
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "verified_at": datetime.now(timezone.utc).isoformat(),
        }
        atomic_write_json(atlas_dir / "BASELINE.json", baseline_rec)
        _append_verification_history(atlas_dir, baseline_rec)
        return EXIT_VERIFICATION_FAILED, baseline_rec

    profile_name = profile or "python-unittest"
    argv, profile_source, prof_err = _resolve_profile_argv(repo_real, policy, profile_name)
    if prof_err == "untrusted_repo_verify_profile":
        return EXIT_UNTRUSTED_CONFIG, {
            "passed": False,
            "promoted": False,
            "scope_key": scope_key,
            "reason": "untrusted_repo_verify_profile",
            "profile": profile_name,
            "config_sha256": policy.config_sha256,
        }
    if prof_err is not None or argv is None:
        return EXIT_VERIFICATION_FAILED, {
            "passed": False,
            "promoted": False,
            "scope_key": scope_key,
            "reason": prof_err or f"unknown_verify_profile:{profile_name}",
            "profile": profile_name,
        }

    # Reserve monotonic run_seq BEFORE launching the test runner (prevents slow older run overwriting newer run)
    sdir = _scope_dir(atlas_dir, scope_key)
    my_run_seq = _reserve_run_seq(sdir)

    # Snapshot pre-run candidate identity (recomputing plan_hash live!)
    pre_source_fp = fresh["live_source_fingerprint"]
    pre_rules_sha = fresh["live_rules_sha256"]
    pre_policy_sha = fresh["live_policy_sha256"]
    pre_config_sha = policy.config_sha256
    pre_plan_hash = _compute_plan_hash(plan) if plan else ""
    profile_hash = sha256_json({"profile": profile_name, "source": profile_source, "argv": argv})
    planned_tests = list(plan.get("planned_tests", [])) if plan else []

    # Independent filter-isolated collection for pytest profiles when planned_tests are declared
    collected_universe: list[dict[str, str]] | None = None
    collection_ok = True
    collection_error = ""
    if planned_tests and _is_pytest_invocation(profile_name, argv):
        collected_universe, collection_ok, collection_error = _collect_pytest_universe(repo_real, planned_tests=planned_tests)

    unittest_sd = "tests" if (profile_name == "python-unittest" and (repo_real / "tests").is_dir()) else "."
    started = time.perf_counter()
    timed_out = False
    agg_node_counts: dict[str, int] | None = None
    try:
        if profile_name == "node-test" and profile_source == "builtin":
            returncode, raw_stdout, raw_stderr, agg_node_counts = _run_structured_node_tests(repo_real, timeout_s=120)
        else:
            proc = subprocess.run(
                argv,
                cwd=str(repo_real),
                env=_safe_runner_env(repo_real),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=120,
                check=False,
            )
            returncode = proc.returncode
            raw_stdout, raw_stderr = proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        returncode = 124
        raw_stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        raw_stderr = (exc.stderr or "") if isinstance(exc.stderr, str) else ""

    # Post-run candidate identity check: detect mid-run mutations BEFORE promotion!
    post_policy = load_policy(repo_real, trust_store=ts)
    post_policy_sha = post_policy.policy_fingerprint()
    post_rules_sha, _ = compute_rules_fingerprint(repo_real)
    post_git_head = _get_git_head(repo_real)
    _, post_source_fp, _ = scan_inventory(repo_real, post_policy, verify_content=True)
    post_plan_hash = ""
    if task_id:
        pfile = atlas_dir / "changes" / task_id / "plan.json"
        if pfile.is_file():
            try:
                post_plan_obj = json.loads(pfile.read_text(encoding="utf-8"))
                post_plan_hash = _compute_plan_hash(post_plan_obj) if isinstance(post_plan_obj, dict) else "corrupt"
            except (OSError, ValueError):
                post_plan_hash = "corrupt"
        else:
            post_plan_hash = "deleted"
    post_argv, post_src, post_err = _resolve_profile_argv(repo_real, post_policy, profile_name)
    post_prof_hash = sha256_json({"profile": profile_name, "source": post_src, "argv": post_argv}) if (post_err is None and post_argv) else ""

    candidate_mutated = (
        post_source_fp != pre_source_fp
        or post_rules_sha != pre_rules_sha
        or post_policy_sha != pre_policy_sha
        or post_git_head != pre_git_head
        or post_policy.config_sha256 != pre_config_sha
        or post_plan_hash != pre_plan_hash
        or post_prof_hash != profile_hash
    )

    stdout_excerpt = redact_text(raw_stdout[-1500:])
    stderr_excerpt = redact_text(raw_stderr[-1500:])
    counts: dict[str, int | None] = (
        dict(agg_node_counts) if agg_node_counts is not None
        else _parse_test_counts(profile_name, raw_stdout, raw_stderr, returncode=returncode)
    )
    per_test_outcomes = _parse_per_test_outcomes(raw_stdout, raw_stderr, unittest_start_dir=unittest_sd)
    req_ok, req_results, req_blockers = _verify_required_planned_tests(
        planned_tests,
        per_test_outcomes,
        collected_universe=collected_universe,
    )
    conflict_err = _detect_conflicting_runner_counts(counts, per_test_outcomes)

    tests_discovered = counts["discovered"]
    tests_executed = counts["executed"]
    tests_passed = counts["passed"]
    tests_failed = counts["failed"]
    tests_skipped = counts["skipped"]

    failure_reason = ""
    if timed_out:
        test_passed = False
        failure_reason = "runner_timeout"
    elif candidate_mutated:
        test_passed = False
        failure_reason = "candidate_changed_during_verification"
    elif not collection_ok:
        test_passed = False
        failure_reason = collection_error or "pytest_collection_failed"
    elif conflict_err is not None:
        test_passed = False
        failure_reason = conflict_err
    elif (tests_discovered is not None and tests_discovered <= 0) or (tests_executed is not None and tests_executed <= 0):
        test_passed = False
        failure_reason = "zero_tests_discovered"
    elif returncode != 0:
        test_passed = False
        failure_reason = f"runner_exit_{returncode}"
    elif tests_executed is None or tests_passed is None:
        test_passed = False
        failure_reason = "unknown_test_count"
    elif tests_failed and tests_failed > 0:
        test_passed = False
        failure_reason = f"tests_failed_{tests_failed}"
    elif tests_passed <= 0 or (tests_skipped is not None and tests_skipped >= tests_executed):
        test_passed = False
        failure_reason = "all_tests_skipped"
    elif planned_tests and not req_ok:
        test_passed = False
        failure_reason = req_blockers[0] if req_blockers else "required_planned_tests_unsatisfied"
    else:
        test_passed = True

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    diff_review_status = "review_required" if review_required else "clean"
    verification_kind = "exploratory" if exploratory else "required"
    can_promote = (
        (verification_kind == "required")
        and test_passed
        and req_ok
        and not review_required
        and not candidate_mutated
        and not is_smoke_under_active_plan
    )

    if is_smoke_under_active_plan and test_passed and not failure_reason:
        final_reason = "smoke_run_cannot_satisfy_active_plan_scope"
    else:
        final_reason = failure_reason or ("out_of_plan_changes_require_review" if review_required else "ok")

    receipt = {
        "verification_kind": verification_kind,
        "scope_key": scope_key,
        "run_seq": my_run_seq,
        "superseded_by_newer_run": False,
        "smoke_only": is_smoke_under_active_plan,
        "repo_checkout": str(repo_real),
        "git_head": pre_git_head,
        "snapshot_id": fresh["current_snapshot_id"],
        "generation_id": fresh["current_generation_id"],
        "source_fingerprint": pre_source_fp,
        "rules_sha256": pre_rules_sha,
        "policy_sha256": pre_policy_sha,
        "config_sha256": pre_config_sha,
        "config_trusted": policy.config_trusted,
        "candidate_mutated_during_run": candidate_mutated,
        "task_id": task_id or "",
        "plan_hash": pre_plan_hash,
        "planned_tests": planned_tests,
        "required_tests_satisfied": req_ok,
        "required_test_results": req_results,
        "required_test_blockers": req_blockers,
        "profile": profile_name,
        "profile_source": profile_source,
        "profile_argv": argv,
        "profile_hash": profile_hash,
        "returncode": returncode,
        "tests_discovered": tests_discovered,
        "tests_executed": tests_executed,
        "tests_passed": tests_passed,
        "tests_failed": tests_failed,
        "tests_skipped": tests_skipped,
        "passed": test_passed,
        "reason": final_reason,
        "review_required": review_required,
        "diff_review_status": diff_review_status,
        "out_of_plan_files": out_of_plan_files,
        "promoted": can_promote,
        "duration_ms": elapsed_ms,
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "stdout_excerpt": stdout_excerpt,
        "stderr_excerpt": stderr_excerpt,
    }

    # Commit receipts under scope lock with monotonic run_seq CAS so an older overlapping run NEVER overwrites a newer one!
    lock_path = sdir / ".verify.lock"
    seq_path = sdir / ".run_seq.json"
    superseded = False
    with exclusive_file_lock(lock_path):
        if True:
            latest_started_seq = my_run_seq
            if seq_path.is_file():
                try:
                    latest_started_seq = int(json.loads(seq_path.read_text(encoding="utf-8")).get("latest_started_seq") or my_run_seq)
                except (OSError, ValueError, TypeError):
                    latest_started_seq = my_run_seq
            existing_seq = 0
            lat_file = sdir / "LATEST_VERIFY.json"
            if lat_file.is_file():
                try:
                    existing_seq = int(json.loads(lat_file.read_text(encoding="utf-8")).get("run_seq") or 0)
                except (OSError, ValueError, TypeError):
                    existing_seq = 0

            if my_run_seq < latest_started_seq or my_run_seq < existing_seq:
                superseded = True
                receipt["superseded_by_newer_run"] = True
                receipt["promoted"] = False
                receipt["reason"] = "superseded_by_newer_verification_run"
                can_promote = False
            else:
                if task_id:
                    atomic_write_json(atlas_dir / "changes" / task_id / "verification.json", receipt)
                if verification_kind == "required":
                    atomic_write_json(sdir / "LATEST_VERIFY.json", receipt)
                if can_promote:
                    atomic_write_json(sdir / "VERIFIED.json", receipt)


    _append_verification_history(atlas_dir, receipt)

    if superseded:
        return EXIT_VERIFICATION_FAILED, receipt
    if can_promote:
        return EXIT_OK, receipt
    if is_smoke_under_active_plan and test_passed and not candidate_mutated:
        # Smoke run ran locally without promoting repo or active task scope
        return EXIT_OK, receipt
    return EXIT_VERIFICATION_FAILED, receipt


def generate_handoff(repo: Path, task_id: str | None = None) -> dict[str, Any]:
    """Generate a compact, redacted agent handoff packet bound to the current generation and single evaluated decision."""
    fresh = check_freshness(repo, task_id=task_id)
    snap = load_snapshot(repo)
    manifest = snap["manifest"]
    handoff: dict[str, Any] = {
        "repo_name": manifest.get("repo_name"),
        "snapshot_id": manifest.get("snapshot_id"),
        "generation_id": manifest.get("generation_id"),
        "active_scope": fresh.get("active_scope"),
        "verification_state": fresh["verification_state"],
        "stale": fresh["stale"],
        "verified": fresh["verified"],
        "ready": fresh.get("ready", fresh["verified"]),
        "reasons": fresh.get("reasons", []),
        "task_id": task_id or fresh.get("active_task_id") or "",
        "coverage": manifest.get("coverage", {}),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    eff_tid = task_id or fresh.get("active_task_id")
    if eff_tid:
        cdir = repo.resolve() / ".gistatlas" / "changes" / eff_tid
        for fname, key in (("plan.json", "plan"), ("verification.json", "verification")):
            p = cdir / fname
            if p.is_file():
                try:
                    obj = json.loads(p.read_text(encoding="utf-8"))
                    obj_snap = obj.get("snapshot_id") or obj.get("base_snapshot_id")
                    if obj_snap and obj_snap != manifest.get("snapshot_id"):
                        obj = {**obj, "historical": True, "stale_for_current_snapshot": True}
                    handoff[key] = obj
                except (OSError, ValueError):
                    handoff[f"{key}_corrupt"] = True
        # Derive impact strictly from committed LATEST_ATTEMPT.json if present (fallback to impact.json only if no attempt state)
        latest_att = cdir / "LATEST_ATTEMPT.json"
        if latest_att.is_file():
            try:
                att_meta = json.loads(latest_att.read_text(encoding="utf-8"))
                if att_meta.get("current_pack_valid") is True and att_meta.get("status") in {"ok", "committed"} and att_meta.get("impact_path"):
                    imp_file = cdir / att_meta["impact_path"]
                    if imp_file.is_file():
                        imp_obj = json.loads(imp_file.read_text(encoding="utf-8"))
                        if imp_obj.get("snapshot_id") and imp_obj.get("snapshot_id") != manifest.get("snapshot_id"):
                            imp_obj = {**imp_obj, "historical": True, "stale_for_current_snapshot": True}
                        handoff["impact"] = imp_obj
            except (OSError, ValueError):
                handoff["impact_corrupt"] = True
        elif (cdir / "impact.json").is_file():
            try:
                imp_obj = json.loads((cdir / "impact.json").read_text(encoding="utf-8"))
                if imp_obj.get("snapshot_id") and imp_obj.get("snapshot_id") != manifest.get("snapshot_id"):
                    imp_obj = {**imp_obj, "historical": True, "stale_for_current_snapshot": True}
                handoff["impact"] = imp_obj
            except (OSError, ValueError):
                handoff["impact_corrupt"] = True
        if cdir.is_dir():
            atomic_write_json(cdir / "handoff.json", handoff)
    return handoff
