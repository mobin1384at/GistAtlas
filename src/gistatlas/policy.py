"""Security policy, secret redaction, root containment, safe Git, and external trust store."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib
from typing import Any

from gistatlas.security import has_reserved_state_segment
from gistatlas.constants import (
    DEFAULT_IGNORE_DIRS,
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_GRAPH_NODES,
    DEFAULT_SLOW_PARSE_THRESHOLD_S,
    DEFAULT_SECRET_GLOBS,
)

# Secret redaction patterns applied across cache, evidence, logs, HTML, and handoff
_SECRET_PATTERNS: tuple[
tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\b(sk|pk)_(live|test)_[A-Za-z0-9]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bGISTATLAS_SECRET_CANARY_[A-Za-z0-9_\-]+\b"), "[REDACTED_CANARY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{16,}"), r"\1 [REDACTED_TOKEN]"),
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^:\s/@]+:)([^@\s/]+)(@)"), r"\1[REDACTED_PASSWORD]\3"),
    (
        re.compile(r"""(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|client[_-]?secret|private[_-]?key)\b(\s*[:=]\s*["']?)([^\s"',;]{8,})(["']?)"""),
        r"\1\2[REDACTED]\4",
    ),
)


def redact_text(text: str) -> str:
    """Redact secret tokens, passwords, private keys, and credentials from text."""
    if not text:
        return text
    result = text
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_value(value: Any) -> Any:
    """Recursively redact strings inside dicts, lists, and tuples."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_value(v) for v in value)
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    return value


def assert_within_root(root: Path, target: Path, *, allow_equal: bool = False) -> Path:
    """Resolve both paths and ensure target stays strictly inside root (blocks traversal & symlink escape)."""
    root_real = root.resolve()
    target_real = target.resolve()
    if allow_equal and target_real == root_real:
        return target_real
    try:
        target_real.relative_to(root_real)
    except ValueError as exc:
        raise PermissionError(f"Path escapes containment root: {target} (root: {root_real})") from exc
    if not allow_equal and target_real == root_real:
        raise PermissionError(f"Target path must be a child of containment root: {root_real}")
    return target_real


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_json(obj: Any) -> str:
    encoded = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return sha256_bytes(encoded)


def safe_git_run(repo: Path, args: list[str], *, timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
    """Run read-only git commands with repo hooks, fsmonitor, and global/system config disabled."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LC_ALL": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "none",
    }
    cmd = [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "core.autocrlf=false",
        "-c", "protocol.file.allow=never",
        "-c", "safe.directory=*",
        *args,
    ]
    return subprocess.run(
        cmd,
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def default_trust_store_path() -> Path:
    """Return external trust store path outside any scanned repository."""
    env_path = os.environ.get("GISTATLAS_TRUST_STORE")
    if env_path:
        return Path(env_path).expanduser().resolve()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".config")
    return (base / "gistatlas" / "trust_store.json").resolve()


class TrustStore:
    """External trust boundary for runner profiles and owner rule approvals (never stored in scanned repo)."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = (path or default_trust_store_path()).resolve()

    def _load(self) -> dict[str, Any]:
        if not self.path.is_file():
            return {"version": "2.0.0", "repos": {}}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("repos"), dict):
                return data
        except (OSError, ValueError):
            pass
        return {"version": "2.0.0", "repos": {}}

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, self.path)

    def _repo_key(self, repo: Path) -> str:
        return str(repo.resolve())

    def approve_config(self, repo: Path, config_sha256: str) -> None:
        data = self._load()
        entry = data["repos"].setdefault(self._repo_key(repo), {})
        entry["approved_config_sha256"] = config_sha256
        self._save(data)

    def is_config_approved(self, repo: Path, config_sha256: str) -> bool:
        data = self._load()
        entry = data["repos"].get(self._repo_key(repo), {})
        return bool(config_sha256) and entry.get("approved_config_sha256") == config_sha256

    def approve_rules(self, repo: Path, rules_sha256: str) -> None:
        data = self._load()
        entry = data["repos"].setdefault(self._repo_key(repo), {})
        entry["approved_rules_sha256"] = rules_sha256
        self._save(data)

    def is_rules_approved(self, repo: Path, rules_sha256: str) -> bool:
        data = self._load()
        entry = data["repos"].get(self._repo_key(repo), {})
        return bool(rules_sha256) and entry.get("approved_rules_sha256") == rules_sha256


@dataclass
class ScanPolicy:
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_graph_nodes: int = DEFAULT_MAX_GRAPH_NODES
    slow_parse_threshold_s: float = DEFAULT_SLOW_PARSE_THRESHOLD_S
    ignore_dirs: tuple[str, ...] = tuple(sorted(DEFAULT_IGNORE_DIRS))
    secret_globs: tuple[str, ...] = DEFAULT_SECRET_GLOBS
    extra_include_patterns: tuple[str, ...] = ()
    extra_ignore_patterns: tuple[str, ...] = ()
    legacy_exclusions: tuple[str, ...] = ()
    verify_profiles: dict[str, dict[str, Any]] = field(default_factory=dict)
    config_sha256: str = ""
    config_trusted: bool = False

    def policy_fingerprint(self) -> str:
        return sha256_json({
            "max_file_bytes": self.max_file_bytes,
            "max_graph_nodes": self.max_graph_nodes,
            "slow_parse_threshold_s": self.slow_parse_threshold_s,
            "ignore_dirs": list(self.ignore_dirs),
            "secret_globs": list(self.secret_globs),
            "extra_include_patterns": list(self.extra_include_patterns),
            "extra_ignore_patterns": list(self.extra_ignore_patterns),
            "legacy_exclusions":list(self.legacy_exclusions),
        })

    def is_secret_path(self, rel_posix: str) -> bool:
        name = Path(rel_posix).name
        for pat in self.secret_globs:
            if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_posix, pat):
                return True
        return False

    def is_explicitly_included(self, rel_posix: str) -> bool:
        if has_reserved_state_segment(rel_posix):
            return False
        for pat in self.extra_include_patterns:
            if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(Path(rel_posix).name, pat):
                return True
        return False

    def is_ignored(self, rel_posix: str) -> bool:
        if has_reserved_state_segment(rel_posix):
            return True
        if self.is_secret_path(rel_posix):
            return True
        if any(fnmatch.fnmatch(rel_posix,p) or fnmatch.fnmatch(Path(rel_posix).name,p) for p in self.legacy_exclusions):
            return True
        if self.is_explicitly_included(rel_posix):
            return False
        parts = Path(rel_posix).parts
        for part in parts[:-1]:
            if part in self.ignore_dirs:
                return True
        for pat in self.extra_ignore_patterns:
            if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(Path(rel_posix).name, pat):
                return True
        return False


def load_policy(repo: Path, trust_store: TrustStore | None = None) -> ScanPolicy:
    """Load scan policy from .gistatlas/config.toml (non-executable limits only; executable verify profiles require trust)."""
    policy = ScanPolicy()
    legacy=repo/".codeatlas"/"config.toml"
    if legacy.parent.is_symlink() or legacy.is_symlink():
        raise ValueError("Review linked legacy configuration before scanning.")
    if legacy.is_file():
        prior=tomllib.loads(legacy.read_text(encoding="utf-8")).get("scan",{})
        patterns=prior.get("extra_ignore_patterns",[])
        if not isinstance(patterns,list) or not all(isinstance(x,str) for x in patterns):
            raise ValueError("Review invalid legacy exclusion patterns.")
        policy.legacy_exclusions=tuple(patterns)
    cfg_path = repo / ".gistatlas" / "config.toml"
    if not cfg_path.is_file():
        return policy
    raw = cfg_path.read_bytes()
    cfg_hash = sha256_bytes(raw)
    policy.config_sha256 = cfg_hash
    ts = trust_store or TrustStore()
    policy.config_trusted = ts.is_config_approved(repo, cfg_hash)

    try:
        parsed = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return policy

    scan_cfg = parsed.get("scan", {}) if isinstance(parsed.get("scan"), dict) else {}
    if isinstance(scan_cfg.get("max_file_bytes"), int) and scan_cfg["max_file_bytes"] > 0:
        policy.max_file_bytes = scan_cfg["max_file_bytes"]
    if isinstance(scan_cfg.get("max_graph_nodes"), int) and scan_cfg["max_graph_nodes"] > 0:
        policy.max_graph_nodes = scan_cfg["max_graph_nodes"]
    raw_slow = scan_cfg.get("slow_parse_threshold_s", scan_cfg.get("parse_timeout_s"))
    if isinstance(raw_slow, (int, float)) and raw_slow > 0:
        policy.slow_parse_threshold_s = float(raw_slow)
    if isinstance(scan_cfg.get("extra_include_patterns"), list):
        policy.extra_include_patterns = tuple(str(x) for x in scan_cfg["extra_include_patterns"] if isinstance(x, str))
    if isinstance(scan_cfg.get("extra_ignore_patterns"), list):
        policy.extra_ignore_patterns = tuple(str(x) for x in scan_cfg["extra_ignore_patterns"] if isinstance(x, str))

    # Store verify profiles so caller knows they exist, but NEVER execute them unless policy.config_trusted is True
    verify_cfg = parsed.get("verify", {})
    if isinstance(verify_cfg, dict):
        profiles = verify_cfg.get("profiles", verify_cfg)
        if isinstance(profiles, dict):
            cleaned: dict[str, dict[str, Any]] = {}
            for name, val in profiles.items():
                if isinstance(val, dict):
                    cleaned[str(name)] = val
            policy.verify_profiles = cleaned
    return policy


def compute_rules_fingerprint(repo: Path) -> tuple[str, list[dict[str, Any]]]:
    """Read .gistatlas/constraints/*.json deterministically and compute their combined SHA-256."""
    constraints_dir = repo / ".gistatlas" / "constraints"
    if not constraints_dir.is_dir():
        return sha256_bytes(b""), []
    rules: list[dict[str, Any]] = []
    hasher = hashlib.sha256()
    for p in sorted(constraints_dir.glob("*.json")):
        if not p.is_file() or p.is_symlink():
            continue
        raw = p.read_bytes()
        hasher.update(p.name.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(raw)
        hasher.update(b"\0")
        try:
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        rules.append({**item, "_source_file": f".gistatlas/constraints/{p.name}"})
            elif isinstance(data, dict):
                rules.append({**data, "_source_file": f".gistatlas/constraints/{p.name}"})
        except (ValueError, UnicodeDecodeError):
            continue
    return hasher.hexdigest(), rules
