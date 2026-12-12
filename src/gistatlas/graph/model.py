"""Canonical graph data model, collision-free IDs, and exact o200k_base token counting."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
import hashlib
import os
import re
from typing import Any

from gistatlas.constants import STATUS_STATIC_CONFIRMED

_TIKTOKEN_ENC = None
_TIKTOKEN_CHECKED = False
_TIKTOKEN_CACHE_ENV: str | None = None


class ExactTokenizerUnavailableError(RuntimeError):
    """Raised in strict budget mode when exact o200k_base encoding cannot be loaded."""


def reset_tokenizer_cache() -> None:
    """Reset cached tokenizer state (useful when TIKTOKEN_CACHE_DIR changes or in tests)."""
    global _TIKTOKEN_ENC, _TIKTOKEN_CHECKED, _TIKTOKEN_CACHE_ENV
    _TIKTOKEN_ENC = None
    _TIKTOKEN_CHECKED = False
    _TIKTOKEN_CACHE_ENV = None


def get_tokenizer_info() -> tuple[Any, str]:
    """Return (encoding_obj_or_None, tokenizer_name). Re-checks if TIKTOKEN_CACHE_DIR changed."""
    global _TIKTOKEN_ENC, _TIKTOKEN_CHECKED, _TIKTOKEN_CACHE_ENV
    cur_env = os.environ.get("TIKTOKEN_CACHE_DIR")
    if not _TIKTOKEN_CHECKED or cur_env != _TIKTOKEN_CACHE_ENV:
        _TIKTOKEN_CHECKED = True
        _TIKTOKEN_CACHE_ENV = cur_env
        try:
            # Offline by design. Only dependency provisioning may fetch BPE data.
            import tempfile
            from pathlib import Path
            import hashlib
            cache=os.environ.get("TIKTOKEN_CACHE_DIR",os.environ.get("DATA_GYM_CACHE_DIR",os.path.join(tempfile.gettempdir(),"data-gym-cache")))
            asset=Path(cache)/"fb374d419588a4632f3f557e76b4b70aebbca790"
            if not cache or not asset.is_file() or hashlib.sha256(asset.read_bytes()).hexdigest()!="446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d":
                raise ExactTokenizerUnavailableError("Prepare the verified o200k_base cache first.")
            import tiktoken  # type: ignore
            _TIKTOKEN_ENC = tiktoken.get_encoding("o200k_base")
        except Exception:
            _TIKTOKEN_ENC = None
    if _TIKTOKEN_ENC is not None:
        return _TIKTOKEN_ENC, "o200k_base"
    return None, "byte_estimate_fallback"


def is_exact_tokenizer_available() -> bool:
    """Return True iff the exact o200k_base tokenizer is currently loaded and ready."""
    enc, _ = get_tokenizer_info()
    return enc is not None


def count_tokens(text: str, *, strict: bool = False) -> int:
    """Count exact o200k_base tokens when available.

    In strict mode (strict=True), raises ExactTokenizerUnavailableError rather than
    silently succeeding on a heuristic estimate.
    """
    if not text:
        return 0
    enc, _ = get_tokenizer_info()
    if enc is not None:
        return len(enc.encode_ordinary(text))
    if strict:
        raise ExactTokenizerUnavailableError(
            "Exact o200k_base tokenizer is unavailable in this environment (cold or corrupt cache)."
        )
    # Conservative approximate estimate (UTF-8 byte ceiling / 3 -> never underestimates typical JSON/code)
    b = len(text.encode("utf-8"))
    return max(1, (b + 2) // 3)


def count_tokens_safe_upper_bound(text: str) -> int:
    """Return exact token count if o200k_base is available, else UTF-8 byte length (guaranteed >= o200k_base tokens)."""
    if not text:
        return 0
    enc, _ = get_tokenizer_info()
    if enc is not None:
        return len(enc.encode_ordinary(text))
    return len(text.encode("utf-8"))


def _slug(value: str, limit: int = 36) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_")
    if not cleaned:
        cleaned = "item"
    return cleaned[:limit]


def make_node_id(kind: str, qualified_name: str, path: str = "", locale: str = "") -> str:
    """Collision-free canonical node ID preserving exact un-sanitized identity in SHA-256."""
    raw = f"{kind}\0{qualified_name}\0{path}\0{locale}".encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()[:16]
    return f"{kind}:{_slug(qualified_name)}:{digest}"


def make_evidence_id(path: str, start_line: int, end_line: int, claim: str) -> str:
    raw = f"{path}\0{start_line}\0{end_line}\0{claim}".encode("utf-8")
    return f"ev:{hashlib.sha256(raw).hexdigest()[:16]}"


def make_edge_id(src: str, dst: str, edge_type: str) -> str:
    raw = f"{src}\0{dst}\0{edge_type}".encode("utf-8")
    return f"ed:{hashlib.sha256(raw).hexdigest()[:16]}"


@dataclass
class Evidence:
    id: str
    path: str
    start_line: int
    end_line: int
    claim: str
    excerpt: str = ""
    status: str = STATUS_STATIC_CONFIRMED

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Node:
    id: str
    kind: str
    name: str
    qualified_name: str
    path: str = ""
    language: str = ""
    start_line: int = 0
    end_line: int = 0
    status: str = STATUS_STATIC_CONFIRMED
    evidence_ids: list[str] = field(default_factory=list)
    properties: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Edge:
    id: str
    src: str
    dst: str
    type: str
    status: str = STATUS_STATIC_CONFIRMED
    evidence_ids: list[str] = field(default_factory=list)
    properties: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "from": self.src,
            "to": self.dst,
            "type": self.type,
            "status": self.status,
            "evidence_ids": self.evidence_ids,
            "properties": self.properties,
        }


@dataclass
class UnresolvedRef:
    path: str
    line: int
    source_symbol: str
    target_expression: str
    relation_type: str
    reason: str
    candidates: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PendingEdge:
    """Unresolved or cross-file edge emitted by a parser for Pass-2 resolution."""
    source_qualified: str
    source_kind: str
    target_hint: str
    target_kind: str
    relation: str
    path: str
    start_line: int
    end_line: int
    claim: str
    excerpt: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FileParseResult:
    path: str
    language: str
    sha256: str
    status: str  # parsed_ok, parse_error, inventory_only
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    pending_edges: list[dict[str, Any]] = field(default_factory=list)
    unresolved: list[dict[str, Any]] = field(default_factory=list)
    imports: dict[str, str] = field(default_factory=dict)
    exports: dict[str, str] = field(default_factory=dict)
    constants: dict[str, str] = field(default_factory=dict)
    error_message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
