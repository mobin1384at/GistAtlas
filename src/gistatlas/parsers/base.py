"""Base parser helpers shared by language-specific parsers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from gistatlas.constants import STATUS_STATIC_CONFIRMED
from gistatlas.graph.model import (
    Edge,
    Evidence,
    FileParseResult,
    Node,
    PendingEdge,
    UnresolvedRef,
    make_edge_id,
    make_evidence_id,
    make_node_id,
)
from gistatlas.policy import redact_text


class ParseBuilder:
    """Convenient accumulator for a single file's redacted parse facts."""

    def __init__(self, path: str, language: str, sha256: str, text: str) -> None:
        self.path = path
        self.language = language
        self.sha256 = sha256
        self.lines = text.splitlines()
        self._nodes: dict[str, Node] = {}
        self._edges: dict[str, Edge] = {}
        self._evidence: dict[str, Evidence] = {}
        self.pending_edges: list[PendingEdge] = []
        self.unresolved: list[UnresolvedRef] = []
        self.imports: dict[str, str] = {}
        self.exports: dict[str, str] = {}
        self.constants: dict[str, str] = {}

    def line_excerpt(self, line_no: int) -> str:
        if 1 <= line_no <= len(self.lines):
            return redact_text(self.lines[line_no - 1].strip()[:200])
        return ""

    def add_evidence(
        self,
        start_line: int,
        end_line: int,
        claim: str,
        excerpt: str | None = None,
        status: str = STATUS_STATIC_CONFIRMED,
    ) -> str:
        sl = max(1, start_line)
        el = max(sl, end_line)
        ev_id = make_evidence_id(self.path, sl, el, claim)
        if ev_id not in self._evidence:
            ex = redact_text(excerpt) if excerpt is not None else self.line_excerpt(sl)
            self._evidence[ev_id] = Evidence(
                id=ev_id,
                path=self.path,
                start_line=sl,
                end_line=el,
                claim=claim,
                excerpt=ex,
                status=status,
            )
        return ev_id

    def add_node(
        self,
        kind: str,
        name: str,
        qualified_name: str,
        start_line: int = 1,
        end_line: int = 1,
        *,
        path: str | None = None,
        locale: str = "",
        status: str = STATUS_STATIC_CONFIRMED,
        claim: str | None = None,
        properties: dict[str, Any] | None = None,
    ) -> str:
        node_path = self.path if path is None else path
        nid = make_node_id(kind, qualified_name, node_path, locale)
        ev_id = self.add_evidence(start_line, end_line, claim or f"Defines {kind} {qualified_name}", status=status)
        if nid not in self._nodes:
            self._nodes[nid] = Node(
                id=nid,
                kind=kind,
                name=name,
                qualified_name=qualified_name,
                path=node_path,
                language=self.language,
                start_line=max(1, start_line),
                end_line=max(1, end_line),
                status=status,
                evidence_ids=[ev_id],
                properties=dict(properties or {}),
            )
        else:
            existing = self._nodes[nid]
            if ev_id not in existing.evidence_ids:
                existing.evidence_ids.append(ev_id)
            if properties:
                existing.properties.update(properties)
        return nid

    def add_edge(
        self,
        src: str,
        dst: str,
        edge_type: str,
        start_line: int,
        end_line: int,
        claim: str,
        *,
        status: str = STATUS_STATIC_CONFIRMED,
        properties: dict[str, Any] | None = None,
    ) -> str:
        eid = make_edge_id(src, dst, edge_type)
        ev_id = self.add_evidence(start_line, end_line, claim, status=status)
        if eid not in self._edges:
            self._edges[eid] = Edge(
                id=eid,
                src=src,
                dst=dst,
                type=edge_type,
                status=status,
                evidence_ids=[ev_id],
                properties=dict(properties or {}),
            )
        else:
            if ev_id not in self._edges[eid].evidence_ids:
                self._edges[eid].evidence_ids.append(ev_id)
        return eid

    def add_pending(
        self,
        source_qualified: str,
        source_kind: str,
        target_hint: str,
        target_kind: str,
        relation: str,
        start_line: int,
        end_line: int,
        claim: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.pending_edges.append(
            PendingEdge(
                source_qualified=source_qualified,
                source_kind=source_kind,
                target_hint=target_hint,
                target_kind=target_kind,
                relation=relation,
                path=self.path,
                start_line=max(1, start_line),
                end_line=max(start_line, end_line),
                claim=claim,
                excerpt=self.line_excerpt(start_line),
                metadata=dict(metadata or {}),
            )
        )

    def add_unresolved(
        self,
        line: int,
        source_symbol: str,
        target_expression: str,
        relation_type: str,
        reason: str,
        candidates: list[str] | None = None,
    ) -> None:
        self.unresolved.append(
            UnresolvedRef(
                path=self.path,
                line=max(1, line),
                source_symbol=source_symbol,
                target_expression=redact_text(target_expression),
                relation_type=relation_type,
                reason=reason,
                candidates=list(candidates or []),
            )
        )

    def build(self, status: str = "parsed_ok", error_message: str = "") -> FileParseResult:
        return FileParseResult(
            path=self.path,
            language=self.language,
            sha256=self.sha256,
            status=status,
            nodes=[n.to_dict() for n in self._nodes.values()],
            edges=[e.to_dict() for e in self._edges.values()],
            evidence=[ev.to_dict() for ev in self._evidence.values()],
            pending_edges=[p.to_dict() for p in self.pending_edges],
            unresolved=[u.to_dict() for u in self.unresolved],
            imports=dict(self.imports),
            exports=dict(self.exports),
            constants=dict(self.constants),
            error_message=error_message,
        )
