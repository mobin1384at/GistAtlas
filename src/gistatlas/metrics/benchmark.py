"""Clean, disposable self-benchmark for GistAtlas (never leaves target repo stale)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import time
from typing import Any

from gistatlas.graph.model import count_tokens, get_tokenizer_info
from gistatlas.graph.sync import run_scan_or_sync
from gistatlas.retrieval.context import build_context_pack


def run_benchmark(extra_files: int = 80) -> dict[str, Any]:
    """Run a clean full-scan vs 1-file warm sync + context budget benchmark in a disposable temp repo."""
    _, tok_name = get_tokenizer_info()
    with tempfile.TemporaryDirectory(prefix="gistatlas_bench_") as tmp:
        repo = Path(tmp) / "sample_repo"
        (repo / "app").mkdir(parents=True)
        (repo / "tests").mkdir(parents=True)
        (repo / "locales").mkdir(parents=True)

        (repo / "app" / "pricing.py").write_text(
            "def compute_total(price, qty):\n    return price * qty\n",
            encoding="utf-8",
        )
        (repo / "app" / "checkout.py").write_text(
            "from app.pricing import compute_total\n\ndef confirm_order(price, qty):\n    return compute_total(price, qty)\n",
            encoding="utf-8",
        )
        (repo / "tests" / "test_checkout.py").write_text(
            "import unittest\nfrom app.checkout import confirm_order\n\nclass CheckoutTests(unittest.TestCase):\n    def test_confirm(self):\n        self.assertEqual(confirm_order(10, 2), 20)\n",
            encoding="utf-8",
        )
        (repo / "locales" / "fa.json").write_text(
            '{"checkout_closed": "پذیرش سفارش امروز بسته است."}\n',
            encoding="utf-8",
        )
        for i in range(extra_files):
            (repo / "app" / f"module_{i:03d}.py").write_text(
                f"def helper_{i}(x):\n    return x + {i}\n",
                encoding="utf-8",
            )

        full_res = run_scan_or_sync(repo, full=True)

        # Single-file edit + warm incremental sync (repo stays clean & fresh after)
        p = repo / "app" / "pricing.py"
        p.write_text(p.read_text(encoding="utf-8") + "\n# warm sync edit\n", encoding="utf-8")
        sync_res = run_scan_or_sync(repo, full=False)

        t0 = time.perf_counter()
        code, ctx = build_context_pack(
            repo,
            task_id="bench-01",
            request="Change confirm_order pricing calculation and verify checkout tests",
            budget=1500,
        )
        ctx_ms = round((time.perf_counter() - t0) * 1000, 2)

        full_repo_tokens = sum(
            count_tokens(f.read_text(encoding="utf-8", errors="replace"))
            for f in repo.rglob("*")
            if f.is_file() and ".gistatlas" not in f.parts
        )
        return {
            "tokenizer": tok_name,
            "files": full_res["eligible_files"],
            "full_scan_ms": full_res["duration_ms"],
            "warm_sync_ms": sync_res["duration_ms"],
            "sync_to_full_ratio": round(sync_res["duration_ms"] / max(0.01, full_res["duration_ms"]), 3),
            "context_exit_code": code,
            "context_ms": ctx_ms,
            "full_repo_tokens": full_repo_tokens,
            "emitted_context_json_tokens": ctx.get("budget", {}).get("emitted_json_tokens"),
            "emitted_context_md_tokens": ctx.get("budget", {}).get("context_md_tokens"),
            "budget_limit": ctx.get("budget", {}).get("limit"),
            "budget_respected": (ctx.get("budget", {}).get("emitted_json_tokens", 999999) <= 1500),
        }
