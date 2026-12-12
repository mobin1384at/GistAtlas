"""Tests for polyglot parsers (PHP, JS/TS, SQL, YAML), CLI commands, and benchmark."""

from __future__ import annotations

import json
from pathlib import Path

from gistatlas.cli import main as cli_main
from gistatlas.constants import EXIT_OK
from gistatlas.graph.store import load_snapshot
from gistatlas.graph.sync import run_scan_or_sync
from gistatlas.mcp.server import handle_rpc_message
from gistatlas.metrics.benchmark import run_benchmark


def test_polyglot_php_jsts_sql_yaml_parsing(tmp_path: Path) -> None:
    repo = tmp_path / "poly"
    (repo / "phpapp" / "app").mkdir(parents=True)
    (repo / "phpapp" / "routes").mkdir(parents=True)
    (repo / "phpapp" / "lang" / "fa").mkdir(parents=True)
    (repo / "phpapp" / "lang" / "en").mkdir(parents=True)
    (repo / "phpapp" / "database").mkdir(parents=True)
    (repo / "web").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)

    (repo / "phpapp" / "app" / "LoanController.php").write_text(
        """<?php
namespace Shop;
use DomainException;
class LoanController {
    public function submit(): array {
        try {
            return ['ok' => true];
        } catch (DomainException $e) {
            return ['msg' => __('errors.bad_input')];
        }
    }
}
""",
        encoding="utf-8",
    )
    (repo / "phpapp" / "routes" / "web.php").write_text(
        """<?php
use Shop\\LoanController as Handler;
Route::prefix('desk')->middleware(['auth'])->group(function () {
    Route::post('/submit', [Handler::class, 'submit']);
});
// Route::get('/commented', [Handler::class, 'submit']);
""",
        encoding="utf-8",
    )
    (repo / "phpapp" / "lang" / "en" / "errors.php").write_text(
        "<?php\nreturn ['bad_input' => 'Check input'];\n",
        encoding="utf-8",
    )
    (repo / "phpapp" / "lang" / "fa" / "errors.php").write_text(
        "<?php\nreturn ['bad_input' => 'ورودی را بررسی کنید'];\n",
        encoding="utf-8",
    )
    (repo / "phpapp" / "database" / "init.sql").write_text(
        "CREATE TABLE holds (id INT, loan_id INT, FOREIGN KEY (loan_id) REFERENCES loans(id));\n",
        encoding="utf-8",
    )
    (repo / "web" / "client.js").write_text(
        'export async function send() { return fetch("/desk/submit", { method: "POST" }); }\n',
        encoding="utf-8",
    )
    (repo / "docker-compose.yml").write_text(
        "services:\n  queue:\n    image: redis:7\n  api:\n    image: app\n    depends_on:\n      - queue\n",
        encoding="utf-8",
    )
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "name: Poly checks\non: [push]\n",
        encoding="utf-8",
    )

    run_scan_or_sync(repo, full=True)
    snap = load_snapshot(repo)
    nodes_by_id = {n["id"]: n for n in snap["nodes"]}
    edge_pairs = {(e["type"], nodes_by_id[e["from"]]["qualified_name"], nodes_by_id[e["to"]]["qualified_name"]) for e in snap["edges"]}

    assert ("HANDLES", "Shop\\LoanController::submit", "http_api:POST /desk/submit") in edge_pairs
    assert ("INVOKES", "web/client.send", "http_api:POST /desk/submit") in edge_pairs
    assert ("REQUIRES_PERMISSION", "http_api:POST /desk/submit", "perm:auth") in edge_pairs
    assert ("MAPS_ERROR_TO", "error:DomainException", "locale:errors.bad_input") in edge_pairs
    assert ("FOREIGN_KEY_TO", "db.holds", "db.loans") in edge_pairs
    assert ("DEPENDS_ON", "infra:api", "infra:queue") in edge_pairs
    # Commented route must NOT exist!
    assert not any("/commented" in n["qualified_name"] for n in snap["nodes"])


def test_cli_end_to_end_and_benchmark(tmp_path: Path, capsys) -> None:
    assert cli_main(["doctor"]) == EXIT_OK
    doc_out = json.loads(capsys.readouterr().out)
    assert doc_out["data"]["version"] == "1.0.0"

    bench = run_benchmark(extra_files=12)
    assert bench["budget_respected"] is True
    assert bench["context_exit_code"] == EXIT_OK

    repo = tmp_path / "cli_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "app" / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text(
        "import unittest\nfrom app.calc import add\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(1, 2), 3)\n",
        encoding="utf-8",
    )
    ts_path = tmp_path / "trust.json"

    assert cli_main(["init", "--repo", str(repo), "--trust-store", str(ts_path)]) == EXIT_OK
    snap1 = json.loads(capsys.readouterr().out)["data"]["snapshot_id"]
    assert cli_main(["validate", "--repo", str(repo)]) == EXIT_OK
    capsys.readouterr()
    assert cli_main(["status", "--repo", str(repo)]) == EXIT_OK
    capsys.readouterr()
    assert cli_main(["search", "--repo", str(repo), "--query", "add"]) == EXIT_OK
    capsys.readouterr()
    assert cli_main(["context", "--repo", str(repo), "--task-id", "t1", "--request", "add function", "--budget", "1500"]) == EXIT_OK
    capsys.readouterr()
    assert cli_main(["impact", "--repo", str(repo), "--task-id", "t1"]) == EXIT_OK
    capsys.readouterr()
    assert cli_main(["plan", "--repo", str(repo), "--task-id", "t1", "--goal", "verify add", "--path", "app/calc.py"]) == EXIT_OK
    capsys.readouterr()
    assert cli_main(["verify", "--repo", str(repo), "--task-id", "t1", "--profile", "python-unittest", "--trust-store", str(ts_path)]) == EXIT_OK
    capsys.readouterr()
    assert cli_main(["release-check", "--repo", str(repo), "--trust-store", str(ts_path)]) == EXIT_OK
    capsys.readouterr()
    assert cli_main(["handoff", "--repo", str(repo), "--task-id", "t1"]) == EXIT_OK
    capsys.readouterr()
    assert cli_main(["render", "--repo", str(repo), "--output", str(tmp_path / "out.html"), "--compare-snapshot", snap1, "--task-id", "t1", "--lang", "fa"]) == EXIT_OK
    capsys.readouterr()
    assert (tmp_path / "out.html").is_file()

    # MCP initialize & tools/list
    init_resp = handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp["result"]["serverInfo"]["version"] == "1.0.0"
    list_resp = handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(list_resp["result"]["tools"]) == 5
