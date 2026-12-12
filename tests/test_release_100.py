"""End-user regressions for the stable distribution."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from gistatlas.parsers.python_parser import parse_python
from gistatlas.retrieval.ranking import focus_body
from gistatlas.graph.model import count_tokens


def run(root, *args, previous="", rc=0, extra=None):
    result = subprocess.run([sys.executable, "-I", "-m", "gistatlas", *args, "--repo", str(root)],
                            text=True, capture_output=True, input=previous, timeout=40,
                            env={**os.environ, **(extra or {})})
    assert result.returncode == rc, (result.returncode, result.stdout[:160], result.stderr[:160])
    return result.stdout


def parsed(text):
    result = parse_python("tests/test_flow.py", text, hashlib.sha256(text.encode()).hexdigest())
    return {n["name"]:n.get("properties", {}) for n in result.nodes}


def test_http_assertion_evidence_is_not_setup():
    data = parsed("""
def test_false():
    timeout = 200
    assert timeout == 200
    assert reply.status_code != 409
    assert reply.status_code > 202
    self.assertEqual(attempts, 422, "diagnostic")

def test_real():
    assert response.status_code == 202
    self.assertEqual(response["status"], 422)
    self.assertEqual(handle(), {"status": 409, "message": "closed"})
""")
    assert "asserted_statuses" not in data["test_false"]
    assert data["test_real"]["asserted_statuses"] == [202,409,422]


def test_only_returned_success_is_exposed():
    data = parsed("""
def decision(opened):
    if not opened:
        raise ValueError()
    return "queued"
def handler():
    try:
        mock = {"status": 207}
        return {"status": 202, "message": decision(True)}
    except ValueError:
        return {"status": 422}
def ambiguous():
    return {"status": 404, "message": "missing"}
""")
    assert data["handler"]["success_http_status"] == 202
    assert data["handler"]["success_callee"] == "decision"
    assert data["decision"]["success_return_value"] == "queued"
    assert data["decision"]["success_line"] == 5
    assert "success_http_status" not in data["ambiguous"]


def test_focused_excerpt_must_keep_executable_statements():
    tail = "\n\ndef subtotal(n):\n    return n*4\n"
    assert focus_body("x.py", "import math"+tail, "subtotal") == "@ x.py:3-4\n"+tail.lstrip()
    for prefix in ["import math as m", "import math; minimum = 42", "from x import *",
                   "from __future__ import annotations","from x import (\n    a,\n)"]:
        assert focus_body("x.py",prefix+tail,"subtotal") is None
    assert focus_body("x.py","import math"+tail,"explain import") is None


def test_reuse_requires_matching_snapshot_and_complete_packet(tmp_path):
    f = tmp_path/"calc.py"
    f.write_text("def subtotal(n):\n"+"    # explanatory line\n"*28+"    return n * 43\n")
    run(tmp_path,"scan","--full")
    command = ("context","--view","agent","--task-id","order","--request","Explain subtotal in calc.py")
    first = run(tmp_path,*command)
    assert "@ calc.py\n" in first
    repeated = run(tmp_path,*command,"--reuse-stdin",previous=first)
    assert "= calc.py sha256:" in repeated and count_tokens(repeated)<count_tokens(first)
    for prior in (first[:-12], repeated, first.replace("43","44"), first.replace("snap_","wrong_")):
        assert "@ calc.py\n" in run(tmp_path,*command,"--reuse-stdin",previous=prior)
    (tmp_path/"other.py").write_text("VALUE = 1234\n")
    run(tmp_path,*command,"--reuse-stdin",previous=first,rc=3)
    run(tmp_path,"sync")
    assert "@ calc.py\n" in run(tmp_path,*command,"--reuse-stdin",previous=first)


def test_published_brief_and_cold_cache(tmp_path):
    (tmp_path/"a.py").write_text("def amount(x): return 2*x\n")
    run(tmp_path,"scan","--full")
    full = json.loads(run(tmp_path,"status"))["data"]
    brief = json.loads(run(tmp_path,"status","--brief"))["data"]
    for key in ("stale","verified","current_snapshot_id","current_generation_id","blockers","reasons"):
        assert brief[key] == full.get(key,[])
    run(tmp_path,"context","--request","Explain amount","--budget","100","--view","agent",
        extra={"TIKTOKEN_CACHE_DIR":str(tmp_path/"absent")},rc=6)
    assert not (tmp_path/"absent").exists()


def test_policy_violation_returns_single_document(tmp_path):
    run(tmp_path,"scan","--full")
    raw = run(tmp_path,"context","--task-id","../x","--view","agent","--request","Explain this",rc=2)
    assert raw.startswith("policy:") and len(raw.splitlines())==1
    output = run(tmp_path,"status","--task-id","../x",rc=2)
    assert json.loads(output)["status"]=="error"


def test_atlas_does_not_export_runner_paths(tmp_path):
    import base64
    import re
    repo = tmp_path/"sample"
    (repo/"tests").mkdir(parents=True)
    (repo/"tests/test_health.py").write_text(
        "import unittest\nclass Smoke(unittest.TestCase):\n    def test_pass(self):\n        self.assertTrue(True)\n")
    run(repo,"scan","--full")
    run(repo,"verify","--profile","python-unittest")
    output = tmp_path/"owner.html"
    run(repo,"render","--output",str(output))
    raw = re.search(r'id="gistatlas-data"[^>]*>([^<]+)',output.read_text())[1]
    payload = json.loads(base64.b64decode(raw))
    receipt = payload["verification_receipt"]
    assert receipt["passed"] and receipt["profile"]=="python-unittest"
    assert "repo_checkout" not in receipt and "profile_argv" not in receipt
    assert str(repo) not in json.dumps(payload) and sys.executable not in json.dumps(payload)


def test_impact_uses_a_stable_direct_test_relation(tmp_path):
    (tmp_path/"price.py").write_text("def amount(x):\n    return 2*x\n")
    (tmp_path/"tests").mkdir()
    (tmp_path/"tests/test_cost.py").write_text(
        "from price import amount\n\ndef test_cost():\n    assert amount(4)==8\n")
    run(tmp_path,"scan","--full")
    for _ in range(3):
        data = json.loads(run(tmp_path,"impact","--target","price.py","--brief"))["data"]
        assert data["affected_tests"] == [["tests/test_cost.py",1,"VERIFIES (price.py)"]]
