"""Build from a clean Git export. Output is a fresh directory outside that export."""
import argparse
import gzip
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path
sys.dont_write_bytecode = True
from release import encode, need, preflight, sha, tree

ROOT = Path(__file__).resolve().parents[1]
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
EPOCH = 1609459200


def canonical_tar(path):
    """Set tar/gzip mtimes, modes and ownership explicitly."""
    data = io.BytesIO()
    with tarfile.open(path, "r:gz") as source, tarfile.open(fileobj=data, mode="w") as out:
        for m in sorted(source, key=lambda m: m.name):
            need(m.isdir() or m.isfile(), "Unexpected member")
            m.mtime = EPOCH
            m.pax_headers = {}
            m.uid = m.gid = 0
            m.uname = m.gname = ""
            m.mode = 0o755 if m.isdir() else 0o644
            out.addfile(m, source.extractfile(m) if m.isfile() else None)
    path.write_bytes(gzip.compress(data.getvalue(), mtime=EPOCH))


def sbom(deps, digest, profile):
    licenses = {"certifi":"MPL-2.0", "requests":"Apache-2.0", "idna":"BSD-3-Clause",
                "regex":"Apache-2.0 AND CNRI-Python"}
    links = {"tiktoken":["regex","requests"], "requests":["certifi","charset-normalizer","idna","urllib3"]}
    names = {r["name"]:r["version"] for r in deps}
    names["gistatlas"] = VERSION

    def ref(name):
        return "pkg:pypi/" + name.lower() + "@" + names[name]

    def component(name, digest):
        app = name == "gistatlas"
        lic = "Apache-2.0" if app else licenses.get(name,"MIT")
        return {"name":name,"version":names[name],"type":"application" if app else "library",
                "bom-ref":ref(name),"purl":ref(name),"hashes":[{"alg":"SHA-256","content":digest}],
                "licenses":[{"expression":lic}]}
    links["gistatlas"] = ["PyYAML","tiktoken"] + [n for n in names if n.startswith("tree-sitter")]
    return {"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
            "metadata":{"component":component("gistatlas",digest),
                        "properties":[{"name":"gistatlas:profile","value":profile}]},
            "components":[component(r["name"],r["sha256"]) for r in deps],
            "dependencies":[{"ref":ref(n),"dependsOn":[ref(d) for d in links.get(n,[])]} for n in names]}


def build(out, full_sbom):
    need(not out.exists() and not out.is_relative_to(ROOT), "Choose a fresh external folder")
    files = tree(ROOT)
    need(not any(k.startswith("dist/") for k in files), "Use a clean source export")
    shutil.copytree(ROOT, out)
    dist = out / "dist"
    dist.mkdir()
    rel = out / "release"
    env = dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH), PYTHONHASHSEED="0", TZ="UTC")
    with tempfile.TemporaryDirectory() as temp:
        copy = Path(temp) / "source"
        shutil.copytree(ROOT, copy)
        for target in ["sdist", "wheel"]:
            subprocess.run([sys.executable,"-B","-c",
                            "import sys, setuptools.build_meta as m; m.build_"+target+"(sys.argv[1])",
                            str(dist)], cwd=copy, env=env, check=True)
    canonical_tar(next(dist.glob("*.tar.gz")))
    with zipfile.ZipFile(dist/f"gistatlas-{VERSION}-skill.zip", "x") as archive:
        for n, content in sorted(tree(out/"skills"/"gistatlas").items()):
            info = zipfile.ZipInfo("gistatlas/"+n, (2021,1,1,0,0,0))
            info.external_attr = 0o100644 << 16
            archive.writestr(info, content, compress_type=zipfile.ZIP_DEFLATED)
    wheel = next(dist.glob("*.whl"))
    digest = sha(wheel.read_bytes())

    def deps(profile):
        txt = (rel/f"requirements-linux-x86_64-{profile}.lock").read_text().replace("\\\n","")
        return [dict(name=n,version=v,sha256=h) for n,v,h in
                re.findall(r"^([\w.-]+)==(\S+)\s+--hash=sha256:([a-f0-9]{64})$",txt,re.M)]
    lock = {"tool":"gistatlas","version":VERSION,"core_target":"Linux x86_64 CPython 3.11",
            "full_target":"Linux x86_64 CPython 3.12","core_dependencies":deps("py311"),
            "full_dependencies":deps("py312"),"distribution":{"wheel":wheel.name,"path":"dist/"+wheel.name,
            "size_bytes":wheel.stat().st_size,"sha256":digest}}
    (rel/"dependency-lock.json").write_bytes(encode(lock))
    (rel/"sbom.cdx.json").write_bytes(encode(sbom(lock["core_dependencies"],digest,lock["core_target"])))
    if full_sbom:
        with full_sbom.open("xb") as f:
            f.write(encode(sbom(lock["full_dependencies"],digest,lock["full_target"])))
    print(preflight(out, VERSION, True))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    p.add_argument("--full-sbom", type=Path)
    args = p.parse_args()
    build(args.output.resolve(), args.full_sbom)
