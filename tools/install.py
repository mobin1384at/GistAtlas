"""Install the sealed Linux distribution into a private, versioned directory."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys
import urllib.request
import venv
sys.dont_write_bytecode = True
from release import preflight, need

BASE = Path(__file__).resolve().parents[1]
CACHE = "fb374d419588a4632f3f557e76b4b70aebbca790"
EXPECTED = "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d"
URL = "https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken"
VERSION = "1.0.0"


def inspect(command, digest, full):
    data = json.loads(subprocess.check_output([command, "doctor"], text=True))["data"]
    need(data["version"] == data["installed_version"] == VERSION, "Wrong engine version")
    need(data["installation_archive_sha256"] == digest, "Wrong installation archive")
    need(data["exact_tokenizer_available"], "Tokenizer unavailable")
    need(data["tree_sitter_complete"] or not full, "Missing grammar")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--prefix",type=Path,default=Path.home()/".local"/"opt"/"gistatlas"/VERSION)
    p.add_argument("--wheelhouse",type=Path,help="Offline binary wheels. Requires a token cache.")
    p.add_argument("--token-cache",type=Path,help="Directory with a pre-fetched o200k_base file.")
    p.add_argument("--sha256",help="Trusted external wheel SHA-256 digest")
    p.add_argument("--dry-run",action="store_true")
    a = p.parse_args()
    need(sys.platform=="linux" and platform.machine()=="x86_64" and
         sys.version_info[:2] in [(3,11),(3,12)], "Use CPython 3.12 on x86_64 Linux for the tested full profile")
    need(platform.python_implementation()=="CPython","Use CPython")
    digest = preflight(BASE,VERSION)
    need(not a.sha256 or a.sha256 == digest, "External wheel digest mismatch")
    need(not a.wheelhouse or a.token_cache, "Pass --token-cache for offline installation")
    full = sys.version_info.minor==12
    lock = BASE/"release"/("requirements-linux-x86_64-py312.lock" if full else "requirements.lock")
    wheel = BASE/"dist"/f"gistatlas-{VERSION}-py3-none-any.whl"
    need(not a.prefix.is_symlink(),"Choose a real prefix")
    prefix = a.prefix.expanduser().resolve()
    need(not prefix.is_relative_to(BASE),"Choose an installation folder outside the release")
    exe = prefix/"bin/gistatlas"
    receipt = prefix/"installed.json"
    info = {"version":VERSION,"wheel_sha256":digest,"lock":lock.name,"python":sys.version.split()[0]}
    print(json.dumps({**info,"command":str(exe)},ensure_ascii=False),flush=True)
    if prefix.exists():
        need(receipt.is_file() and json.loads(receipt.read_bytes())==info,"Occupied prefix. Use a fresh path.")
        if not a.dry_run:
            inspect(exe,digest,full)
        return
    if a.dry_run:
        return
    if a.token_cache:
        data = (a.token_cache/CACHE).read_bytes()
    else:
        with urllib.request.urlopen(URL,timeout=60) as stream:
            data = stream.read(5_000_000)
    need(hashlib.sha256(data).hexdigest()==EXPECTED,"Invalid o200k_base asset")
    prefix.mkdir(parents=True,mode=0o700)
    try:
        cache = prefix/"tokenizer"
        cache.mkdir()
        (cache/CACHE).write_bytes(data)
        env = prefix/"env"
        venv.EnvBuilder(with_pip=True).create(env)
        py = env/"bin/python"
        pip = [str(py),"-I","-m","pip","--disable-pip-version-check","install","--only-binary=:all:"]
        extra = ["--no-index","--find-links",str(a.wheelhouse.resolve())] if a.wheelhouse else []
        subprocess.run(pip+extra+["--require-hashes","-r",str(lock)],check=True)
        subprocess.run(pip+["--no-index","--no-deps",str(wheel)],check=True)
        subprocess.run([py,"-I","-m","pip","check"],check=True)
        exe.parent.mkdir()
        exe.write_text("#!/bin/sh\nexport TIKTOKEN_CACHE_DIR="+shlex.quote(str(cache))+
                       "\nexec "+shlex.quote(str(py))+' -I -B -m gistatlas "$@"\n')
        exe.chmod(0o755)
        inspect(exe,digest,full)
        receipt.write_text(json.dumps(info,indent=2)+"\n")
        print("Installed",exe)
    except BaseException:
        shutil.rmtree(prefix)
        raise


if __name__=="__main__":
    main()
