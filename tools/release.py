"""GistAtlas identity and checksum preflight. Standard Python 3.11+. Run on an extracted public distribution."""
import argparse, ast, base64, configparser, csv, hashlib, io, json, re, sys, tarfile, tomllib, zipfile
from email.parser import BytesParser
from pathlib import Path, PurePosixPath

SELF={"SHA256SUMS","release/SHA256SUMS","release/manifest.json"}
def need(value, why):
    if not value:
        raise ValueError(why)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def encode(obj):
    return (json.dumps(obj,ensure_ascii=False,indent=2,sort_keys=True)+"\n").encode()

def read_json(path):
    def pairs(items):
        obj=dict(items)
        need(len(obj)==len(items),"duplicate JSON key")
        return obj
    return json.loads(path.read_bytes(),object_pairs_hook=pairs)

def safe(names):
    seen=set()
    for name in names:
        p=PurePosixPath(name)
        need(name and p.as_posix()==name and not p.is_absolute() and ".." not in p.parts
             and not any(c in name for c in "\\:\n\r\0") and name.casefold() not in seen, "unsafe or duplicate path "+name)
        seen.add(name.casefold())

def tree(root):
    need(root.is_dir() and not root.is_symlink(),"expected a real staging directory")
    files={}
    for path in root.rglob("*"):
        need(not path.is_symlink() and (path.is_dir() or path.is_file()),"special entry "+str(path))
        if path.is_file():
            name=path.relative_to(root).as_posix()
            need(not {".git",".venv",".codeatlas",".gistatlas","__pycache__",".pytest_cache"}.intersection(Path(name).parts),"dirty output "+name)
            files[name]=path.read_bytes()
    safe(files)
    return files

def unzip(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        rows=archive.infolist()
        safe([r.filename.rstrip("/") for r in rows])
        for r in rows:
            need(((r.external_attr >> 16)&0o170000) in (0,0o040000,0o100000),"archive link or special member")
        return {r.filename:archive.read(r) for r in rows if not r.is_dir()}

def subset(files,prefix):
    return {p[len(prefix):]:b for p,b in files.items() if p.startswith(prefix)}

def metadata(raw,v):
    meta=BytesParser().parsebytes(raw)
    need(meta.get_all("Name")==["gistatlas"] and meta.get_all("Version")==[v],"wrong package metadata")

def check_record(w,dist):
    record=dist+"/RECORD"
    rows=list(csv.reader(io.StringIO(w[record].decode())))
    need(len(rows)==len(w) and {r[0] for r in rows}==set(w),"incomplete RECORD")
    for n,digest,size in rows:
        val=base64.urlsafe_b64encode(hashlib.sha256(w[n]).digest()).decode().rstrip("=")
        need((digest,size)==(("","") if n==record else ("sha256="+val,str(len(w[n])))),"bad RECORD entry "+n)

def identity(root,files,v):
    need(v=="1.0.0","expected first public version or an RC")
    stem="gistatlas-"+v
    wheel="dist/"+stem+"-py3-none-any.whl"
    sdist="dist/"+stem+".tar.gz"
    skill="dist/"+stem+"-skill.zip"
    need(set(subset(files,"dist/"))=={Path(p).name for p in (wheel,sdist,skill)},"unexpected/missing dist assets")
    for n in ("README.md","LICENSE","NOTICE","INSTALL.md","SECURITY.md","OWNER_QUICKSTART.md"):
        need(files[n].strip(),"empty "+n)
    project=tomllib.loads(files["pyproject.toml"].decode())["project"]
    need(project["name"]=="gistatlas" and project["version"]==v,"pyproject identity")
    need(project["scripts"]=={"gistatlas":"gistatlas.cli:main"},"console script mismatch")
    sources=subset(files,"src/")
    need(sources and all(p.startswith("gistatlas/") for p in sources),"legacy or unexpected import namespace")
    for path in ("gistatlas/__init__.py","gistatlas/constants.py"):
        if path in sources:
            for line in ast.parse(sources[path]).body:
                if isinstance(line,ast.Assign) and any(getattr(t,"id",None) in ("__version__","VERSION") for t in line.targets) and isinstance(line.value,ast.Constant):
                    need(line.value.value==v,"stale version literal "+path)
    wheel_bytes=files[wheel]
    w=unzip(wheel_bytes)
    dist=stem+".dist-info"
    metadata(w[dist+"/METADATA"],v)
    entry=configparser.ConfigParser(interpolation=None)
    entry.optionxform=str
    entry.read_string(w[dist+"/entry_points.txt"].decode())
    need(dict(entry["console_scripts"])==project["scripts"],"wheel entry points")
    need({n:b for n,b in w.items() if not n.startswith(dist+"/")}==sources,"wheel/source mismatch")
    check_record(w,dist)
    with tarfile.open(fileobj=io.BytesIO(files[sdist]),mode="r:gz") as tf:
        members=tf.getmembers()
        safe([m.name for m in members])
        need(all((m.isdir() or m.isfile()) and PurePosixPath(m.name).parts[0]==stem for m in members),"sdist layout")
        sd={m.name[len(stem)+1:]:tf.extractfile(m).read() for m in members if m.isfile()}
        metadata(sd["PKG-INFO"],v)
        need(sd["pyproject.toml"]==files["pyproject.toml"],"sdist pyproject")
        need(subset(sd,"src/gistatlas/")==subset(files,"src/gistatlas/") and not any(n.startswith("src/codeatlas") for n in sd),"sdist source mismatch")
    skilltree=subset(files,"skills/gistatlas/")
    need(not any(p.startswith(("skills/codeatlas/","adapters/gemini-apps/codeatlas/")) for p in files),"legacy skill")
    need(skilltree==subset(unzip(files[skill]),"gistatlas/")==subset(files,"adapters/gemini-apps/gistatlas/"),"skill parity")
    need(len(unzip(files[skill]))==len(skilltree),"skill extra files")
    front=skilltree["SKILL.md"].decode().splitlines()
    need(front[0]=="---" and [s for s in front[1:front.index("---",1)] if s.startswith("name:")]==["name: gistatlas"],"skill name")
    lock=read_json(root/"release/dependency-lock.json")
    need(lock["tool"]=="gistatlas" and lock["version"]==v and not {"codeatlas_version","gistatlas_version","wheel"}.intersection(lock),"lock identity or obsolete keys")
    need(lock["distribution"]=={"path":wheel,"wheel":Path(wheel).name,"size_bytes":len(wheel_bytes),"sha256":sha(wheel_bytes)},"lock wheel mismatch")
    sbom=read_json(root/"release/sbom.cdx.json")
    app=sbom["metadata"]["component"]
    ref="pkg:pypi/gistatlas@"+v
    need(sbom["bomFormat"]=="CycloneDX" and app["type"]=="application" and app["name"]=="gistatlas" and app["version"]==v and app["purl"]==ref and app["bom-ref"]==ref,"SBOM identity")
    need([x["content"] for x in app["hashes"] if x["alg"]=="SHA-256"]==[sha(wheel_bytes)],"SBOM wheel hash")
    def read_deps(profile):
        lines=files["release/requirements-linux-x86_64-"+profile+".lock"].decode().replace(chr(13)+chr(10),chr(10)).replace(chr(92)+chr(10),"")
        return {name:(ver,digest) for name,ver,digest in re.findall(r"^([\w.-]+)==(\S+)\s+--hash=sha256:([a-f0-9]{64})$",lines,re.M)}
    need(files["release/requirements.lock"]==files["release/requirements-linux-x86_64-py311.lock"],"core lock drift")
    for key,profile,count in (("core_dependencies","py311",8),("full_dependencies","py312",13)):
        rows=lock[key]
        need(len(rows)==count and {r["name"]:(r["version"],r["sha256"]) for r in rows}==read_deps(profile),"dependency mismatch")
    need({r["name"]:(r["version"],r["hashes"][0]["content"]) for r in sbom["components"]}==read_deps("py311"),"SBOM dependency mismatch")
    refs={ref}|{r["bom-ref"] for r in sbom["components"]}
    need(refs=={r["ref"] for r in sbom["dependencies"]} and all(set(edge["dependsOn"])<=refs for edge in sbom["dependencies"]),"SBOM reference")
    return sha(wheel_bytes)


def manifest(files,v,scope):
    rows=[{"path":p,"bytes":len(b),"sha256":sha(b)} for p,b in sorted(files.items())]
    return encode({"scope":scope,"version":v,"files":rows})

def sums(files):
    return "".join(sha(b)+"  "+n+"\n" for n,b in sorted(files.items())).encode()

def generated(files,v):
    payload={n:b for n,b in files.items() if n not in SELF}
    m=manifest(payload,v,"GistAtlas public staging")
    checksums=sums({**payload,"release/manifest.json":m})
    return {"release/manifest.json":m,"SHA256SUMS":checksums,"release/SHA256SUMS":checksums}

def preflight(root,v,seal=False):
    files=tree(root)
    digest=identity(root,files,v)
    expected=generated(files,v)
    if seal:
        need(not SELF.intersection(files),"use fresh staging without prior manifests")
        for n,b in expected.items():
            with (root/n).open("xb") as f:
                f.write(b)
        return preflight(root,v)
    for n,b in expected.items():
        need(files[n]==b,"stale "+n)
    return digest

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["verify","seal"])
    parser.add_argument("root",type=Path)
    parser.add_argument("--version",default="1.0.0")
    options=parser.parse_args()
    print(preflight(options.root,options.version,options.action=="seal"))
