"""Manage one project skill and print a suggested stdio configuration for review."""
import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
from release import need, tree

SOURCE = Path(__file__).resolve().parents[1]/"skills"/"gistatlas"
ROOTS = {"codex":".agents", "claude":".claude", "gemini":".gemini", "copilot":".github"}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=["plan","install","remove"])
    p.add_argument("host",choices=ROOTS)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--command",type=Path,required=True)
    a = p.parse_args()
    repo = a.repo.resolve(strict=True)
    need(repo.is_dir() and repo.parent != repo,"Choose a project directory")
    dest = repo/ROOTS[a.host]/"skills"/"gistatlas"
    for folder in [dest.parent.parent,dest.parent,dest]:
        need(not folder.is_symlink() and (not folder.exists() or folder.is_dir()),"Unsafe destination")
    command = str(a.command.expanduser().absolute())
    args = ["mcp","--root",str(repo)]
    spec = {"command":command,"args":args}
    if a.host=="copilot":
        spec["type"]="stdio"
    cfg = {"servers" if a.host=="copilot" else "mcpServers":{"gistatlas":spec}}
    if a.host=="codex":
        print("[mcp_servers.gistatlas]\ncommand = "+json.dumps(command,ensure_ascii=False)+
              "\nargs = "+json.dumps(args,ensure_ascii=False))
    else:
        print(json.dumps(cfg,ensure_ascii=False,indent=2))
    print(a.action, dest, file=sys.stderr)
    if a.action=="plan":
        return
    if dest.exists():
        need(tree(dest)==tree(SOURCE),"Existing files differ. Preserve local edits and move the directory first.")
        if a.action=="remove":
            for name in tree(SOURCE):
                (dest/name).unlink()
            for sub in sorted((x for x in dest.rglob("*") if x.is_dir()),reverse=True):
                sub.rmdir()
            dest.rmdir()
        return
    if a.action=="install":
        need(Path(command).is_file(),"Install the engine first")
        dest.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
            stage = Path(tmp)/"copy"
            shutil.copytree(SOURCE,stage)
            need(tree(stage)==tree(SOURCE) and not dest.exists(),"Cannot install skill")
            stage.rename(dest)


if __name__=="__main__":
    main()
