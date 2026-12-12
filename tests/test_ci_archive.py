"""Regressions for the source export used by every CI platform."""

from pathlib import Path
import shlex
import shutil
import subprocess
import sys

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
EXPORTER = ROOT / "tools" / "ci_archive.py"


def git(repo, *args, input=None):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True, capture_output=True, input=input, timeout=20,
    )


@pytest.fixture
def repository(tmp_path):
    if shutil.which("git") is None:
        pytest.skip("Git is required to exercise the CI export")
    repo = tmp_path / "checkout with spaces"
    repo.mkdir()
    git(repo, "init", "--quiet")
    git(repo, "config", "core.autocrlf", "false")
    return repo


def export(repo, destination):
    return subprocess.run(
        [sys.executable, "-B", str(EXPORTER), str(destination)],
        cwd=repo, capture_output=True, text=True, timeout=30,
    )


def test_export_preserves_committed_bytes_and_native_paths(repository, tmp_path):
    nested = repository / "nested folder"
    nested.mkdir()
    payload = bytes(range(256)) * 8 + b"\x00\r\n\xff"
    (nested / "payload.bin").write_bytes(payload)
    (nested / "نمونه.txt").write_text("committed\n", encoding="utf-8")
    (repository / "ignored.txt").write_text("do not export\n")
    (repository / ".gitattributes").write_text("ignored.txt export-ignore\n")
    git(repository, "add", ".")
    git(repository, "-c", "user.name=CI Regression", "-c", "user.email=ci@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "fixture")
    (nested / "payload.bin").write_bytes(b"uncommitted change")
    git(repository, "add", ".")
    (repository / "untracked.txt").write_text("untracked\n")

    # tmp_path is a native drive-letter path on the Windows matrix runner.
    destination = tmp_path / "runner temp with spaces" / "source"
    result = export(repository, destination)

    assert result.returncode == 0, result.stderr
    assert (destination / "nested folder" / "payload.bin").read_bytes() == payload
    assert (destination / "nested folder" / "نمونه.txt").read_text(encoding="utf-8") == "committed\n"
    assert sorted(p.relative_to(destination).as_posix() for p in destination.rglob("*") if p.is_file()) == [
        ".gitattributes", "nested folder/payload.bin", "nested folder/نمونه.txt",
    ]
    assert not (destination / ".git").exists()


def test_failed_git_archive_does_not_create_source_directory(repository, tmp_path):
    destination = tmp_path / "runner temp" / "source"

    result = export(repository, destination)  # No HEAD exists in this repository.

    assert result.returncode != 0
    assert not destination.exists()


def test_existing_source_directory_is_never_merged_or_overwritten(repository, tmp_path):
    destination = tmp_path / "source"
    destination.mkdir()
    sentinel = destination / "stale.txt"
    sentinel.write_bytes(b"keep existing content")

    result = export(repository, destination)

    assert result.returncode != 0
    assert "Choose a fresh source directory" in result.stderr
    assert sentinel.read_bytes() == b"keep existing content"
    assert list(destination.iterdir()) == [sentinel]


def test_tracked_symlink_is_rejected_before_extraction(repository, tmp_path):
    # Build a Git symlink without requiring host symlink support or privileges.
    blob = git(repository, "hash-object", "-w", "--stdin", input=b"target.txt").stdout.decode().strip()
    git(repository, "update-index", "--add", "--cacheinfo", "120000", blob, "link.txt")
    git(repository, "-c", "user.name=CI Regression", "-c", "user.email=ci@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "symlink fixture")
    destination = tmp_path / "source"

    result = export(repository, destination)

    assert result.returncode != 0
    assert "archive link or special member" in result.stderr
    assert not destination.exists()


@pytest.mark.parametrize("name", ["drive:stream.txt", "folder\\name.txt"])
def test_unsafe_archive_paths_are_rejected_before_extraction(repository, tmp_path, name):
    # Git tree objects can contain names that native Windows files cannot.
    # Do not create/check out these names or rely on host path normalization.
    blob = git(repository, "hash-object", "-w", "--stdin", input=b"fixture").stdout.decode().strip()
    entry = f"100644 blob {blob}\t{name}\0".encode()
    tree = git(repository, "mktree", "-z", input=entry).stdout.decode().strip()
    commit = git(repository, "-c", "user.name=CI Regression", "-c", "user.email=ci@example.invalid",
                 "-c", "commit.gpgsign=false", "commit-tree", tree, "-m", "unsafe path fixture").stdout.decode().strip()
    git(repository, "update-ref", "HEAD", commit)
    destination = tmp_path / "source"

    result = export(repository, destination)

    assert result.returncode != 0
    assert "unsafe or duplicate path" in result.stderr
    assert not destination.exists()


def test_workflow_uses_the_tested_native_exporter():
    workflow_path = ROOT / ".github" / "workflows" / "ci.yml"
    # The sdist includes tests/tools but intentionally excludes GitHub metadata.
    # A missing workflow must still fail in a Git checkout or public CI export.
    if not workflow_path.exists() and (ROOT / "PKG-INFO").is_file():
        pytest.skip("GitHub workflow metadata is not included in the sdist")
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    steps = workflow["jobs"]["local-engine"]["steps"]
    build = next(step for step in steps if step.get("name") == "Build and verify the distribution")
    commands = [shlex.split(line) for line in build["run"].splitlines() if line.strip()]
    assert ["python", "-B", "tools/ci_archive.py", "$RUNNER_TEMP/source"] in commands
