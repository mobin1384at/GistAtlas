"""Export committed CI sources using native paths on every runner platform."""

import argparse
from pathlib import Path
import subprocess
import tempfile
import zipfile

from release import need, safe


def export_source(destination: Path) -> None:
    destination = destination.resolve()
    if destination.exists():
        raise FileExistsError(f"Choose a fresh source directory: {destination}")

    # Git Bash's tar does not accept all Windows RUNNER_TEMP path spellings.
    # Let native Python/Git handle paths and keep archive bytes out of the shell.
    with tempfile.TemporaryDirectory(prefix="gistatlas-archive-") as temp:
        archive = Path(temp) / "source.zip"
        subprocess.run(
            ["git", "archive", "--format=zip", "--output", str(archive), "HEAD"],
            check=True,
        )
        with zipfile.ZipFile(archive) as source:
            # Preserve release validation before ZIP extraction can flatten links
            # or normalize names on Windows.
            members = source.infolist()
            safe([member.filename.rstrip("/") for member in members])
            for member in members:
                need(
                    ((member.external_attr >> 16) & 0o170000) in (0, 0o040000, 0o100000),
                    "archive link or special member",
                )
            destination.mkdir(parents=True)
            source.extractall(destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    export_source(parser.parse_args().destination)
