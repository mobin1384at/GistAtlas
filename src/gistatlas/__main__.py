"""Module entrypoint so `python3 -m gistatlas` works identically to the `gistatlas` CLI."""

from gistatlas.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
