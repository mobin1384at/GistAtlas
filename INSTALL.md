# Install, check and roll back

## Sealed download

Use Linux x86-64 with CPython 3.12, venv, pip and a compatible manylinux runtime. Use an ordinary user account. Keep the extraction directory clean. Obtain the outer archive digest through a trusted channel and compare it before extracting. Check the inner files from the root of that extraction.

```sh
sha256sum -c SHA256SUMS
python3.12 -B tools/release.py verify .
python3.12 -B tools/install.py --dry-run
python3.12 -B tools/install.py
export PATH="$HOME/.local/opt/gistatlas/1.0.0/bin:$PATH"
command -v gistatlas
gistatlas --version
gistatlas doctor
```

`--sha256 WHEEL_DIGEST` additionally checks an independently supplied wheel digest. By default provisioning retrieves the pinned binary dependencies via pip and the o200k_base encoding from `openaipublic.blob.core.windows.net`, then checks its SHA-256. Index availability can change. A missing pinned file stops installation. The engine checks for this asset before loading the tokenizer. Cold installations can inspect a repository, but exact context requests require provisioning. Approximate byte bounds are an explicit fallback.

The installer verifies the sealed tree and wheel RECORD, creates a dedicated virtual environment, runs `pip check` and verifies the installed origin and tokenizer. A 3.12 installation must discover all five Tree-sitter packages. The command above changes the current shell only. An identical installation can be checked again. Use a new prefix for an upgrade. No system profile or agent configuration is edited.

## Offline setup

On a connected Linux x86-64 CPython 3.12 machine, obtain the matching artifacts. This step requires an index with the pinned wheels. Protect the transfer and respect the upstream licenses. Do not place these files inside the release directory.

```sh
cache="$(mktemp -d)"
mkdir -p "$cache/bpe" "$cache/wheels"
python3.12 -m pip download --only-binary=:all: --require-hashes -r release/requirements-linux-x86_64-py312.lock -d "$cache/wheels"
curl --fail --location https://openaipublic.blob.core.windows.net/encodings/o200k_base.tiktoken -o "$cache/bpe/fb374d419588a4632f3f557e76b4b70aebbca790"
echo "446a9538cb6c348e3516120d7c08b09f57c36495e2acfffe59a5bf8b0cfb1a2d  $cache/bpe/fb374d419588a4632f3f557e76b4b70aebbca790" | sha256sum -c -
echo "$cache"
```

Transfer that folder, set `cache` to its new absolute path, then run from the sealed extraction.

```sh
python3.12 -B tools/install.py --wheelhouse "$cache/wheels" --token-cache "$cache/bpe"
```

The 3.11 compatibility profile uses `release/requirements.lock` and provides the core engine without optional grammars. Native full-profile evidence for this release covers 3.12 only. A wheel ending in `py3-none-any` describes the Python application. Dependencies may still need native wheels.

## From Git or a source archive

For an unlocked development environment with network access, run the following from a clean source checkout. Use a fresh virtual environment outside the checkout. An sdist can be substituted for `.[full]` by using its absolute path followed by `[full]`. Source installations can report a different archive digest or no archive digest.

```sh
python3.12 -m venv "$HOME/.venvs/gistatlas-dev"
. "$HOME/.venvs/gistatlas-dev/bin/activate"
python -m pip install '.[full]'
export TIKTOKEN_CACHE_DIR="$HOME/.cache/gistatlas-bpe"
python -c 'import tiktoken; tiktoken.get_encoding("o200k_base")'
python -m pip check
gistatlas doctor
```

For a sealed source build use [the build recipe](release/BUILD.md). See [agent setup](AGENTS-SETUP.md) for project-local skill and stdio integration.

## Upgrade or removal

1. Keep the previous engine directory. Back up existing configuration and review active change plans. A new clone or worktree avoids sharing state with another version.
2. CodeAtlas and GistAtlas use separate state. Transfer exclusions carefully. A legacy `.codeatlas/config.toml` contributes scan exclusions only. Review your settings manually. Do not carry trust decisions, verification receipts, old plans or continuation tokens forward.
3. For an RC upgrade, prefer a new worktree or move the existing `.gistatlas` directory to a private backup outside the checkout before a fresh `scan --full`. Verify important tests again. Keep outputs outside the scanned repository.
4. To roll back, stop the stdio process, restore the previous executable path, corresponding project state and reviewed client config. The agent helper removes only a byte-matching copy. For uninstall, review `installed.json`, remove that dedicated prefix and undo any manual PATH or client settings. Project data and trust configuration are separate. Preserve anything needed for recovery.
