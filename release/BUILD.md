# Rebuild from clean source

Use CPython 3.12 on Linux x86-64. The reference build uses setuptools 84.2.1 and wheel 0.48.0, a fixed epoch of 1609459200 and a fresh output directory. Build dependencies must already be installed for offline use. Do not run the packager inside a working Git tree. Use a clean export so untracked project data cannot enter the release.

```sh
stage="$(mktemp -d)"
mkdir "$stage/source"
git archive HEAD | tar -x -C "$stage/source"
python -B "$stage/source/tools/package.py" "$stage/public" --full-sbom "$stage/full.cdx.json"
python -B "$stage/public/tools/release.py" verify "$stage/public"
(cd "$stage/public" && sha256sum -c SHA256SUMS)
```

With the clean GitHub source ZIP, extract into `$stage/source` instead of running Git. The output includes a wheel, sdist, skill ZIP, normalized manifests, both runtime locks and a core CycloneDX 1.5 SBOM. Keep the additional full SBOM next to the public release. Compare two independent builds before claiming reproducibility. The release checker verifies identities, RECORD, source and adapter parity, dependency rows and generated checksums. It expects the fixed 1.0.0 version.

## Isolated tests

Provision the tokenizer and install the full test environment outside the source directory. The Playwright Python package and a compatible Chromium executable are required for browser tests. Point `CHROMIUM_PATH` to that browser and `TIKTOKEN_CACHE_DIR` to the pre-provisioned cache.

```sh
python -m venv "$stage/tests"
. "$stage/tests/bin/activate"
python -m pip install --require-hashes --only-binary=:all: -r "$stage/public/release/tests-linux-x86_64-py312.lock"
python -m pip install --no-deps "$stage"/public/dist/*.whl
python -m pip check
cd "$stage"
python -B -m pytest -p no:cacheprovider public/tests
```

Capture the test count, skipped checks, interpreter, installed archive hash and exact commands. Test the sdist in a second environment. Keep secrets and evidence out of public sources.
