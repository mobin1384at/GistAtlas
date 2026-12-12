# GistAtlas 1.0.0

**Ask a smaller coding question. See how the answer fits the project.**

GistAtlas builds a local index for two readers. A coding agent gets source excerpts, tests and a dependency trail under an explicit token budget. An owner opens one offline HTML file and follows a request through the code in English or Persian.

[Installation and rollback](INSTALL.md) · [راهنمای فارسی](OWNER_QUICKSTART.md) · [Agent setup](AGENTS-SETUP.md) · [How to measure savings](MEASUREMENT.md) · [Security](SECURITY.md)

## First run

Use the extracted **public release** on Linux x86-64 with CPython 3.12, pip and venv. Check its published outer SHA-256 before running any bundled code. Installation needs access to dependency wheels and a tokenizer asset. Offline instructions and source builds are in [INSTALL.md](INSTALL.md).

```sh
sha256sum -c SHA256SUMS
python3.12 -B tools/install.py
export PATH="$HOME/.local/opt/gistatlas/1.0.0/bin:$PATH"
gistatlas doctor
demo="$(mktemp -d)"
cp -R fixtures/python-service "$demo/orders"
gistatlas scan --repo "$demo/orders" --full
gistatlas status --repo "$demo/orders" --brief
gistatlas context --repo "$demo/orders" --task-id amount --request "Where does create_order reject a negative amount?" --view focus --budget 1500
gistatlas impact --repo "$demo/orders" --task-id amount --brief
gistatlas render --repo "$demo/orders" --lang fa --output "$demo/atlas.html"
echo "$demo/atlas.html"
```

Open the printed file locally. In the example, `OrderService.create_order` checks `amount <= 0` before calling the store. Inspect the related test and the definition of `ValidationError`. Use the language switch for English. For your own repository, choose a trusted local checkout, keep outputs outside it, and exclude `.gistatlas/` from version control.

## Pick a workflow

| Goal | Start here | Check before acting |
|---|---|---|
| Explain a change | `context --view focus` | An excerpt can omit imports. Use `--view agent` for file context and expand outstanding handles. |
| Edit code | `status --brief`, `context --view agent`, `impact --brief` | Review missing evidence, plan the change, sync after editing and run trusted tests. |
| Find the effect of one file | `impact --target app/orders.py --brief` | Read hop and relation. Static analysis can miss indirect calls. |
| Show an owner | `render --lang fa --output /tmp/project-atlas.html` | Compare observed test results with source-level predictions and check the date of the snapshot. |
| Connect an agent | `gistatlas mcp --root /absolute/path/to/project` | Scan first. Start a new stdio process for each authorized root. |

The engine runs locally with no provider account. Source text returned to a connected model may leave your machine through that client. Keep reports private until reviewed.

## Support boundary

The measured distribution target is Linux x86-64, CPython 3.12, including the optional Python, JS, TS and PHP grammar packages. Language coverage varies by syntax. The included 3.11 core lock is a compatibility option. Native macOS, Windows, stable agent hosts and hosted CI require separate qualification. Only local stdio is provided. Shared HTTP service is disabled.

The product reports local `o200k_base` counts. Agent billing, user understanding and performance on unseen repositories require separate evaluation. No percentage is guaranteed. See [changes](CHANGELOG.md), [release recipe](release/BUILD.md) and [third-party notices](THIRD_PARTY_NOTICES.md).

Apache-2.0 · [License](LICENSE) · [Notice](NOTICE)
