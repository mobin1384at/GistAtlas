# Agent integration

The engine, project skill and MCP connection serve separate functions. The engine runs locally, the skill supplies instructions, and stdio exposes five read-only tools. A ZIP of the skill alone cannot install Python or run a local process in a hosted chat.

## Project setup

Start with a working [installation](INSTALL.md). Use an absolute executable path visible to the client. The helper prints a proposed configuration to stdout. It leaves host configuration untouched. Review and merge the relevant snippet using the client's supported settings. Paths are conventions to verify in the installed host version.

```sh
repo="/absolute/path/to/your/project"
exe="$HOME/.local/opt/gistatlas/1.0.0/bin/gistatlas"
python3.12 -B tools/agent.py plan codex --repo "$repo" --command "$exe"
python3.12 -B tools/agent.py install codex --repo "$repo" --command "$exe"
"$exe" scan --repo "$repo" --full
```

| Helper value | Project skill destination | Suggested MCP snippet |
|---|---|---|
| `codex` | `.agents/skills/gistatlas` | TOML server table |
| `claude` | `.claude/skills/gistatlas` | JSON mcpServers |
| `gemini` | `.gemini/skills/gistatlas` | JSON mcpServers |
| `copilot` | `.github/skills/gistatlas` | JSON servers, stdio |

Re-open the project in a trusted workspace. Confirm discovery and tool names. The adapter tests exercise copying, idempotence, refusal to overwrite edits and removal. These checks do not certify native client compatibility. A separate `adapters/gemini-apps/gistatlas` copy has the same skill files. A hosted application requires its own execution environment.

## Protocol check

Launch `gistatlas mcp --root /absolute/project` through an MCP client. The process communicates by newline-delimited JSON-RPC on stdin and stdout. Use one process per root. Omitting `repo` in tool arguments uses the bound directory. A supplied path must resolve to exactly that same root. No HTTP listener or shared credentials are needed.

1. Initialize, send the initialized notification, then list tools.
2. Call `gistatlas_status` with `{}`. If stale, run `gistatlas sync` outside the server.
3. Call `gistatlas_search` with `{"query":"create_order"}` and `gistatlas_context` with `{"request":"Explain create_order","view":"agent","budget":1500}` on the example repository.
4. For a returned handle, call `gistatlas_expand` with that handle and a budget of 600 in the same process. Request a new context after a restart. A small answer may have no handle.
5. Call `gistatlas_impact` with `{"targets":["app/orders.py"]}`. After edits reject stale evidence, resync through the CLI and repeat.

For removal use `python3.12 -B tools/agent.py remove codex --repo "$repo" --command "$exe"` with the matching host. Remove the manually merged server entry, restart the client and sync the project. Back up any edited skill directory. A different existing tree is never replaced automatically.
