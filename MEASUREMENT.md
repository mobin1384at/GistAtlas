# Measuring useful context

Begin with a frozen checkout, a task expressed in natural language and an answer key that identifies the exact behavior, supporting lines and test. Record clarification and unsupported answers separately. Repeated or reworded tasks from one fixture belong to the same project cluster.

| Mode | Use | Cost to include |
|---|---|---|
| `--view agent` | Investigate behavior across files | All emitted headers, locators, code and follow-up reads |
| `--view focus` | Inspect short behavior excerpts | Every emitted line, expansions and any subsequent import lookup |
| `status --brief` and `impact --brief` | Check state and causal dependencies | All fields, repeated identifiers, tool errors and retries |
| `--reuse-stdin` | A model still sees earlier complete packets in this exact session | Initial packet and later references, restoration requests, cache misses and client overhead |

### Check a paired example locally

In a disposable copy of the order fixture after scanning, run the following with the engine and tiktoken installed in the active environment. Store transcripts privately outside the project.

```sh
work="$(mktemp -d)"
for view in agent focus; do
  gistatlas context --repo "$repo" --task-id "amount-$view" --request "Where does create_order reject a negative amount?" --view "$view" --budget 1500 > "$work/$view.txt"
done
python - "$work" <<'PY'
import pathlib, sys, tiktoken
enc = tiktoken.get_encoding("o200k_base")
for p in sorted(pathlib.Path(sys.argv[1]).glob("*.txt")):
    body = p.read_bytes().decode()
    print(p.name, len(enc.encode_ordinary(body)), "tokens")
PY
```

The installer uses a private Python and cache. For this example point `TIKTOKEN_CACHE_DIR` at the installation's `tokenizer` directory and use `env/bin/python` under that same prefix. Confirm every required assertion and line locator manually. If either response needs expansion, measure it as well. Focused snippets can omit simple import preambles. A low count with missing evidence is a failed task.

### Interpretation

Visible-input reduction is `1 − sum(candidate) / sum(baseline)` on matched tasks with comparable evidence. Also report median paired reductions, zero denominators, failure counts, model, tokenizer, corpus, task distribution and follow-ups. Distinguish raw bytes, exact local tokens, normalized development scores, unique file reads, freshness checks and AST parses. Some status and transport metadata is variable.

The same-session optimization needs explicit confirmation that the earlier packet is still in context. Never use it after context compaction, a new chat or a change in client state. Resolve a reference against the already delivered complete source or request a fresh packet. The local token cap applies to the context payload. It does not cover MCP envelopes, system prompts, model reasoning, provider accounting or all diagnostics.

Generalization requires unseen repositories. An authorized live study additionally needs matched model settings, provider input, cached and output usage, time, retry logs and independent correctness grading. Human comprehension requires separate tasks and observed human results.
