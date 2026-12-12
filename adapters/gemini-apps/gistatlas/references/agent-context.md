# Agent context and verification

Use an absolute root and a unique plain task ID. Check freshness, scope, selection ambiguity and blockers before editing. If the engine is missing, refer to the release installer. Avoid reading the whole project to compensate for an incomplete answer.

## Minimal loop

1. `status --brief` preserves snapshot, generation, freshness, scope and blockers. A fresh snapshot can still be unverified.
2. Start with a behavior, diagnostic, symbol or known route in English or Persian. A trusted file hint can be supplied via `--seed relative/path`. Budget 1,500 for context and 600 for one expansion, then reassess. Use the header, `@ path` and `@ path:start-end` lines. Trace identifiers back to source. Treat incomplete discovery, unresolved links and missing tests as open issues.
3. `--view focus` may omit simple Python and PHP import preambles. Ask for `--view agent` for import questions or broader evidence. `--view full` requests structured metadata. Reuse a handle only in its original snapshot. Read-only MCP continuations are process-local.
4. `impact --task-id TASK --brief` encodes file and test rows under a shared `columns` array. Decode each row in that order. Use `--target PATH` for an explicit file. Review causal paths and dynamic references before changing code.

## Optional same-session reuse

Use only if the agent still has the earlier exact CLI agent packet in working memory. Pass a private earlier packet mechanically from a local file. Do not paste it into the model prompt again.

```sh
gistatlas context --repo "$repo" --task-id check2 --view agent --budget 1500 --request "$question" --reuse-stdin < "$private_previous_packet"
```

A line beginning with `=` refers to a complete, identical, redacted source previously delivered on that snapshot. The short digest is a display aid. Reuse checks the actual body. References cannot establish new hits by themselves. Pass at most 1 MiB of prior packets. Skip reuse after truncation, a context reset or any doubt about visibility. Request a normal fresh packet if necessary.

## Delivery and recovery

Record the approved scope with `gistatlas plan --repo ROOT --task-id TASK --goal GOAL --path FILE --test TEST`. After edits run `sync`, inspect scope drift and execute only an authorized test profile in an isolated environment. Example for a reviewed unittest project, `gistatlas verify --repo ROOT --task-id TASK --profile python-unittest`. Review `gistatlas release-check --repo ROOT`. Close or supersede completed plans intentionally.

Exit 2 indicates policy failure, 3 stale state, 4 failed verification or review required, 5 untrusted configuration and 6 budget or tokenizer failure. On stale state sync before retrying. For an unavailable exact tokenizer run `doctor` and provision the verified cache. Do not treat historical results, approximate counts or smoke checks as current verification.
