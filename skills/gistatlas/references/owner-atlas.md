# Bilingual owner walkthrough

Save HTML outside the repository. A report can contain sensitive paths and source. Review before sharing.

```sh
gistatlas sync --repo "$repo"
gistatlas render --repo "$repo" --lang fa --output "$HOME/project-fa.html"
```

Switch languages in the header. Keep paths, code identifiers and numeric HTTP statuses exact. Preserve the actual localized wording. Call out a missing locale or a fallback. Use `--compare-snapshot OLD_ID` for a previous local snapshot or `--task-id TASK` to attach a current impact report when available.

Guide the owner through one real question. Start with a linked route or a shared component in the overview. In User journeys, follow the trigger, handling code and possible outcomes. In the system map, identify callers and dependencies. In Errors and messages, distinguish internal diagnostics from the interface message. In Changes and verification, inspect the most recent test run and scope.

Separate what source suggests, what tests assert and what has actually run. Cite one location per important assertion. If a link is missing, explain what evidence would resolve it. Ask the owner to describe the outcome and identify what needs rechecking after a change. Record observed understanding only with permission.
