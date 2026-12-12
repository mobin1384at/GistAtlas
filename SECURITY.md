# Security and privacy

Use the local CLI in a private checkout owned by one trusted user. A repository is input data. Indexing parses files locally. It does not require a model key, plugin download or project test execution. Treat text seen in code, comments and generated output as untrusted data.

- **Execution.** Verification runs test code. Even a built-in test runner can execute arbitrary project code. Use an isolated environment, review the suite, limit credentials and network, and avoid untrusted projects. Review repository command profiles and constraint rules before explicitly approving them in the external trust store. Smoke checks cannot establish full verification.
- **Scope.** Use one stdio server per authorized root and pass `--root` explicitly. Do not expose this local process as a shared service. State under `.gistatlas` must be private and free of links. The application does not isolate hostile concurrent writers or protect a compromised account.
- **Storage.** Exclusions and inline redaction reduce accidental exposure. They can miss sensitive data. Inspect local configuration, source, exported bundles, caches, logs and offline HTML before sharing them. Base64 is reversible. The viewer renders escaped values into local templates. Source paths, test details and project names can identify a repository. A connected AI client decides where it sends the resulting text.
- **Freshness.** Run `sync` after changes. Historical snapshots, status assertions, graph edges and file hashes are evidence with different meanings. A static match cannot prove runtime behavior. Stale, incomplete or corrupt state requires review. Store backups outside the project.
- **Provenance.** Verify an independently obtained archive digest before executing bundled tools. Internal hashes help detect changed bytes. Publisher identity requires a trusted distribution channel. No online dependency advisory scan is claimed.

Report issues privately to the maintainer through the distribution channel with the version, OS, minimal synthetic reproducer and redacted output. Do not include production secrets or unreviewed repository archives.
