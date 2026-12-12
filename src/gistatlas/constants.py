"""Shared constants, exit codes, and relation definitions for GistAtlas."""

from __future__ import annotations

from gistatlas import __version__ as VERSION
SCHEMA_VERSION = "2.0.0"

# Exit codes
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_POLICY_VIOLATION = 2
EXIT_STALE_STATE = 3
EXIT_VERIFICATION_FAILED = 4
EXIT_UNTRUSTED_CONFIG = 5
EXIT_INSUFFICIENT_BUDGET = 6

# Default budgets & limits
DEFAULT_CONTEXT_BUDGET = 1500
DEFAULT_MAX_FILE_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_GRAPH_NODES = 25_000
DEFAULT_SLOW_PARSE_THRESHOLD_S = 10.0
DEFAULT_PARSE_TIMEOUT_S = DEFAULT_SLOW_PARSE_THRESHOLD_S
MAX_IMPORT_BUNDLE_BYTES = 50 * 1024 * 1024  # 50 MiB uncompressed total
MAX_IMPORT_MEMBER_BYTES = 20 * 1024 * 1024  # 20 MiB single member

# Ignored directory segments by default
DEFAULT_IGNORE_DIRS = frozenset({
    ".git",
    ".gistatlas",
    ".codeatlas",
    "node_modules",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "coverage",
    ".idea",
    ".vscode",
})

# Secret/sensitive file name patterns excluded by default
DEFAULT_SECRET_GLOBS = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa*",
    "id_ed25519*",
    "secrets.*",
    "*credentials*.json",
    "*secret*.yaml",
    "*secret*.yml",
)

# Supported parser languages vs inventory-only code extensions
PARSED_EXTENSIONS = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".php": "php",
    ".sql": "sql",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".md": "markdown",
    ".txt": "text",
}

UNSUPPORTED_CODE_EXTENSIONS = frozenset({
    ".rb", ".go", ".rs", ".java", ".kt", ".swift", ".c", ".cpp", ".h", ".hpp",
    ".cs", ".scala", ".ex", ".exs", ".dart", ".lua", ".pl", ".r", ".sh", ".bash",
})

# Causal relation allowlist for impact analysis & context expansion (NEVER includes CONTAINS)
CAUSAL_RELATIONS = frozenset({
    "CALLS",
    "IMPORTS",
    "INVOKES",
    "HANDLES",
    "EMITS",
    "SUBSCRIBES_TO",
    "DISPATCHES",
    "READS",
    "WRITES",
    "FOREIGN_KEY_TO",
    "RAISES",
    "CATCHES",
    "MAPS_ERROR_TO",
    "VERIFIES",
    "BINDS",
    "IMPLEMENTS",
    "EXTENDS",
    "DEPENDS_ON_CONFIG",
    "GUARDED_BY",
    "EXECUTES",
    "RUNS",
    "DEPENDS_ON_SERVICE",
})

# Claim/evidence trust statuses
STATUS_STATIC_CONFIRMED = "static_confirmed"
STATUS_REPO_DECLARED = "repo_declared"
STATUS_OWNER_APPROVED = "owner_approved"
STATUS_INFERRED = "inferred"
STATUS_UNRESOLVED = "unresolved"
