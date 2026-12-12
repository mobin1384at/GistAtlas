# Third-party inventory

Dependency wheels are obtained separately. Consult their license texts in the installed distributions. The two pinned runtime profiles and SHA-256 values are in `release/`. The packaged SBOM covers the 3.11 core profile. The build command also emits the full Linux 3.12 profile on request.

| Packages | License |
|---|---|
| PyYAML, tiktoken, charset-normalizer, urllib3 | MIT |
| idna | BSD-3-Clause |
| certifi | MPL-2.0 |
| requests | Apache-2.0 |
| regex | Apache-2.0 AND CNRI-Python |
| tree-sitter, tree-sitter-python, tree-sitter-javascript, tree-sitter-typescript, tree-sitter-php | MIT |

The encoding file for `o200k_base` is obtained separately during provisioning. Check upstream terms before redistributing third-party data. The release uses setuptools and wheel for building. Test tools include pytest, Playwright, Chromium and jsonschema. These are separate from runtime installation. No external advisory database result is included.
