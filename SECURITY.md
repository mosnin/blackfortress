# Security policy

## Reporting a vulnerability in BlackFortress

Please report vulnerabilities in BlackFortress itself privately, through GitHub's "Report a vulnerability" button on this repository's Security tab (private vulnerability reporting). Do not open a public issue for a vulnerability.

Include the version (`bf version`), what you ran, what happened, and what you expected. A minimal repository or file that reproduces it helps most. Never include real credentials: use obviously fake values.

We aim to acknowledge a report within 3 working days and to agree a fix and disclosure date with you. We credit reporters who want credit.

## Supported versions

Only the latest release receives security fixes while the project is at 0.x.

## Scope

In scope: anything that lets scanned content, advisory data, external tool output, MCP input or hook input make BlackFortress run commands, write outside the repository's `.blackfortress/` directory and policy file, leak a secret value (into reports, evidence, logs or hook output), or report `pass` or `verified` when it should not.

Out of scope: findings BlackFortress misses or reports wrongly (open a normal issue with a fake reproduction), and vulnerabilities in the projects it scans.

## Design notes

- Scanned files, advisories and external tool output are data. Nothing in them is executed.
- `verify.commands` run through `sh -c` and are read only from `.blackfortress.json`, which the repository owner controls. They are never taken from findings, advisories or MCP arguments.
- A lockfile, or a manifest with dependencies, that a scan did not check never counts as clean: the verdict is `hold` and the file is named, unless an ignore with a reason and an expiry accepts it. The cases this does not catch are listed in `docs/ARCHITECTURE.md`.
- Known malicious packages are always critical and are never answered with an upgrade.
- Secret values are never stored: snippets are redacted and fingerprints hash the value.
