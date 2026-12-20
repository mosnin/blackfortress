# Third-party notices

BlackFortress has no runtime dependencies. Nothing listed here is bundled into the published package.

## Data services

| Service | Use | Terms |
|---|---|---|
| OSV.dev API (Google) | Dependency advisory lookups (`/v1/querybatch`, `/v1/vulns/{id}`) | Service terms at https://osv.dev; data licensed per source, see NOTICE.md |

## Test fixture data

`test/fixtures/e2e/osv-cache/` holds OSV API responses recorded on 2026-12-20 for the e2e sample projects, so the end-to-end tests run without network access. The advisory records come from the GitHub Advisory Database, the PyPI Advisory Database and the Go Vulnerability Database (each published under CC-BY 4.0) as served by OSV.dev. The `details` text was shortened to 200 characters and `credits` were removed; nothing else was changed. These files are test data only and are not part of the published package.

`test/fixtures/external/real/` holds trimmed output of osv-scanner and gitleaks runs, with the same attribution for the advisory text it contains.

## Optional external tools

With `--external`, BlackFortress runs these tools when the user has installed them and they are on PATH. Each runs as a separate program; BlackFortress reads its JSON output. None is included, linked or redistributed.

| Tool | License | Notes |
|---|---|---|
| osv-scanner (Google) | Apache-2.0 | Dependency scanning |
| gitleaks | MIT | Secret scanning |
| opengrep | LGPL-2.1 | Code scanning; invoked as a separate program, not linked or bundled |
| semgrep | LGPL-2.1 | Code scanning, only when `BF_ALLOW_SEMGREP=1` is set as well; invoked as a separate program with a local rules directory only (registry rule packs are never used) and `--metrics=off`; not linked or bundled |

The licenses of the rule sets those tools load are the user's concern when they choose to install them; BlackFortress does not ship or read those rule files.

## Development dependencies

Used to build and test BlackFortress; not part of the published package's runtime.

| Package | License |
|---|---|
| typescript (and its platform packages @typescript/typescript-*) | Apache-2.0 |
| @types/node | MIT |
| undici-types (dependency of @types/node) | MIT |

## GitHub Actions used by this repository's workflows and action.yml

| Action | License |
|---|---|
| actions/checkout | MIT |
| actions/setup-node | MIT |
| actions/upload-artifact | MIT |
| github/codeql-action (upload-sarif) | MIT |
