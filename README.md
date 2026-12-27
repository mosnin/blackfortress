# BlackFortress

BlackFortress is a security scanner and fix harness for software written by coding agents. It finds vulnerable dependencies, exposed secrets, risky code, misconfigured CI and infrastructure, and license conflicts. It proposes fixes, and it checks each fix with a re-scan against a pinned baseline. It runs locally, in CI, on a schedule, and as an MCP server that agents call.

- Written in TypeScript for Node 22, with zero runtime dependencies.
- MIT licensed. Written from public specifications; see [PROVENANCE.md](PROVENANCE.md).
- Every result carries an input hash and a result hash. Every verified fix leaves numbered evidence with a self hash, so a reviewer can pin it.

## Quick start

BlackFortress is not published to the npm registry yet, so `npx blackfortress` does not work and must not be used: until the name is published by this project, anyone could register it. Build it from a git checkout:

```sh
git clone https://github.com/mosnin/blackfortress && cd blackfortress
npm ci && npm run build
node dist/cli.js scan /path/to/repo                    # JSON result, exit code by verdict
node dist/cli.js scan /path/to/repo --format markdown  # human summary
node dist/cli.js fix-plan /path/to/repo                # grouped fix plans for the last scan
node dist/cli.js fix /path/to/repo --dry-run           # what npm and pnpm fixes would change
node dist/cli.js verify /path/to/repo --pin <resultSha256> --run-commands  # check a fix
```

`npm link` (or `npm install -g .`) in the checkout puts the command on your PATH as `bf`. `bf help` lists every command and option. The examples below use `bf`.

### Fix dependencies

```sh
bf fix --dry-run                  # the plan
bf fix                            # one verified local branch per package, npm and pnpm
bf fix --group lockfile           # all updates that hold up, on one branch per lockfile
bf fix --package lodash --open-pr # push that branch and open a draft pull request
```

`bf fix` works from the last commit in a temporary work tree. Your checkout is not touched, no repository code runs, and nothing is pushed without `--open-pr`. By default tests do not run, so `fixed` means the lockfile has versions that are not reported, not that the software still works. See [docs/FIX.md](docs/FIX.md).

### Give your coding agent the harness

```sh
bf install-agent --target claude --hooks   # .mcp.json, .claude/skills/blackfortress/SKILL.md, PreToolUse hook
bf install-agent --target codex            # AGENTS.md section
bf install-agent --target cursor           # .cursor/mcp.json
```

`install-agent` merges into existing files and is safe to run again. By default it points the agent at this installed copy by absolute path (`node <install dir>/dist/cli.js`); `--mode npx` writes an exact-version `npx -y blackfortress@<version>` command instead, for after a release is published. The hook scans every Write, Edit, MultiEdit and NotebookEdit for secrets before it reaches disk. It denies high and critical matches, asks about medium ones and about anything that is rated lower only because the file is a test, an example or documentation, and never echoes the value. The hook command ends in `|| exit 2`, so a hook that cannot start blocks the write instead of letting it through. See [docs/HARNESS.md](docs/HARNESS.md).

### MCP

Add the stdio server to any MCP client:

```json
{
  "mcpServers": {
    "blackfortress": { "command": "node", "args": ["/absolute/path/to/blackfortress/dist/cli.js", "mcp"] }
  }
}
```

Tools: `scan_repository`, `list_findings`, `get_finding`, `plan_fix`, `prepare_fix` (local fix branches, never pushed), `verify_fix`, `accept_risk`, `sbom`. Finding text from scanned files and advisories is returned under `untrusted` keys. Agents must treat it as data.

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # only if upload-sarif is true
steps:
  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
    with:
      persist-credentials: false
  - uses: mosnin/blackfortress@<commit-sha> # pin a full SHA
    with:
      fail-on: high
      upload-sarif: "true"
```

Inputs: `path`, `fail-on`, `format` (json, sarif, markdown, cyclonedx, agent), `upload-sarif`, `offline`, `allow-partial`. Outputs: `verdict`, `sarif`, `report`, `result-sha256`. The job summary gets the Markdown report. For a daily routine scan with history, copy [.github/workflows/routine.yml](.github/workflows/routine.yml) and see [docs/ROUTINES.md](docs/ROUTINES.md). To watch many repositories from one machine, with one digest and one list of open risks, see [docs/FLEET.md](docs/FLEET.md).

## What it checks

This is the honest list. If a check is not here, BlackFortress does not do it.

| Area | What | Limits |
|---|---|---|
| Dependencies | package-lock.json v1 to v3, npm-shrinkwrap.json, pnpm-lock.yaml v5 to v9, yarn.lock v1 and berry, bun.lock, requirements*.txt pins, Pipfile.lock, poetry.lock, uv.lock, go.mod and go.sum, Cargo.lock, Gemfile.lock, composer.lock. Matched against OSV.dev, with a disk cache. CVSS 3.x scoring; the smallest upgrade that clears every advisory, chosen separately for each installed version so an npm or Cargo copy stays on its own release line when a fix exists there. | No reachability analysis. CVSS 4.0 vectors are recognized but not scored. Go standard-library advisories are not queried. Offline without a cache means partial coverage and a `hold` verdict. |
| Order | Reports, fix plans and `bf fix` start with known malware, then vulnerabilities on the CISA Known Exploited Vulnerabilities list, then by severity, with development-only packages last within a severity. | Order only: verdict and severity do not change. When the list cannot be read or is old, the result says so. Development-only is known for npm lockfiles version 2 and 3 and pnpm version 9. |
| Secrets | 24 rules for cloud, SCM, payment, messaging and AI provider tokens, private keys, JWTs, database URLs, and a generic high-entropy assignment rule. Values are redacted; fingerprints hash the value. | Line based. Does not scan git history. PKCS#12 files and base64-wrapped private keys are not recognized. The generic rule goes by the name in front of the value: it needs a telling word (password, token, key and similar) and 16 or more characters, takes only the first item of a list, and misses values made of lower case letters only. Rated low, so below the default `failOn`: generic secrets and Authorization headers in test, example and documentation paths, and database URLs whose host is local or whose password looks made up. |
| Code | 41 line and token rules with CWE ids for JS/TS, Python, Go, Ruby, PHP, Java and shell (injection, eval, unsafe deserialization, weak crypto, TLS verification off, and similar). Comments and strings are ignored. | No data flow: a dangerous value built on an earlier line is missed. A query that inserts only table or column names is medium, below the default `failOn`, unless the file shows that a name comes from a request, or handles requests and does not show where the name comes from. |
| Configuration | Dockerfile, GitHub Actions workflows (unpinned actions, pull_request_target checkouts, script injection, permissions), Kubernetes manifests, Terraform (AWS, GCP, Azure basics), Docker Compose, npmrc, pypirc and netrc credentials. | Subset YAML and HCL readers; no variable resolution, no Helm rendering. |
| Licenses | Licenses from lockfiles, installed npm packages, Python dist-info and Cargo.toml; SPDX expressions with AND, OR and WITH; deny and allow lists; copyleft conflict with a permissive project. | Not every ecosystem exposes a license in its lockfile. |
| External tools | With `--external`, osv-scanner, gitleaks and opengrep are run when they are on PATH and their findings are merged. semgrep is run only when `BF_ALLOW_SEMGREP=1` is also set, with local rules only (registry packs are never used) and metrics off. | Optional; never bundled. |

Reports: JSON (`blackfortress.scan.v1`), SARIF 2.1.0, CycloneDX 1.6 SBOM with vulnerabilities, Markdown, and a compact agent format.

To compare it with osv-scanner and gitleaks on your own repositories, run `npm run build && npm run bench -- DIR...`. Method, results on public repositories and limits: [docs/BENCHMARK.md](docs/BENCHMARK.md).

## Verdicts and exit codes

| Verdict | Meaning | Exit |
|---|---|---|
| `pass` | Full coverage and no active finding at or above `failOn`. | 0 |
| `fail` | At least one active (not suppressed) finding at or above `failOn`. | 1 |
| `hold` | No failing finding, but a scanner failed or ran partially. A clean result from an incomplete scan proves nothing. | 1 (0 with `--allow-partial`) |
| invalid input or policy | Bad path, malformed `.blackfortress.json`, unreadable baseline. | 2 |

`bf verify` adds its own verdicts: `verified` (exit 0), `rejected` and `hold` (exit 1). A verified dependency update is `fixed`; a repair in code, configuration or of a secret is `no-longer-reported`, which is no proof.

## Policy file

`.blackfortress.json` at the repository root. Every key is optional.

```json
{
  "failOn": "high",
  "exclude": ["test/fixtures/**"],
  "ignores": [
    { "ruleId": "GHSA-xxxx-xxxx-xxxx", "reason": "Only reachable from the build script", "expires": "2027-06-30", "owner": "security" }
  ],
  "licenses": { "deny": ["AGPL-3.0-only", "AGPL-3.0-or-later"], "allow": ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC"] },
  "scanners": { "disable": [] },
  "verify": { "commands": ["npm test"], "protect": ["test/**"] }
}
```

- `failOn`: critical, high (default), medium, low or info.
- `exclude`: globs never scanned, on top of `.git`, `node_modules`, `vendor`, `dist`, `build`, `.venv`, `target`, `.blackfortress` and `.gitignore` matches. `.gitignore` applies neither to lockfiles nor to files git tracks. Files that git tracks inside the built-in skipped directories are still checked for secrets, and lockfiles there for vulnerable packages. Excluding a lockfile, or a manifest whose dependencies nothing pins, holds the scan until an ignore accepts it. Report and JSON output count what was not scanned (`inputs.notScanned`).
- `ignores`: each needs a `fingerprint`, `ruleId` or `path` glob, a `reason`, and an `expires` date. Expired ignores stop applying and become a policy finding; an ignore longer than 365 days is flagged. Add them with `bf ignore`, which refuses an expiry more than 365 days away.
- `licenses.deny` and `licenses.allow`: SPDX ids. The default deny list covers AGPL, SSPL, BUSL and non-commercial Creative Commons licenses.
- `scanners.disable`: any of sca, secrets, sast, config, license. A disabled scanner shows as `skipped` in coverage.
- `verify.commands`: commands `bf verify --run-commands` runs to prove a fix does not break behaviour. They run through `sh -c` because they come from this file, which the repository owner controls.
- `verify.protect`: extra globs for test files a fix must not delete (used by the harness only).

A commented example lives in [examples/](examples/).

## Ecosystem

- **Symbolic** reads the BlackFortress scan result (verdict, coverage, `resultSha256`, `inputSha256`) as one input to its release gate. It does not read fix evidence files yet.
- **Admetos**: the app manifest, event schemas and site entry are in [integrations/](integrations/).

## Network access

A scan sends package names and versions to api.osv.dev. When a dependency finding has a CVE id, it also downloads the CISA list from www.cisa.gov, at most once a day; that request says nothing about your code. `--no-network` turns both off, and `BF_KEV_URL=off` only the second. `BF_OSV_URL` and `BF_KEV_URL` name mirrors. `bf fix`, `--external` tools and commands from your policy make requests of their own. `bf fleet run` clones from GitHub and uses its API, also with `--offline`.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability in BlackFortress itself.

## License and data

BlackFortress is MIT licensed ([LICENSE](LICENSE)). Vulnerability data comes from [OSV.dev](https://osv.dev) and is subject to the licenses of its sources; the list of exploited vulnerabilities comes from [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (CC0 1.0); see [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for attribution.
