# BlackFortress architecture

BlackFortress is an MIT-licensed security scanner and agent harness for software built by coding agents. It finds vulnerable dependencies, exposed secrets, risky code, misconfigured infrastructure and license conflicts, proposes fixes, and proves each fix with a re-scan. It runs locally, in CI, on a schedule and as an MCP server for agents.

It is written from scratch in TypeScript for Node 22 and has no runtime dependencies. See `PROVENANCE.md` for the clean-room rules this codebase follows.

## Layout

```
src/
  model.ts          Finding, ScanResult, Scanner contracts (the public schema, blackfortress.scan.v1)
  safefs.ts         writes that never follow symlinks below a trusted root; per-user cache directory
  glob.ts           polynomial-time glob matcher for repository-supplied patterns (no backtracking regex)
  hash.ts           sha256 and canonical JSON
  fingerprint.ts    stable finding identity across scans
  policy.ts         .blackfortress.json: failOn, excludes, ignores with expiry, license policy
  discover.ts       file walker: excludes, .gitignore, binary and size limits, no symlink escape
  scan.ts           orchestrator: runs scanners, dedupes, applies policy, computes verdict and hashes
  baseline.ts       new / existing / fixed / regressed comparison between two scans
  index.ts          library entry point
  sca/              lockfile parsers, OSV client with cache, CVSS scoring, upgrade targets
  secrets/          secret rules, entropy check, redaction
  sast/             code rules for JS/TS, Python, Go, Ruby, PHP, Java and shell
  config/           Dockerfile, GitHub Actions, Kubernetes, Terraform, Compose, npmrc rules
  license/          license collection and SPDX expression policy
  report/           SARIF 2.1.0, CycloneDX 1.6, Markdown
  external/         optional adapters for osv-scanner, gitleaks, opengrep when installed
  harness/          meta-harness: fix plans, fix verification, routine runs, agent install
  mcp/              stdio MCP server
  cli.ts            the `bf` command
skills/blackfortress/SKILL.md   instructions agents follow
action.yml                      GitHub Action for CI gates and scheduled scans
integrations/                   Symbolic and Admetos adapters and manifests
```

## Module contracts

Every module imports types only from `model.ts`, `policy.ts`, `hash.ts` and `fingerprint.ts`, plus its own directory. `safefs.ts` and `glob.ts` are leaf utilities any module may use. Cross-module wiring happens only in `scan.ts`, `cli.ts`, `mcp/` and `harness/`.

| Module | Export | Contract |
|---|---|---|
| `discover.ts` | `discoverFiles(root: string, policy: Policy): SourceFile[]` | Relative POSIX paths, sorted. Skips `.git`, `node_modules`, `vendor`, `dist`, `build`, `.venv`, `target`, `.blackfortress`, policy excludes and `.gitignore` matches. Skips files over 2 MiB and binary files (NUL byte in the first 8 KiB). Never follows symlinks. Lockfiles are always included even when gitignored. Git-tracked files inside the skipped directories (except `.git`) are returned with `inSkipDir: true`; the orchestrator hands them to the secrets scanner only. Optional `stats` collects `NotScannedCounts`. |
| `sca/index.ts` | `scaScanner: Scanner` | Emits `packages` and one `dependency` finding per (package, advisory). `ruleId` is the advisory id (GHSA preferred, else OSV id). Coverage `partial` when any package could not be matched (offline without cache, network error). |
| `sca/lockfiles.ts` | `parseLockfiles(files: SourceFile[]): { packages: PackageRef[]; errors: string[] }` | package-lock.json v1 to v3, npm-shrinkwrap.json, pnpm-lock.yaml v5 to v9, yarn.lock v1 and berry, bun.lock (text), requirements*.txt pins, Pipfile.lock, poetry.lock, uv.lock, go.mod plus go.sum, Cargo.lock, Gemfile.lock, composer.lock. |
| `sca/osv.ts` | `class OsvClient` | `querybatch` then `vulns/{id}` with a disk cache under `cacheDir` (24 h TTL for queries, 7 d for records). `cacheDir` defaults to a per-user directory (`BF_CACHE_DIR`, else `$XDG_CACHE_HOME/blackfortress`, else `~/.cache/blackfortress`, mode 0700), never inside the scanned tree. Entries stamped in the future are ignored. Drops records from sources whose data license forbids commercial use (Chainguard, Wolfi: ids `CGA-`, `WOLFI-`). |
| `secrets/index.ts` | `secretsScanner: Scanner` | Never stores a secret: `snippet` is redacted, the fingerprint hashes the value. |
| `sast/index.ts` | `sastScanner: Scanner` | Line and token rules with CWE ids; comments and test fixtures lower confidence; inline `bf-ignore: RULE reason` suppresses. |
| `config/index.ts` | `configScanner: Scanner` | |
| `license/index.ts` | `licenseScan(root: string, packages: PackageRef[], policy: Policy): ScannerOutput` | Fills `package.license` where it can and emits `license` findings for denied or unknown-and-not-allowed licenses. |
| `report/*.ts` | `toSarif(r)`, `toCycloneDx(r)`, `toMarkdown(r)` | Pure functions over `ScanResult`. |
| `external/index.ts` | `detectExternalScanners(): Scanner[]` | Only tools found on PATH. Each adapter parses the tool's JSON output into findings with `source` set to the tool name. |
| `scan.ts` | `runScan(root: string, opts: Partial<ScanOptions>): Promise<ScanResult>` | See verdict rules below. |
| `baseline.ts` | `compareScans(before: ScanResult, after: ScanResult): ScanDiff` | By fingerprint. |

## Verdicts and exit codes

- `fail`: at least one active (not suppressed) finding at or above `failOn`. Exit 1.
- `hold`: no failing finding, but some scanner `failed` or ran `partial`, or no scanner was attempted at all (every one disabled by policy or not selected), or no file was examined. A selected scanner whose prerequisite did not run (license without sca) counts as `failed`. A clean result from an incomplete scan proves nothing. Exit 1 unless `--allow-partial`.
- `pass`: every attempted scanner completed and nothing at or above `failOn`. Exit 0.
- Invalid input or policy: exit 2.

## Evidence

Every `ScanResult` carries `inputs.inputSha256` (paths and contents of examined files, the policy, scanner versions) and `resultSha256` (canonical JSON of the result with that field blank). The harness writes fix evidence as `N.json` plus `N.md` and prints the evidence hash, so a reviewer can pin it out of band.

## Trust boundary

Scanned files, advisory text and external tool output are data. Nothing in them is executed, and the MCP server marks finding text as untrusted. BlackFortress never pushes, deploys, or edits files outside `.blackfortress/` and the policy file unless a person runs a command that says so (`bf fix --apply`, `bf ignore`).
