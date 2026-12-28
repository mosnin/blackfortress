# BlackFortress architecture

BlackFortress is an MIT-licensed security scanner and agent harness for software built by coding agents. It finds vulnerable dependencies, exposed secrets, risky code, misconfigured infrastructure and license conflicts, proposes fixes, and checks each fix with a re-scan. It runs locally, in CI, on a schedule and as an MCP server for agents.

It is written from scratch in TypeScript for Node 22 and has no runtime dependencies. See `PROVENANCE.md` for the clean-room rules this codebase follows.

## Layout

```
src/
  model.ts          Finding, ScanResult, Scanner contracts (the public schema, blackfortress.scan.v1)
  safefs.ts         writes that never follow symlinks below a trusted root; per-user cache directory
  glob.ts           polynomial-time glob matcher for repository-supplied patterns (no backtracking regex)
  hash.ts           sha256 and canonical JSON
  rules/            what the line rules and the harness share: lexer.ts, and words.ts to find a line again after it was formatted
  fingerprint.ts    stable finding identity across scans
  policy.ts         .blackfortress.json: failOn, excludes, ignores with expiry, license policy
  discover.ts       file walker: excludes, .gitignore, binary and size limits, no symlink escape
  scan.ts           orchestrator: runs scanners, dedupes, applies policy, computes verdict and hashes
  priority.ts       the order findings are worked through: malware, exploited, severity, runtime before dev-only
  baseline.ts       new / existing / gone / regressed comparison between two scans
  index.ts          library entry point
  sca/              lockfile parsers, OSV client with cache, CVSS scoring, upgrade targets, malicious.ts for known malware, kev.ts for known exploitation, exposure.ts for dev or runtime scope, manifests.ts for dependencies no lockfile pins
  secrets/          secret rules, entropy check, redaction; shape.ts tells typed stand-ins from generated values
  sast/             code rules for JS/TS, Python, Go, Ruby, PHP, Java and shell; sql.ts judges SQL built from strings
  config/           Dockerfile, GitHub Actions, Kubernetes, Terraform, Compose, npmrc rules
  license/          license collection and SPDX expression policy
  report/           SARIF 2.1.0, CycloneDX 1.6, Markdown
  external/         optional adapters for osv-scanner, gitleaks, opengrep when installed
  fix/              `bf fix`: npm and pnpm updates in temporary work trees, checks, branches, pull requests
  harness/          meta-harness: fix plans, fix verification, routine runs, agent install
  fleet/            `bf fleet run`: scans many repositories, keeps the results in a private state repository, posts one digest
  mcp/              stdio MCP server
  cli.ts            the `bf` command
skills/blackfortress/SKILL.md   instructions agents follow
scripts/bench.mjs               comparison with osv-scanner and gitleaks (docs/BENCHMARK.md)
action.yml                      GitHub Action for CI gates and scheduled scans
integrations/                   Symbolic and Admetos adapters and manifests
```

## Module contracts

Every module imports types only from `model.ts`, `policy.ts`, `hash.ts` and `fingerprint.ts`, plus its own directory. `safefs.ts` and `glob.ts` are leaf utilities any module may use, and any module that lists findings orders them with `priority.ts`. Cross-module wiring happens only in `scan.ts`, `cli.ts`, `mcp/`, `fix/`, `fleet/` and `harness/`.

| Module | Export | Contract |
|---|---|---|
| `discover.ts` | `discoverFiles(root: string, policy: Policy): SourceFile[]` | Relative POSIX paths, sorted. Skips `.git`, `node_modules`, `vendor`, `dist`, `build`, `.venv`, `target`, `.blackfortress`, policy excludes and `.gitignore` matches. Skips files over 2 MiB and binary files (NUL byte in the first 8 KiB). Never follows symlinks. Lockfiles are always included even when gitignored, and `.gitignore` does not apply to files git tracks. Git-tracked files inside the skipped directories (except `.git`) are returned with `inSkipDir: true`; the orchestrator hands them to the secrets scanner, and the lockfiles among them to the sca scanner, and to no other. Without git, lockfiles in `vendor`, `dist`, `build` and `target` are read. Optional `stats` collects `NotScannedCounts`; optional `unread` collects every lockfile that was found but not handed out, with the reason; optional `withheld` collects manifests that are not scanned, for the sca scanner alone. |
| `sca/index.ts` | `scaScanner: Scanner` | Emits `packages` and one `dependency` finding per (manifest, package, advisory). `package.version` is the lowest affected version; `package.affected` lists every affected installed version with its path and `targetVersion`. For npm and crates.io a target stays on the installed release line when that line has a fix. `ruleId` is the advisory id (GHSA preferred, else OSV id). A known malicious package is `critical`, see below. Coverage `partial` when any package could not be matched (offline without cache, network error), any advisory record is unavailable, or any lockfile or manifest went unchecked, see below. |
| `sca/lockfiles.ts` | `parseLockfiles(files: SourceFile[]): { packages, errors, gaps, unpinned, ... }` | package-lock.json v1 to v3, npm-shrinkwrap.json, pnpm-lock.yaml v5 to v9, yarn.lock v1 and berry, bun.lock (text), requirements*.txt pins, Pipfile.lock, poetry.lock, uv.lock, go.mod plus go.sum, Cargo.lock, Gemfile.lock and gems.locked, composer.lock. When an npm download URL names another release than its entry, both are matched. `gaps` names files that were not read in full. |
| `sca/download.ts` | `npmDownload(url, release)`, `pypiDownload(...)`, `composerDownload(...)` | Whether the address an entry downloads belongs to the package and version it states. See below. |
| `sca/osv.ts` | `class OsvClient` | `querybatch` then `vulns/{id}` with a disk cache under `cacheDir` (24 h TTL for queries, 7 d for records). `cacheDir` defaults to a per-user directory (`BF_CACHE_DIR`, else `$XDG_CACHE_HOME/blackfortress`, else `~/.cache/blackfortress`, mode 0700), never inside the scanned tree. Entries stamped in the future are ignored. Drops records from sources whose data license forbids commercial use (Chainguard, Wolfi: ids `CGA-`, `WOLFI-`). |
| `sca/kev.ts` | `loadKev(opts)`, `markExploited(findings, load)` | Reads the CISA Known Exploited Vulnerabilities catalog (one GET of the whole file, 24 h cache under `cacheDir`) and sets `finding.exploited`. See below. |
| `sca/exposure.ts` | `markExposure(findings, files)` | Sets `finding.exposure` for npm lockfiles version 2 and 3 and pnpm lockfiles version 9. See below. |
| `priority.ts` | `sortFindings(findings: Finding[]): Finding[]` | A new array in the order to work on. `comparePriority` and `priorityOf` do the same for groups. |
| `secrets/index.ts` | `secretsScanner: Scanner` | Never stores a secret: `snippet` is redacted, the fingerprint hashes the value. Provider tokens keep their severity everywhere, at half confidence in test, example and documentation paths. There, generic secrets and header credentials are low. Database URLs are rated by their most exposed host and their password. |
| `sast/index.ts` | `sastScanner: Scanner` | Line and token rules with CWE ids; comments and strings are ignored, and the code in a JavaScript template is read. A quote or a comment sign in a regular expression literal (JavaScript, TypeScript, Ruby), in the text of JSX or in the HTML around PHP starts neither. The text of a Ruby pattern where nothing but an expression can stand counts as a string, the code in `#{}` of it does not. The HTML around PHP is searched with the PHP rules, because a Laravel template (`.blade.php`) has its code there; a script or an attribute in it can be taken for PHP. Here documents are not known in Ruby and shell, so an apostrophe in one can still hide what follows it; in PHP it hides nothing behind the end of the document. Test and example paths halve the confidence. Severity is lowered, with the reason in the description, for SQL that inserts only identifiers (`sast/sql.ts` reads where they come from, in the same file), and for weak hashes or random numbers near security words in test code or beside the Pwned Passwords range API; inline `bf-ignore: RULE reason` suppresses. |
| `config/index.ts` | `configScanner: Scanner` | |
| `license/index.ts` | `licenseScan(root: string, packages: PackageRef[], policy: Policy): ScannerOutput` | Fills `package.license` where it can and emits `license` findings for denied or unknown-and-not-allowed licenses. |
| `report/*.ts` | `toSarif(r)`, `toCycloneDx(r)`, `toMarkdown(r)` | Pure functions over `ScanResult`. |
| `fix/index.ts` | `runFix(opts)` | See [FIX.md](FIX.md). Changes only manifests, lockfiles and `pnpm-workspace.yaml`, on a new branch, and verifies through `harness/verify.ts`. |
| `fleet/index.ts` | `runFleet(opts)` | See [FLEET.md](FLEET.md). Clones each repository fresh, scans it in a separate process without tokens, and compares by fingerprint with the stored ledger. State and digest are pushed in one fast-forward commit before the digest is posted. |
| `external/index.ts` | `detectExternalScanners(): Scanner[]` | Only tools found on PATH. Each adapter parses the tool's JSON output into findings with `source` set to the tool name. |
| `scan.ts` | `runScan(root: string, opts: Partial<ScanOptions>): Promise<ScanResult>` | See verdict rules below. |
| `baseline.ts` | `compareScans(before: ScanResult, after: ScanResult): ScanDiff` | By fingerprint. |

## One finding, several places

A finding is one problem, not one occurrence, so its fingerprint stays stable as copies come and go:

- `package.affected` lists every installed version a dependency or license finding covers. Read it with `affectedVersions()`, which also handles results written before the field existed.
- `otherLocations` lists further places with the same fingerprint. The severity is the worst among them.

Because the fingerprint does not change when another affected version appears, `verifyFix` and the routine compare the version lists as well: a fix that adds vulnerable versions is rejected or noted, and the routine reports `versionChanges`.

## Dependencies that were not checked

The sca scanner reports `partial`, so the verdict is `hold`, and names the file when:

- a lockfile was left out: excluded by policy, over 64 MiB, not UTF-8 text, a symlink to something that is not itself scanned, or left out by a sparse checkout;
- its format is not supported: a newer or older format version, or one of `bun.lockb`, `deno.lock`, `pdm.lock`, `pylock.toml`, `packages.lock.json`, `gradle.lockfile`, `pubspec.lock`, `mix.lock`, `Podfile.lock`, `Package.resolved`. Packages that can still be read from a newer version are matched as well;
- it does not parse, holds merge conflict markers, is truncated or emptied (it refers to packages it does not list, or its closing section is missing), has entries without a readable version, nests packages more than 64 deep, or has npm entries whose download URL names another release than the entry does;
- a manifest declares dependencies and no lockfile covers it: `package.json`, `pyproject.toml`, `Pipfile`, `Cargo.toml`, `Gemfile`, `gems.rb`, `composer.json`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `packages.config`, `Directory.Packages.props`, `Directory.Build.props`, `Directory.Build.targets` and .NET project files. This includes manifests that are excluded by policy, too large, UTF-16 or symlinks. A lockfile further up covers it only when it lists the project as a member. When that lockfile cannot be read, the workspace globs beside it decide;
- a requirements file has requirements without an exact version, and neither a Python lockfile nor a requirements file beside it pins them. A pin behind an environment marker does not count: where the marker is false, pip takes any version. Such a package has `conditional` set.

The last two are named in the coverage detail but do not hold the scan in directories for tests, examples, documentation, templates, fuzzing and benchmarks. A lockfile there does count, except an npm, pnpm, yarn or bun one that cannot be read in full and has no `package.json` beside it: that is test input, nothing installs from it. Optional dependencies in a `pyproject.toml` whose runtime dependencies are `dynamic` do not count when a requirements file beside it has pins.

When unread files are the only gap, `coverage.notRead` lists them, with a hash of those whose text could be read. `verifyFix` uses it: a fix is confirmed although the scan is partial when the same files were unread in the baseline, did not change, and the fixed file is not among them.

`coverage.incompleteFiles` lists every file a scanner did not take in full, also where that does not make it partial: a gap that an ignore accepts, a lockfile in test input, and lines too long for the code rules or the generic secret rules, if they could hold a finding, and Kubernetes templates, in which settings that are missing are not reported. `sha256` stands for the part that was left out. `settled()` in `harness/util.ts` decides with it whether the place of a finding that is no longer reported was examined at all. `verifyFix`, the routine and `bf fleet run` call it: such a file settles nothing unless the same part was left out when the finding was last seen. `judgeGone()` in `harness/gone.ts` then says what the scan shows about it: `fixed`, `no-longer-reported` or `unconfirmed`. See [HARNESS.md](HARNESS.md#fixed-and-no-longer-reported).

`coverage.notCompared` of the sca scanner names the packages in a lockfile that come from a git or web address, with the host and path of that address. They have no registry version, so no advisory is compared with them. It also names the entries of the next section, whose version says nothing about what is installed. The Markdown report lists the first of them. None of them makes the scan partial. Whoever reads the result can say that nothing is known about them. A finding in a package that moved to such an address is not counted as fixed.

To accept a gap, add an entry to `ignores` in `.blackfortress.json` with the `path`, a `reason`, an `expires` date and preferably an `owner`. With `"ruleId": "BF-SCA-NOT-READ"` it accepts only that; without a `ruleId` it also accepts every finding on that path. An `exclude` alone is not enough, and an expired entry holds the scan again. Packages without an answer from the advisory service cannot be accepted this way.

A requirements file is read line by line the way pip does it: `-r` in every form pip accepts is followed, `-c` is not, and an option line pip would refuse is a gap. A text file that only its directory (`requirements/`) makes look like a requirements file, and that has no pin, range or option in it, is ignored unless a requirements file includes it.

`bf verify` does not accept a new ignore of this kind (see [HARNESS.md](HARNESS.md)).

Not detected: a yarn 1 or go.sum file cut off exactly between two entries when nothing that is left refers to the missing part, a package missing from a poetry.lock, composer.lock or Pipfile.lock, Gradle dependencies in files with other names, gems whose names Ruby computes, manifests left out by a sparse checkout, uninitialized submodules, dependencies declared only in `setup.py`, `setup.cfg` or a gemspec, and a lockfile that is complete but out of date against its manifest. Offline scans use cached advisories of any age.

## Entries that download something else

Package managers install what the address in a lockfile entry leads to, and advisories are compared with the version written beside it. An entry with a good version and another address would hide any code behind a harmless review. `BF-SCA-WRONG-DOWNLOAD` (high) reports an entry whose address does not belong to the package and version it states, with the lockfile, the line and the host. The addresses read are `resolved` in npm and yarn 1 lockfiles, `__archiveUrl` and the resolution in yarn berry, `tarball`, `repo` and `directory` in pnpm-lock.yaml, the second field in bun.lock, the file addresses in uv.lock and poetry.lock, and `dist`, `source` and their mirrors in composer.lock. Both halves of a version 2 package-lock.json are read, because npm 6 follows the second. An address is taken apart the way the package manager does it, so a tab, a backslash or an address inside another one hides nothing.

An address belongs to the entry when it has a form that registries use and names both the package and the version:

- npm: `name/-/name-1.0.0.tgz` and its variants at the public registry, Verdaccio, Nexus, Artifactory, Azure Artifacts, CodeArtifact, GitLab and Gitea, `download/@scope/name/1.0.0/<hash>` at GitHub Packages, `name/1.0.0.tgz` at JSR, and the bare file name of a yarn 1 offline mirror.
- Python: a wheel or source archive whose file name names the project and the version, on any host.
- Composer: the archive a git host builds from the repository and commit that the entry gives as its source, a file attached to a GitHub release of that repository under the tag of the version, or an address that names the package (`acme/tool` or `acme-tool`) and behind it the version or commit, and no other. Every further part of the path is the version, the commit, a file named after the package and one of them, or a word without a digit, and only the last part is an archive. That covers Private Packagist, Repman, Satis, Magento, Gitea, Artifactory, Nexus and Cloudsmith. A package of npm that is listed by hand is `@acme/tool` for `acme/tool` and `tool` for `tool/tool`. The query is not read, except `sha` in the package registry and the archives of GitLab, which is the commit there, and the version in `t` at connect.advancedcustomfields.com, where any further key but the product, the license key and two fixed words makes the address one of no release. At wordpress.org it is the release archive for packages that are WordPress itself (`roots/wordpress-full`, `roots/wordpress-no-content`), and `plugin/NAME.VERSION.zip` or `theme/NAME.VERSION.zip` for those of WP Packages and WordPress Packagist, and at ftp.drupal.org `NAME-VERSION.zip` or `.tar.gz`: the whole file name, with nothing behind it.

None of these forms can stand behind an archive: `old-4.0.zip/acme/tool/5.3.zip` can be a parameter of the first one.

An alias belongs when its target does. An entry that says itself that it comes from git, a folder or an archive is not reported. That is the case when the version or the key holds the address and something asks for it: a manifest, an override or another entry. In a scan that has only the lockfile nobody can be asked, and the entry is named in `notCompared` alone. `coverage.notCompared` names those that come from the web.

The host is not judged, because companies run registries of their own: an address of the right form on a host of an attacker is not reported, so read the hosts in a lockfile change. The address does not prove what the archive holds either. In a composer.lock it names a commit, and only the source beside it says that the commit is of that version. When both the source and the archive of an entry lead to the same other repository, nothing in the file says so. Lockfiles of Go, Rust and Ruby hold no address per version.

An npm entry that links to a folder (`"link": true`) belongs when the folder is a member of the workspace in `package.json`, or when somebody asks for it. A link in the place of a range from the registry is reported, as it is for pnpm and bun.

These are reported although nothing may be wrong. Update the entry, or accept it as below:

- A package whose repository moved: composer.lock then has the old host in one address and the new one in the other.
- A package that `composer.json` defines itself (`"type": "package"`) when the definition is out of date: only the address in it now counts as asked for, and composer.lock still has the earlier one. `composer update` for that package writes it again. A definition in a file that a plugin merges in is not read.
- A plugin that WordPress Packagist takes from its trunk (`plugin/NAME.zip`): the address has no version, so what it installs changes while the lockfile states one.

A registry whose addresses do not name package and version is reported for every entry. Accept it with an ignore that has the `path` and `"ruleId": "BF-SCA-WRONG-DOWNLOAD"`. An ignore by fingerprint covers one package at one address.

## Known malicious packages

An advisory whose id or alias starts with `MAL-` is `critical` whatever the record says, and also when the record cannot be fetched or only osv-scanner reports it. The fix is of type `remove` and has no target version: remove the package, treat the machines that installed it as exposed, and rotate the credentials the install could reach. Other advisories on the same installed version lose their upgrade target too. `isMaliciousAdvisory()` in `sca/malicious.ts` is the one place that decides this.

## Order of findings

`sortFindings()` in `priority.ts` puts known malware first, then vulnerabilities known to be exploited, then the rest by severity, and within a severity runtime dependencies before development-only ones. The Markdown, SARIF and agent reports, the routine report, fix plans, `bf fix` and the MCP tools use it. A group fixed together counts as exploited when one of its findings is, and as development-only when all of them are.

Both signals decide order only. They are added after the policy and the sort of the scan file, so severity, verdict, fingerprint, suppression and the order of `findings` in the scan JSON are the same with and without them.

`finding.exploited` means that the CISA Known Exploited Vulnerabilities catalog lists a CVE id of the finding. Its absence means "not exploited, as far as CISA knows" only when `inputs.prioritization.exploited.status` is `current`:

- `current`: the catalog was read, from a copy at most a day old and released within the last 30 days.
- `stale`: an older copy was used, or the catalog gives a release date in the future, which says nothing about its age. `detail` says which.
- `unavailable`: nothing usable could be read, so no finding was checked. `detail` says why. A catalog that is empty, does not match its own count, lists an entry twice or has an unreadable entry is not used.
- `not-needed`: no dependency finding has a CVE id, so nothing was downloaded.

`findingsWithoutCve` counts the dependency findings that could not be looked up because their advisory names no CVE. The reports repeat all of this in words. None of it holds a scan.

The download is a plain GET to www.cisa.gov, made only when a dependency finding has a CVE id. It carries nothing about the scanned repository, and it does not happen with `--offline` or `--no-network`. `BF_KEV_URL` names another source, or turns it off with `off`. When `BF_OSV_URL` points to a mirror and `BF_KEV_URL` is not set, CISA is not contacted. A failed download is tried twice and then not again for five minutes in the same process.

`finding.exposure.scope` says how the package got into the lockfile. `runtime`: a path of `dependencies`, `optionalDependencies` or `peerDependencies` from the project or a workspace member leads to it. `dev`: every path starts with a `devDependencies` entry. `unknown`: the lockfile does not settle it, because it refers to a package it does not list, was not read in full, does not connect the package to the project, or is from npm and does not mark every copy as `dev`; `unknown` ranks with `runtime`. A finding on several installed versions takes the most exposed one. Without the field, the format is not covered. This says nothing about whether vulnerable code runs, and a build tool that is a development dependency can still affect what ships.

## Verdicts and exit codes

- `fail`: at least one active (not suppressed) finding at or above `failOn`. Exit 1.
- `hold`: no failing finding, but some scanner `failed` or ran `partial`, or no scanner was attempted at all (every one disabled by policy or not selected), or no file was examined. A selected scanner whose prerequisite did not run (license without sca) counts as `failed`. A clean result from an incomplete scan proves nothing. Exit 1 unless `--allow-partial`.
- `pass`: every attempted scanner completed and nothing at or above `failOn`. Exit 0.
- Invalid input or policy: exit 2.

## Evidence

Every `ScanResult` carries `inputs.inputSha256` (paths and contents of examined files, the policy, scanner versions), `inputs.gitHead` (the commit that was checked out, when there is one) and `resultSha256` (canonical JSON of the result with that field blank). The harness writes fix evidence as `N.json` plus `N.md` and prints the evidence hash, so a reviewer can pin it out of band.

## Trust boundary

Scanned files, advisory text and external tool output are data. Nothing in them is executed, and the MCP server marks finding text as untrusted. BlackFortress never deploys. It writes inside the scanned repository only under `.blackfortress/`, with these exceptions, each a command that says so:

- `bf ignore` (MCP `accept_risk`) edits the policy file.
- `bf install-agent` writes agent instructions and configuration.
- `bf fix` (MCP `prepare_fix`) creates local branches. It does not change the checkout or the index. It pushes a branch and opens a draft pull request only with `--open-pr`, which the MCP tool does not offer.
- `bf verify --run-commands` and `bf fix --run-commands` run the commands in the repository's policy; the latter also installs its dependencies, with lifecycle scripts off.

`bf fleet run` writes nothing in the repositories it scans. It pushes to the state repository, comments on the digest issue there, and refuses to run when that repository is not private.
