# Changelog

## Unreleased

`bf verify` rejects a new or renewed ignore that accepts unread files, as it does a new exclude. It holds when a finding is gone only because its lockfile was deleted and the manifest still declares dependencies. It also holds when a report ended although the reported line still stands, or although the version is still installed: a formatter, a comment or an apostrophe above a line can end a report while the code stays.

### Changed verdicts

The result format (`blackfortress.scan.v1`) is unchanged, but some scans that passed before now fail or hold. Each of them passed without the dependencies having been checked.

Now `fail`:

- A known malicious package (an advisory id or alias that starts with `MAL-`) is `critical`. It was `medium`, because such records carry no score. The fix is to remove the package and rotate credentials, never to upgrade.
- Vulnerable releases that a lockfile hides behind another name or version: npm, pnpm, yarn and bun entries whose download URL names another release are matched under both, and hold the scan.
- A lockfile entry whose download address does not belong to the package and version it states (`BF-SCA-WRONG-DOWNLOAD`, high): `{"version": "4.17.21", "resolved": "https://files.example.test/old.tgz"}` in package-lock.json, and the same in the lockfiles of pnpm, yarn, bun, uv, poetry and composer. Package managers follow the address, while only the version was compared with advisories. Registries of your own are recognized by the form of their addresses. A version that is only written beside the one that is downloaded does not count: `akismet.4.0.zip?sha=5.3`, `akismet.4.0.zip/5.3` and `akismet.4.0-5.3.zip` are version 4.0. An address behind an archive, as in `tool-4.0.zip/acme/tool/5.3.zip`, belongs to no release. See `docs/ARCHITECTURE.md` for the forms and for how to accept another one.
- Risky code that a quote or a comment sign in front of it hid from the code rules: one in a regular expression (`if (!/'/.test(m)) el.innerHTML = m;`), in the text of JSX (`<b>Don't</b>`), in the HTML around PHP, or a quote that nothing closes on its line. In JavaScript and PHP the rest of the file could go unread, in PHP also behind an apostrophe in a here document. Code in the `${}` of a JavaScript template is read too, so `Math.random()` in a template that makes an id or a token is reported like one that is added to a string.
- Vulnerable packages in `gems.locked`, in custom Pipfile categories, and in requirements files with unusual line breaks, quoting or `-r` spelling.
- Vulnerable packages in lockfiles committed under `vendor`, `dist`, `build`, `target`, `node_modules` or `.venv`. These lockfiles were not read.

Now `hold`, with the file named in the sca coverage detail:

- A lockfile that `exclude` hides. Excluding is no longer enough to accept it.
- A lockfile that is too large, not UTF-8 text (PowerShell writes `requirements.txt` as UTF-16), a symlink to something outside the scan, or left out by a sparse checkout.
- A lockfile in an unsupported format or format version, or one that is truncated, emptied or in the middle of a merge conflict.
- A project that declares dependencies without a lockfile. This is common for libraries, and for Maven, Gradle and .NET projects, whose dependencies BlackFortress cannot read yet.
- A lockfile that refers to a package it does not list, now also for what installed packages need (npm, bun, yarn 1 and Bundler).
- A manifest with unpinned dependencies that was not looked at before: excluded, too large, UTF-16, a symlink, or committed although `.gitignore` lists it. Also `gems.rb`, `packages.config`, `Directory.Build.props` and `Directory.Build.targets`, and more ways to write a Gradle, Maven or .NET dependency.
- A nested project under a lockfile that cannot be read and was accepted by an ignore, unless the workspace lists it.
- A requirements file with requirements that are not pinned to an exact version, or only behind an environment marker.
- An advisory service answer that cannot be read. It counted as "no advisories".

To accept one of these, add an ignore to `.blackfortress.json`:

```json
{
  "ruleId": "BF-SCA-NOT-READ",
  "path": "legacy/**",
  "reason": "Archived, not deployed",
  "expires": "2027-06-30",
  "owner": "platform team"
}
```

Manifests and unpinned requirements in test, example, documentation and template directories are named but do not hold the scan. The same goes for a broken npm, pnpm, yarn or bun lockfile there that has no `package.json` beside it. See `docs/ARCHITECTURE.md` for the full rules.

### Added

- Findings are listed and fixed in a new order: known malware, then vulnerabilities on the CISA Known Exploited Vulnerabilities list, then by severity, with development-only packages last within a severity. Verdict, severity, fingerprints and the order in the scan JSON do not change. New optional fields: `exploited` and `exposure` on findings, and `inputs.prioritization`, which says whether the list could be read.
- A new request: when a dependency finding has a CVE id, a scan downloads that list from www.cisa.gov, at most once a day. `--no-network` and `BF_KEV_URL=off` turn it off. It is not made when `BF_OSV_URL` names a mirror, unless `BF_KEV_URL` is set too. See `docs/ARCHITECTURE.md`.
- `bf fleet run`: scans every repository on a list, keeps the results and a `RISKS.md` in a private state repository, and posts what changed as one issue comment. It only reports. New formats: `blackfortress.fleet-config.v1`, `blackfortress.fleet-repo.v1` and `blackfortress.fleet-digest.v1`. See `docs/FLEET.md`.
- `bf fix --group lockfile`: every npm or pnpm update that holds up, on one branch and in one draft pull request per lockfile. With `--open-pr` it replaces its own superseded pull request, never one a person changed. See `docs/FIX.md`.
- `coverage.incompleteFiles`, a new optional field, names files a scanner did not take in full although it ran. `bf verify`, `bf fix` and `bf routine` no longer count a finding as fixed when it vanished from such a file, for example because a lockfile became unreadable under an ignore that accepts that, or because the line was padded past the length limit. They say `unconfirmed`, and `bf verify` holds.
- The routine report lists findings in the new order, marks exploited ones and says whether the list could be read. It closes dependency findings when the last lockfile is gone. `bf fix` and `bf fix-plan` say when the list could not be read or is old.
- "Fixed" is only said where it is shown: the lockfile was read, has the package in a version that is not reported, and installs that version. Everything else that a scan does not report any more, all findings in code, configuration and secrets among it, is "no longer reported", which says itself that it is no proof. `bf verify` still passes such a repair when the reported line changed. In the JSON output this is a new value `no-longer-reported` of `targets[].outcome` in `bf verify` and of `status` in `bf fix` (for a package that left the lockfile), and the new optional fields `diff.noLongerReported` in the history of `bf routine`, `noLongerReported` in the report of `bf fleet run` and `unproven` in its ledger. Exit codes do not change. See `docs/HARNESS.md`.
- Three optional fields of a finding's location say more: `endLine` of a code finding is the last line it takes to report it, `anchor` marks a line that only names the place, such as the `FROM` of a Dockerfile without `USER`, and `restsOn` has further lines it takes, such as the ports beside an open address range. The snippets of configuration findings quote the file, with "..." where the line has more words.
- `bf verify --base-ref REF`, and `baseRef` in the MCP tool `verify_fix`: the commit before the change. The scan result has the commit it was made at (`inputs.gitHead`, optional), and reported lines are compared with that one.
- `coverage.notCompared`, a new optional field, names the packages in a lockfile that come from a git or web address, which no advisory is compared with. They were only counted. The Markdown report lists the first of them.
- `coverage.notRead` in the scan result names the files that were not checked. The summary line of `bf scan` and `bf check` names them too. `bf verify` and `bf fix` confirm a fix although such files exist when none of them changed since the baseline.
- Format support: bun.lock versions 2 and 3, yarn berry metadata up to version 10, and pnpm lockfiles that hold two YAML documents. Both documents are read.

### Fixed

- `bf fix --open-pr` and `bf fleet` find a branch on the remote by its whole name. Git answers a question about `refs/heads/x` with a branch named `a/refs/heads/x` too, and that answer was taken. Somebody who may push branches could so have a draft pull request opened from a fix branch that held their commit instead of the checked one.
- A carriage return alone ends a line for the code and configuration rules, and U+2028 or U+2029 ends a line comment in JavaScript. Code after such a comment was taken for part of it.
- A backtick in a regular expression of Ruby is not taken for a shell command, nor a word in it for a call: `/(parse|eval)$/`.
- A Kubernetes manifest with quoted keys is checked, and one with `{{ name }}` in a comment is no template. A real template is named in `coverage.incompleteFiles`.
- `USER` inside a here document of a Dockerfile is not taken for the instruction.
- `bf routine` no longer closes a finding whose file is there and is not scanned any more.
- A few lockfile entries no longer hold a scan: an old npm release whose file name has zeros in front of a number, and a yarn 1 entry that an alias in its key replaces.
- An error in `.blackfortress.json` names the file, not only the setting.
- A requirement with thousands of spaces in it no longer takes seconds or minutes to read.
- A `.blackfortress.json` that is a link to a file outside the scanned directory is refused (exit 2). It was read, and an error could quote part of it.
- A pnpm lockfile with a repeated key or a second document no longer loses the first one without notice.
- An advisory with a withdrawal date in the future, or one that cannot be read, is no longer hidden.
