# Changelog

## Unreleased

`bf verify` rejects a new or renewed ignore that accepts unread files, as it does a new exclude. It holds when a finding is gone only because its lockfile was deleted and the manifest still declares dependencies.

### Changed verdicts

The result format (`blackfortress.scan.v1`) is unchanged, but some scans that passed before now fail or hold. Each of them passed without the dependencies having been checked.

Now `fail`:

- A known malicious package (an advisory id or alias that starts with `MAL-`) is `critical`. It was `medium`, because such records carry no score. The fix is to remove the package and rotate credentials, never to upgrade.
- Vulnerable releases that a lockfile hides behind another name or version: npm, pnpm, yarn and bun entries whose download URL names another release are matched under both, and hold the scan.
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
- A requirements file with requirements that are not pinned to an exact version.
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

- `bf fix --group lockfile`: every npm or pnpm update that holds up, on one branch and in one draft pull request per lockfile. With `--open-pr` it replaces its own superseded pull request, never one a person changed. See `docs/FIX.md`.
- `coverage.notRead` in the scan result names the files that were not checked. The summary line of `bf scan` and `bf check` names them too. `bf verify` and `bf fix` confirm a fix although such files exist when none of them changed since the baseline.
- Format support: bun.lock version 2, yarn berry metadata up to version 10, and pnpm lockfiles that hold two YAML documents. Both documents are read.

### Fixed

- A pnpm lockfile with a repeated key or a second document no longer loses the first one without notice.
- An advisory with a withdrawal date in the future, or one that cannot be read, is no longer hidden.
