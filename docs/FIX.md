# `bf fix`: dependency remediation

`bf fix [path]` updates vulnerable npm and pnpm dependencies and proves each update with a re-scan. It makes one local branch per package, or with `--group lockfile` one per lockfile. It does not touch your checkout or index, and it sends nothing anywhere unless you pass `--open-pr`.

```
bf fix --dry-run                 # what would change
bf fix                           # everything at or above the policy's failOn
bf fix --package lodash          # one package, any severity
bf fix --max 3 --run-commands    # the three worst, with your tests
bf fix --package lodash --open-pr
bf fix --group lockfile          # everything that holds up, on one branch per lockfile
```

The report (JSON, schema `blackfortress.fix.v1`) goes to stdout, a summary to stderr.

## What happens

1. The base commit (`HEAD`, or `--base REF`) is checked out into a temporary git work tree and scanned. That scan is the pinned baseline. Uncommitted changes are not part of it, and the report says so when there are any.
2. Findings are grouped by package, so one branch clears every advisory of that package in every lockfile.
3. Each group gets a fresh work tree. The change is made there, smallest step first (see below).
4. The result is checked: only manifests, lockfiles and `pnpm-workspace.yaml` may differ, and the lockfile may not fetch from a host the base lockfile does not use, change the integrity hash of a release it already had, change an os, cpu or libc limit, or refer to a package it does not contain.
   Every dependent of the package is compared as well. None may get an older version than the unaffected one it had, move to another release line (without `--allow-major`), or be left without the dependency or with a version its range excludes. Peer ranges that are no longer met are a note, not a rejection.
5. `verifyFix` compares it with the baseline ([HARNESS.md](HARNESS.md)). In addition, no affected version may be left in any lockfile of the group. New findings below the threshold are listed in the notes.
6. The change is committed to `blackfortress/fix-<package>-<hash>`. The hash depends on the package and its advisories, so a second run arrives at the same branch.
7. The work trees are removed. The branch stays, along with:
   - `.blackfortress/fixes/<name>.patch`
   - `.blackfortress/fixes/<time>-<base>.json`, the sealed report
   - `.blackfortress/evidence/<n>.json`

A branch that is already there, locally or on the remote, is never taken on trust. The fix is built and verified again, and the branch is used only when its files and commit message are the same.

There is one exception, because package releases come out every day and the same fix built tomorrow can hold newer versions. When `bf fix` knows that it made exactly that commit, it checks the commit again in place of the new build and keeps the branch, unless the commit leaves a finding open that the new build clears. It knows this from a record of commit ids in the BlackFortress cache directory, or from the open pull request that the same account opened for the commit.

Otherwise, and when it comes from another base commit, the package is skipped and the branch left alone. Merge it or delete it, then run again.

Without `--group`, the branches all start from the same commit and most of them change the lockfile, so two of them usually conflict. Do not resolve a lockfile conflict by hand. Merge one, delete the other branches, and run `bf fix` again from the new commit. Start with declared dependencies that bring many others, such as build tools: their update can remove other vulnerable copies, and can make a package fixable that was skipped before.

## One branch per lockfile

`--group lockfile` puts every update that holds up into one commit on one branch, `blackfortress/fix-lock-<lockfile>-<hashes>`. The report has one group per lockfile, and in `members` one entry per package with its own status and reasons. Use it when more than a few packages need an update: it is faster, there is one thing to review, and the updates are checked together instead of conflicting with each other.

- All updates are first tried together, because a package manager needs about as long for ten packages as for one. When that does not pass, the packages the failure names are taken out, or the list is cut in half, down to single packages. A package that fails alone is dropped and listed with the reason; nothing of it stays in the tree.
- Packages whose affected copies bring in other affected packages go first. When a declared package brings in one that cannot be updated on its own (its fix needs a breaking release, say), the newest release of the declared package on the same release line gets one try, and is kept only when it clears something more. This can be a large step within the line; the summary and the pull request point such steps out.
- What was left over is tried once more after the others are in.
- Every step gets the checks of step 4 above, against the step before and against the base commit, and a dependency scan. The finished tree then gets one full `verifyFix` against the original pinned baseline.
- `verify.commands` run once, at the end. When they fail, the whole group is `rejected` and there is no branch. `bf fix` does not search for the package at fault; run without `--group` for that.
- A package that moved because of another package's update is `fixed` with a note. One that left the lockfile is `no-longer-reported`.
- `--max` counts packages over all lockfiles. What it leaves out is in `notAttempted` of the group and under "Still open" in the pull request. The branch name depends on the lockfile, the base commit, the selected advisories and `--allow-major`.

The group is `fixed` when its branch is verified, even if some members are not. The exit code is `0` only when every member is fixed or no longer reported.

## Known malware

A package with a `MAL-` advisory is never updated and never reported as `fixed`, not even when another update takes it out of the lockfile. The whole package is `skipped` with the reason code `malicious` and an instruction to remove it and rotate the credentials its install could reach. While such a package is in the lockfile, `--run-commands` installs nothing and runs nothing.

## Results

| Status | Meaning |
|---|---|
| `fixed` | Verified by re-scan: the lockfile has the package in a version that is not reported. `testsRun` says whether tests ran as well; by default they did not. |
| `no-longer-reported` | Verified by re-scan as well, but the package left the lockfile, and nothing says what does its work now. |
| `proposed-unverified` | The branch exists, but verification was incomplete (for example a scanner could not run fully). |
| `skipped` | Not attempted, or not possible without a decision by a person. The reason is given. |
| `rejected` | Attempted and thrown away. No branch. The reason is given. |

Some reasons also come as a `reasonCode`:

| `reasonCode` | Meaning |
|---|---|
| `stale-base` | A branch or pull request for this fix starts from another base commit, or it was merged and the checkout does not contain the merge. |
| `branch-taken` | A branch with this name holds something else. |
| `pr-modified` | The open pull request for this lockfile holds commits `bf fix` did not push. |
| `pr-open` | The open pull request for this lockfile was made with other options and covers other packages. |
| `declined` | A person closed the pull request for this fix without merging it. |
| `malicious` | Known malware: a person has to remove it. |

Exit codes: `0` everything selected is fixed or no longer reported, `1` something is not (including packages left out by `--max`, or an incomplete dependency scan), `2` invalid input or an error. `--dry-run` exits `0` when it can plan, whatever the plan contains.

## How a version is changed

Versions on different release lines (1.x and 2.x; 0.2.x and 0.3.x) are handled separately, each moved to the smallest fixed version on its own line. When one advisory has no fix on that line, the others are still fixed there and that one is reported as skipped. `--allow-major` permits crossing a line.

The version you get can be higher than that smallest one. pnpm fixes hold it by way of temporary overrides that are removed again before the commit. npm picks the newest release the raised range allows, on the same release line even when an open range (`>=1.0.0`, `*`) allows more. And when the smallest fixed version is rejected only because it brings in another vulnerable package, `bf fix` tries once more with the newest release on the same line and says so in the notes. In the same way, when pinning the smallest version would pull an unaffected higher copy down, the version of that copy is used.

1. **Declared dependencies.** Every manifest the lockfile covers that declares the package gets its range raised, in the style it has (`^1.2.0` to `^1.4.1`, `1.2.0` to `1.4.1`). pnpm `catalog:` entries are raised in `pnpm-workspace.yaml`; `npm:` aliases are followed. Compound ranges, git, file and URL dependencies are skipped with a reason, not guessed.
2. **Existing overrides** that hold the package at an affected version are raised.
3. **Transitive copies** move within the ranges their parents allow. Only the lockfile changes.
4. **Overrides**, when a parent forbids the fixed version, scoped to the affected release line.
   - npm: `overrides`, for example `"qs@6": "~6.14.1"`. The key covers the whole line on purpose: npm 10 matches it against installed versions too, and with a narrower key it adds and drops the override on alternate installs.
   - pnpm: `pnpm.overrides` in `package.json` or `overrides` in `pnpm-workspace.yaml`, whichever the project and its pnpm version read, for example `"qs@>=6.0.0 <6.14.1": "~6.14.1"`. When the project already has a higher unaffected copy on that line, the value is a `^` range, so the override does not pull that copy down.

An override outlives its reason. The report and pull request say when one was added; remove it once the parent allows the fixed version. A fix can also add or remove other packages; both lists are in the report.

## Supported lockfiles

| | Supported | Not supported |
|---|---|---|
| npm | `package-lock.json` or `npm-shrinkwrap.json` version 2 and 3, workspaces | version 1, `package-lock.json` and `npm-shrinkwrap.json` side by side, a `yarn.lock` beside it (npm rewrites that) |
| pnpm | version 9 with pnpm 9 to 11, version 6 with pnpm 8, workspaces, catalogs | lockfiles made with a pnpmfile, one lockfile per workspace package |

A manifest that has to change and is also covered by a lockfile outside the group (a second package manager, a lockfile further up) is skipped: that lockfile would no longer match.

yarn, bun and other ecosystems are reported as skipped; `bf fix-plan` prints commands for them.

The npm and pnpm on your `PATH` are used. When `packageManager` pins another pnpm version and your own pnpm has already downloaded it, that copy is used, so the lockfile keeps the pinned version's format. A pinned version that is not there is reported and never downloaded. Point `BF_NPM_PATH` or `BF_PNPM_PATH` at an executable (absolute path) to use another version.

## Tests

By default nothing in the repository runs, so `fixed` says the advisories are gone, not that the software still works.

`--run-commands` installs the dependencies in the work tree (from the frozen lockfile, lifecycle scripts still off) and runs the policy's `verify.commands`. **This runs code from the repository and its dependencies with your permissions.** Use it only on repositories you would run `npm test` in. Packages that need their install scripts to work (native modules, downloaded binaries) can fail there; add a rebuild step to `verify.commands` if you need one.

## Pull requests

`--open-pr` pushes the branch and opens a **draft** pull request on GitHub. It needs the `gh` command (signed in) or `GITHUB_TOKEN`. Options: `--remote` (default `origin`), `--base-branch` (default: the repository's default branch), `--repo OWNER/NAME`.

- It never pushes to the default branch, never forces, never deletes a branch, and never merges or approves anything. The only pull request it closes is its own, as described below.
- A second run builds the fix again and reuses the open pull request. A remote branch with a different commit is left alone.
- A pull request that a person closed without merging it is final: the same fix is not offered again. This is checked before anything is built and again before the push. After a merge, a checkout that does not contain it is told to update. When it was merged and the change was reverted later, the fix is offered again (delete the old branch first in per-package mode).
- Only pull requests from the repository itself count, not those from forks, and only those of the account the token belongs to when GitHub tells which one that is.
- The body says at the top when no tests were run, and with `--group lockfile` lists large version jumps and what is still open. An advisory counts as cleared only when no selected package of the lockfile still has it.

With `--group lockfile` there is one open pull request per lockfile. When the base branch has moved on, the next run opens a new one and then closes the old one with a comment. It does so only while the old branch and pull request hold exactly the commit `bf fix` pushed, the new base contains the old one, and both have the same author. If someone added a commit, the old pull request is left alone and no second one is opened. If the checkout is older than the open pull request, nothing is replaced either. A run with other options replaces it only when it selects the same advisories; otherwise it stops with `pr-open`.

When GitHub or the remote does not answer for one group, that group is `skipped` with the error in `pullRequest.error`, and the others go on.

- The base commit must already be on the base branch, so nothing unpublished goes along.
- It refuses to push when the repository's own git configuration sets credential helpers, URL rewrites, proxies or ssh commands.
- `BF_GITHUB_API_URL` selects another API endpoint (https); it needs `GITHUB_TOKEN`.

## Safety

The repository being fixed is treated as hostile.

- git runs with hooks, fsmonitor, filters, signing programs, editors and external diff turned off. As a consequence Git LFS files stay pointers in the work tree, and commits are not signed.
- npm and pnpm run with lifecycle scripts off, the pnpmfile ignored, and only to resolve the lockfile. They get an allowlisted environment: tokens in environment variables do not reach them. To pass one a private registry needs, name it in `BF_FIX_ENV_PASS` (comma separated). The repository's `.npmrc` can then read it and send it to a registry it names, so pass only what that repository may have. A setting that would expand any other variable of that environment, such as `HTTPS_PROXY`, stops the fix. Registry credentials in your own `~/.npmrc` work as usual.
- Projects are skipped when their `.npmrc`, `pnpm-workspace.yaml` or `pnpm` field sets anything that is not on a list of settings known to be harmless (`src/fix/settings.ts`), or writes it in an unusual way. That leaves out what runs a program, redirects traffic or writes elsewhere (`git`, `node-options`, `cafile`, proxies, `strict-ssl=false`, `configDependencies`, `logs-dir`), and also settings that are merely unknown. The reason names the setting.
- Projects are skipped when a lockfile, manifest or other package manager file in them is a symlink or hard link, or when `node_modules` is committed: the package manager would write through it.
- git started by npm or pnpm for a git dependency does not see the repository's configuration. Replaced objects and grafts in the repository are ignored.
- The registry named in the repository's `.npmrc` is contacted, as it would be by an install.
- Tools are never taken from inside the repository, have time limits, and are stopped together with their child processes.

What it cannot see: whether the new version is itself malicious or behaves differently. It checks known advisories, not changelogs or package contents.

## MCP

`prepare_fix` does the same (`group: "lockfile"` included), local only: no push, no pull request, no repository code. The git repository must be inside an allowed root.
