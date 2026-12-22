# Example policy

[`blackfortress.json`](blackfortress.json) is a sample `.blackfortress.json`. JSON has no comments, so each key is explained here. Copy the file to your repository root as `.blackfortress.json` and trim it.

| Key | In the example | Notes |
|---|---|---|
| `failOn` | `"high"` | Findings at this severity or above fail the scan. One of critical, high, medium, low, info. |
| `exclude` | fixtures and doc examples | Globs relative to the root. `**` crosses directories, `*` stays inside one, `?` is one character. Excluded files are never read. Do not exclude real code to make a finding go away: `bf verify` rejects a fix that hides its target. |
| `ignores[0]` | an advisory in one lockfile | Matches by `ruleId` (an advisory id also matches its aliases in `references`) and `path`. Needs a reason that says why the risk is acceptable, and an expiry. |
| `ignores[1]` | one exact finding | Matches by `fingerprint` (from `bf scan` output or `bf explain`). The narrowest kind of ignore. |
| `ignores[].expires` | within a year | After this date the ignore stops applying and a policy finding reminds you. More than 365 days ahead is flagged; `bf ignore` refuses it. |
| `ignores[].owner` | a team | Who renews or removes it. Optional but recommended. |
| `licenses.deny` | network copyleft and source-available licenses | SPDX ids. A dependency whose every licensing option includes a denied id is reported high. |
| `licenses.allow` | common permissive licenses | Optional. When set, a known license outside the list is reported, and an unknown license is reported low. |
| `scanners.disable` | none | Any of sca, secrets, sast, config, license. Disabled scanners show as skipped in coverage. |
| `verify.commands` | install and test | Run by `bf verify --run-commands` after the security checks pass, through `sh -c`, in the repository root, with a 10 minute timeout each. Only this file can set them. |
| `verify.protect` | end-to-end tests and golden files | Extra test globs a fix must not delete, on top of the built-in test patterns. |

Add ignores with the command rather than by hand; it validates the rule and the expiry window:

```sh
bf ignore GHSA-aaaa-bbbb-cccc --reason "Only used by the release script" --expires 2027-06-30 --owner platform-team
```
