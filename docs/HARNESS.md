# The BlackFortress meta-harness

The harness turns scan results into work an agent can do safely, and refuses to call that work done until a re-scan has checked it. It lives in `src/harness/` and is reached through the `bf` command and the MCP tools. Its library entry point is `src/harness/index.ts`.

## The loop

1. `bf scan . --format json --output .blackfortress/baseline.json` saves a sealed baseline. Its `resultSha256` is the pin. Keep it somewhere the agent cannot edit (the pull request description, a CI log, a chat with a person).
2. `bf fix-plan --from .blackfortress/baseline.json` prints plans.
3. The agent applies one plan on a branch.
4. `bf verify --baseline .blackfortress/baseline.json --pin <resultSha256> --run-commands` re-scans and decides.
5. The agent hands off the evidence path and hash.

## Fix plans (`planFixes(result, root)`)

Only active findings are planned; suppressed ones are skipped. Plans are in the order of `priority.ts`: known malware, known exploited, severity, runtime before development-only dependencies. Within that, removals come first, then rotations, upgrades, edits, license and policy items.

| Kind | Grouping | Contents | Automatable |
|---|---|---|---|
| `upgrade` | One per (manifest, ecosystem, package). Every advisory on that package in that manifest is folded in. | Target: the highest `fix.targetVersion` across the grouped advisories (compared with the ecosystem's version rules), so one upgrade clears all of them. When versions on several release lines are installed, each has its own target in `package.versions`. Package manager commands, the working directory, and the files expected to change: the lockfile plus its sibling manifest when it exists (package.json, pyproject.toml, Cargo.toml, go.mod, Gemfile, composer.json, Pipfile). | Yes when every advisory has a fixed version and a command is known. |
| `remove` | One per (manifest, ecosystem, package) with a known-malware (`MAL-`) advisory. | Remove the package or what brings it in, find where it was installed, rebuild those machines, rotate credentials. No target version and no commands: another version is not a remedy. | Never. `requiresHuman` is true. |
| `rotate-secret` | One per secret finding. | Rotate at the provider (a person), remove from code, load from the environment or a secret manager, document the variable name, purge history with a rewrite tool, check access logs. | Never. `requiresHuman` is true. |
| `edit` | One per code or configuration finding. | The rule's remediation, the location, and a reminder that ignores and `bf-ignore` comments are not fixes. | As the rule says (`fix.automatable`). |
| `replace-license` | One per license finding. | Replace the dependency, or have a person change the license policy. | Never. |
| `policy` | One per expired or over-long ignore. | Fix the covered findings or have a person renew the ignore. | Never. |

Plans never contain snippets, so a secret cannot leak through a plan.

For npm and pnpm dependencies, `bf fix` does the whole loop on its own, per package or per lockfile: see [FIX.md](FIX.md).

## Fix verification (`verifyFix(opts)`)

Inputs: `root`, `baseline` (path), optional `baselineSha256` (the pin), `targets` (fingerprints; default every active baseline finding at or above `failOn`), `failOn` (the strictest of this option, the working-tree policy, the policy committed at `baseRef` and the baseline; no single editable input can lower the bar), `runCommands`, `commandTimeoutMs` (default 10 minutes per command), `baseRef` (default `HEAD`; `--base-ref` on the command line, `baseRef` in MCP), `evidenceRoot` (where the evidence is written, default `root`), `beforeCommands` (a setup step that runs after the security checks pass and before the verify commands; an error rejects). `bf fix` uses the last two to verify a temporary work tree.

Checks, in order. Any **rejection** makes the verdict `rejected`; otherwise any **hold** makes it `hold`; otherwise `verified`.

| Check | Outcome |
|---|---|
| The baseline's `resultSha256` matches its content. | Reject: the baseline was edited. |
| The baseline matches the pin, when one is given. | Reject: a swapped baseline. Without a pin: hold when the baseline file is inside the scanned tree (anyone who can edit the tree can rewrite and re-seal it); a note otherwise. The MCP `verify_fix` tool pins to the result of the last `scan_repository` call in the same server session. |
| Each target is absent from the re-scan. | Reject when still present. |
| A target was a known malicious package and is gone. | Note: machines that installed it are still exposed. |
| A target is present but suppressed (policy ignore or inline `bf-ignore`). | Reject: "suppressed instead of fixed". |
| A target is absent, but its file still exists and is no longer scanned (new exclude, new `.gitignore` entry, padded past the size limit). | Reject: "hidden instead of fixed". |
| A target is absent, but the scanner that finds it did not run fully. | Hold: unconfirmed. Only a note when all that is missing are dependency files that were unread in the baseline too, did not change since, and are not the file of the target. |
| A target is absent and its scanner ran, but did not take all of its file in (`coverage.incompleteFiles`), and the baseline did not leave out the same part. | Hold: unconfirmed. |
| A code, configuration or secret target is absent, but the reported line still stands in its file or in one that changed since the baseline, or a file that changed is too large or no text and could have it. | Hold: unconfirmed. |
| A dependency or license target is absent, but the version it was reported for is still installed, or the entry of the package downloads something else than it states. | Hold: unconfirmed. |
| Any other target that is absent. | Passes, as `fixed` where that is shown and as `no-longer-reported` with a note where it is not. See below. |
| No new active finding at or above `failOn`. | Reject for each new one. |
| New active findings below `failOn`. | Note for each, up to 20. |
| A known finding covers vulnerable versions it did not cover before. | Reject when it is at or above `failOn` and more versions came than went; otherwise a note. |
| A scanner that ran in the baseline is disabled in the policy now. | Reject. |
| Coverage of any scanner is worse than in the baseline (ran > partial > skipped > failed). | Hold. |
| No protected test file was deleted, compared with `baseRef` (`git diff --diff-filter=D`). | Reject per deleted file. |
| `verify.commands` in the policy equal the ones committed at `baseRef`. | Reject: a person must commit policy changes first. |
| No scanner disable, no exclude glob and no ignore that accepts unread files (`BF-SCA-NOT-READ`, or a path alone) was added to the policy or renewed compared with `baseRef` (a new, untracked policy file counts). | Reject: a person must commit policy changes first. |
| A dependency target is absent because its lockfile is gone, and no manifest there declares dependencies that nothing pins. | Hold: "gone together with the lockfile". |
| With `runCommands`, each `verify.commands` entry exits 0. | Reject on a non-zero exit, hold on a timeout. |

### `fixed` and `no-longer-reported`

The scanners match lines and versions. That a report ended is evidence, not proof: a formatter, a comment or an apostrophe above a line can end it while the code stays. So each target has one of these outcomes, decided by `judgeGone()` in `harness/gone.ts` for `bf verify`, `bf fix`, `bf routine` and `bf fleet run` alike:

- `fixed`: the lockfile was read, has the package in a version that the same rule does not report, and installs that version from an address that belongs to it.
- `no-longer-reported`: the scanner looked and does not report it any more. This is what a repair of code, configuration or a secret gets, a package that left the lockfile or comes from an address that no advisory is compared with, a Composer package (`composer.lock` names a commit, not a version), a license, and a finding only an external scanner made. It passes, and a note says why it is no proof. Whoever reports such a result should use the same words.
- `unconfirmed`: it says nothing, and the verdict is `hold`.

A reported line still stands when its words and signs are found in the same order. White space, quotes, commas, semicolons, parentheses and backslashes are left out, because formatters move them, and a comment sign in front or a comment behind changes nothing. A further word in front changes nothing either, because the line can stand behind another statement: `if (!/'/.test(m)) el.innerHTML = m;` has `el.innerHTML = m;` as it was, and the apostrophe is what ended the report. A further word behind does: `yaml.load(f, Loader=yaml.SafeLoader)` is a repair of `yaml.load(f)`. That is so on the next line too while a bracket of the call is open. So does another sign, because a query with a placeholder has the same words as the one that was glued together. For code, the part the rule matched is looked for on its own as well, from `location.startColumn` to the end of the call or statement, so a text that was edited beside it does not count as a repair of it. When it takes further lines to report something, all of them have to stand: `location.restsOn` has them, such as the ports beside an open address range, or the import that says which `rand` is meant. When the same line stands elsewhere too, it counts only when none of them went away.

The files that changed are those since the commit the baseline was scanned at (`inputs.gitHead`), or since `baseRef` when the baseline does not name one or the repository does not have it. So a repair that is already committed is looked at as well. Files that bf writes itself below `.blackfortress/` are left out, and other files there are not. A changed file over 2 MiB, or one that is no text, holds only when it has every word of the line. Without a git repository, or before its first commit, there is nothing to compare with: only the file of the finding is looked at, a line that moved to another file is not seen, and a note in the result says so.

The earlier line is read from that commit, when a scan of the file there gives the same finding, and otherwise from the snippet in the baseline. A masked secret is then known by its first characters only, and of a call over several lines only the first. Findings whose line only names the place (`location.anchor`: a Dockerfile without `USER`, a container without limits) are repaired beside it and are not looked for. For a call over several lines, the lines up to the one the rule needs count as the reported line (`location.endLine`).

A repair that leaves the reported line as it is, by a check above it or in front of it for example, holds. A person has to look at it.

Protected files: `test/**`, `tests/**`, `__tests__/**`, `spec/**`, `*.test.*`, `*.spec.*`, `*_test.go`, `test_*.py`, `*_test.py`, `*Test.java`, plus `verify.protect` from the current policy and from the policy at `baseRef`. Each glob is matched against the path and every trailing part of it, so `test/**` also covers `packages/api/test/x.js`.

### Why `sh -c` is acceptable here

`verify.commands` are read only from `.blackfortress.json`. That file is written by the repository owner and has the same trust level as a `package.json` script or a Makefile. Commands are never taken from findings, advisories, external tool output, MCP arguments or command-line flags. The verify run also refuses to run commands that differ from the committed policy. Commands run in the repository root with the caller's environment, a timeout, and a 32 MiB output cap. Only the exit code, duration, output hashes and a redacted 40-line tail are recorded.

### Evidence

Each run writes `.blackfortress/evidence/<n>.json`, `<n>.md` and `<n>.scan.json`, whatever the verdict. `<n>.json` is canonical JSON (keys sorted, no whitespace) with a `sha256` field: the sha256 of the canonical JSON of the document with that field set to `""`. It records the baseline and after `resultSha256`, `inputSha256`, git HEAD (or null), every target's outcome, new findings, deleted protected files, command records, the verdict and the reasons. `documentHashValid()` re-checks a file.

### What verification cannot see

- Untracked test files deleted during the fix (git does not know them).
- Behaviour the verify commands do not exercise.
- Whether a secret was rotated at the provider. That needs a person.
- Protected files, commands and the policy changed in a commit that is already part of `baseRef`. Pass the commit the baseline was taken at as `--base-ref` when the agent commits as it goes.
- Code that moved into a file git ignores, or into a submodule. It is not in the change that git shows. Without a git repository, code that moved to any other file.
- Whether the new code is right. A line that was rewritten into another risky form, which no rule knows, counts as changed.

## Routine runs (`runRoutine(opts)`)

See [ROUTINES.md](ROUTINES.md).

## Agent installation (`installAgent(opts)`)

| Agent | Files |
|---|---|
| claude | `.mcp.json` (merge `mcpServers.blackfortress`), `.claude/skills/blackfortress/SKILL.md` (copy) |
| cursor | `.cursor/mcp.json` (merge) |
| codex, generic | `AGENTS.md`: the skill text between `<!-- blackfortress:start -->` and `<!-- blackfortress:end -->`. Existing text outside the markers is kept; the section is replaced in place on later runs. |
| `hooks: true` | `.claude/settings.json`: appends `{ "matcher": "Write|Edit|MultiEdit|NotebookEdit", "hooks": [{ "type": "command", "command": "node <install dir>/dist/cli.js hook || exit 2" }] }` to `hooks.PreToolUse`. An entry that already runs `bf hook` (or `blackfortress hook`, or `cli.js hook`) is not duplicated: its matcher is widened to the current one, and a command an earlier install wrote is replaced with the current one (a hand-written command is kept). Other hooks and settings are kept. |

The MCP server command is `node <install dir>/dist/cli.js mcp` (modes `auto` and `local`, from a checkout or from `node_modules` alike), or `npx -y blackfortress@<exact version> mcp` with `mode: "npx"`. The hook command follows the same choice and ends in `|| exit 2`: Claude Code treats exit codes other than 0 and 2 as non-blocking, so without it a hook that cannot start (missing package, registry error) would let the write through. BlackFortress is not on the npm registry yet, so `npx` mode only works after a release is published. Invalid JSON in a file to merge stops the install with an error and the file is left untouched. The result lists the files that changed; a second run returns an empty list.

Codex reads MCP servers from its own user configuration, which BlackFortress does not edit. Add the server there by hand if you want MCP rather than the `bf` command.

## Risk acceptance (`addIgnore(root, rule)`)

Appends one ignore to `.blackfortress.json`. The rule needs a fingerprint, rule id or path (a match-everything path also needs a rule id or fingerprint), a reason of at least 10 characters, and an expiry date from today up to 365 days ahead. Duplicates are refused. Other keys in the file are kept. A malformed policy file is never rewritten. Agents should only call this with a reason and expiry a person gave them.

## Pre-write hook (`hookCheck(stdinJson)`)

Input: the Claude Code PreToolUse event (`tool_name`, `tool_input`).

- `Write`: scans `content`. `Edit`: scans `new_string`. `MultiEdit`: scans each `edits[].new_string`. The file path is used for the rules' path heuristics.
- Deny: a high or critical secret that is not inline-suppressed and has confidence of at least 0.5.
- Ask: a medium match, or a high or critical one that is suppressed or low-confidence. Provider tokens in test, example and documentation paths have low confidence, so they ask.
- Ask as well: a match that a scan rates low only because of its path, such as a random `client_secret` in a test.
- Allow: nothing found, any other tool, or a match that is low for another reason. That is a database URL with a local host or a made-up password; the reason is not shown.
- The reason names the rule, the severity, the line and which part of the input; it never contains the value.
- Fail closed: malformed JSON, a missing `tool_name`, or a write tool with missing or mistyped fields is denied. Malformed input that names another tool is allowed.
- `toClaudeHookOutput()` maps `deny` and `ask` to `hookSpecificOutput.permissionDecision`. `allow` maps to `{}`, so the person's own permission prompts still apply.
