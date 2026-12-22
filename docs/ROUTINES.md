# Routine runs

A routine run is a scheduled scan that remembers the previous one. It answers: what is new since last time, what got fixed, what came back, and which packages we did not touch now have a newly published advisory.

```sh
bf routine .            # live advisory data
bf routine . --offline  # cache only; dependency coverage is partial without a full cache
```

This is for one repository, with the history inside it. To watch many repositories from one machine, with one digest and one list of open risks, use `bf fleet run`: see [FLEET.md](FLEET.md).

## What a run does

1. Records `startedAt` and git HEAD (or null when there is no repository).
2. Runs a normal scan.
3. Records `finishedAt`.
4. Loads the newest valid entry in `.blackfortress/history/`. An entry that fails its self-hash check, or is not a `blackfortress.routine.v1` document, is skipped with a note. It is never trusted.
5. Compares by fingerprint:
   - **added**: not in the previous scan and not previously recorded as fixed.
   - **regressed**: recorded as fixed by an earlier run, and back now.
   - **fixed**: gone, and the scanner that finds that kind of finding ran fully this time.
   - **unconfirmed**: gone, but its scanner was partial, failed or skipped, or did not take all of the file in (a lockfile left unread although an ignore accepts that, or a line too long for the rules). Such a scan never resolves a finding. When no lockfile is left at all, dependency findings whose lockfile was deleted are fixed. It stays open and is reported again on each run until a full one finds it (then it counts as known, not new) or does not (then it is fixed).
   - **newly published advisories**: added dependency findings on a package whose manifest, name and version were already present in the previous scan. The code did not change; the advisory database did.
   - **version changes**: known findings that cover other installed versions than before. The fingerprint is the same, so they are not "added".
6. Writes `.blackfortress/history/<timestamp>-<resultSha8>.json` and `.blackfortress/routine.md`.
7. Suggests exit code 0 for `pass`, 1 otherwise. `bf routine` uses it.

The scan stored in the entry has `Finding.status` set (`new`, `existing`, `regressed`), and its `resultSha256` is recomputed after the status is set.

## Honesty rules

- An entry is written only after a scan really ran. If the scan throws (bad policy, bad path), nothing is written.
- Start and finish times come from the clock at the moment they happen. They are never back-filled, and no run is inferred from a missing one.
- git HEAD is read with `git rev-parse`; when it is not available the entry says null.
- `hold` in `routine.md` says plainly that coverage was incomplete.

## Entry format

```
{
  "schema": "blackfortress.routine.v1",
  "startedAt": "...", "finishedAt": "...",
  "git": { "head": "<sha or null>" },
  "previous": "<previous entry file name or null>",
  "diff": { "added": [...], "fixed": [...], "regressed": [...], "unconfirmed": [...], "newAdvisories": [...], "versionChanges": [...], "unchanged": 12 },
  "fixedHistory": ["bf1:..."],
  "scan": { ...blackfortress.scan.v1 },
  "sha256": "<self hash>"
}
```

Each diff item is `{ fingerprint, ruleId, kind, severity, path?, package?, exploited? }`, in the order of [ARCHITECTURE.md](ARCHITECTURE.md#order-of-findings). The file is canonical JSON; `sha256` is the sha256 of the canonical JSON with `sha256` set to `""`.

An entry with unconfirmed findings also has `carried`: those findings in full, so the next run can compare with them. `carriedLeftOut` stands for what was left out of their files when they were last seen.

`fixedHistory` carries forward every fingerprint recorded as fixed and not seen since, so a reappearance months later is still a regression.

## In GitHub Actions

`.github/workflows/routine.yml` runs daily and on demand:

- Restores the previous history from the last successful run's `blackfortress-history` artifact with the `gh` CLI (needs `actions: read`).
- Runs the routine through `scripts/action-run.mjs` (live advisory data, cache in the runner's temp directory).
- Uploads SARIF to code scanning (category `blackfortress-routine`). Only this job has `security-events: write`.
- Uploads `.blackfortress/history/` and `routine.md` as the `blackfortress-history` artifact (kept 90 days).
- Writes the Markdown report and the routine counts to the job summary, and warns when the verdict is not `pass`.

Artifacts expire. For a history longer than the retention period, commit `.blackfortress/history/` to a separate branch or copy it to storage you control.

## With an agent

Agents that start work on a repository with a `routine.md` should read it first and begin with regressions, then newly published advisories, then new findings. The loop in `skills/blackfortress/SKILL.md` applies to each.
