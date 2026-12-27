# `bf fleet run`: watching many repositories

`bf fleet run --state OWNER/NAME` scans every repository on a list, stores the result in a private git repository, and posts what changed as one comment on an issue there. It only reports. It opens no pull requests, changes nothing in the scanned repositories and runs none of their code.

```
bf fleet run --state acme/security-state --dry-run   # scan and print, store and post nothing
bf fleet run --state acme/security-state
```

A second run over the same state says nothing.

## Owner setup

You need a machine that is on at the scheduled time, with Node 22 and git, and about ten minutes.

1. **Create a private repository for the state**, for example `acme/security-state`. It will list every open vulnerability, so give access only to people who may see all of them. `bf` refuses to run when it is public or internal. Do not protect its default branch against the token's pushes. Force pushes can and should be blocked.
2. **Create an issue in it**, for example "Security digest". Digests become comments on it. Subscribe to it, and everybody else who should hear about changes does the same.
3. **Add `fleet.json`** on the default branch, with the number of that issue:

   ```json
   {
     "schema": "blackfortress.fleet-config.v1",
     "issue": 1,
     "repos": [{ "repo": "acme/web" }, { "repo": "acme/api" }],
     "notWatched": ["acme/old-site"]
   }
   ```

4. **Create the tokens** (next section).
5. **Try it** with `--dry-run`, then run it once by hand.
6. **Schedule it** with cron or systemd (below).

### Tokens

Use fine-grained personal access tokens with an expiry date, limited to selected repositories. GitHub applies the permissions of such a token to all repositories selected for it. To keep write access away from your code, use two:

| Token | Repositories | Permissions |
|---|---|---|
| `BF_FLEET_TOKEN` | every watched repository | Contents: read. Metadata: read (always included). |
| `BF_FLEET_STATE_TOKEN` | the state repository only | Contents: read and write. Issues: read and write. Metadata: read. |

Nothing else is needed. With only `BF_FLEET_TOKEN` set, it is used for everything, and then it needs write access to contents and issues on every watched repository too.

"Not watched" lists what the first token can see, so it finds new repositories only when that token covers them. A token for "All repositories" of an owner finds them; one for selected repositories does not. A fine-grained token covers one owner.

**Notifications:** GitHub normally does not notify you about what you do yourself, and a comment made with your token counts as yours. Either create the state token from a second account that has access to the state repository, or switch on emails for your own updates in your GitHub notification settings. Check that the first digest really reaches you.

Each token can come from a file, which is better for unattended use: set `BF_FLEET_TOKEN_FILE` and `BF_FLEET_STATE_TOKEN_FILE` to the paths. The files must not be readable by every user. Without either form of `BF_FLEET_TOKEN`, `GITHUB_TOKEN` and then `GH_TOKEN` is used.

### cron

```sh
install -d -m 700 ~/.config/blackfortress
install -m 600 /dev/null ~/.config/blackfortress/read-token
install -m 600 /dev/null ~/.config/blackfortress/state-token
# put the tokens in with an editor, not with echo: the shell history would keep them
```

```crontab
PATH=/usr/local/bin:/usr/bin:/bin
BF_FLEET_TOKEN_FILE=/home/bf/.config/blackfortress/read-token
BF_FLEET_STATE_TOKEN_FILE=/home/bf/.config/blackfortress/state-token
17 4 * * * bf fleet run --state acme/security-state --quiet >/home/bf/fleet-last-run.json 2>>/home/bf/fleet.log
```

The JSON report names weaknesses. Keep it where only you can read it: `chmod 700` on the home directory, or `>/dev/null`.

### systemd

`/etc/systemd/system/bf-fleet.service`:

```ini
[Unit]
Description=BlackFortress fleet run
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
DynamicUser=yes
CacheDirectory=bf-fleet
CacheDirectoryMode=0700
Environment=HOME=/var/cache/bf-fleet BF_CACHE_DIR=/var/cache/bf-fleet/advisories
LoadCredential=read-token:/etc/bf-fleet/read-token
LoadCredential=state-token:/etc/bf-fleet/state-token
Environment=BF_FLEET_TOKEN_FILE=%d/read-token BF_FLEET_STATE_TOKEN_FILE=%d/state-token
ExecStart=/usr/local/bin/bf fleet run --state acme/security-state
StandardOutput=null
TimeoutStartSec=3h
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
```

`/etc/systemd/system/bf-fleet.timer`:

```ini
[Unit]
Description=Daily BlackFortress fleet run

[Timer]
OnCalendar=*-*-* 04:17:00
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
```

Create the two token files as root with mode 600, then `systemctl enable --now bf-fleet.timer`. `Persistent=true` makes up for a run the machine slept through. Read the outcome with `journalctl -u bf-fleet`. `%d` needs systemd 250 or later.

**If the machine stops, nobody is told.** A digest that does not come looks the same as a quiet day. The state repository gets a commit from every run, and `RISKS.md` shows when it was written: look at it now and then, or watch the exit code.

## What you get

**The digest** is posted only when there is something in it:

- findings that are new, regressed (fixed or no longer reported earlier, and back) or raised in severity, and findings whose suppression ended, at or above `alertAt`
- one line for each repository scanned for the first time, instead of one per old finding. The same goes for a scanner that finishes in a repository for the first time, for example after an advisory outage during the first run.
- a scanner that left something out, or a repository that could not be scanned (also because its ledger is damaged), on the second run in a row and then not again until it recovers. A repository's policy that switches a scanner off counts as leaving something out.
- repositories the token can see that `fleet.json` does not name, once each

A digest that is posted for any of these also lists what this run found fixed, what it does not report any more, and every repository that was not scanned in it. Neither is posted alone; the JSON report counts them (`fixed`, `noLongerReported`) and `RISKS.md` lists the finding no longer. Order is the same as everywhere in BlackFortress: known malware, exploited, severity, runtime before dev-only.

Each alert is told only once, so a digest leaves none out without saying so. It names up to about 100 findings, of which a single noisy repository cannot take the place of the others, and counts the rest per repository and severity. What does not fit one comment goes into a second one.

**`RISKS.md`** in the state repository is rewritten by each run. It has every watched repository with its last successful scan, open findings, suppression count, scanners with gaps and policy exclusions, then the open findings (the first 500 in order), then the repositories nobody watches.

**Standard output** is a JSON report. A summary goes to stderr.

| Exit | Meaning |
|---|---|
| 0 | Every repository was scanned and every digest is posted. Findings do not change the exit code. |
| 1 | A repository was not scanned, a digest is stored but not known to be posted, or another run stored its result first. |
| 2 | Nothing was done or finished: bad configuration, no token, the state repository is not private, a failed push, an interrupt. |

## When something counts as fixed

Only when the lockfile was read and has the package in a version that is not reported, from an address that belongs to it. Other findings that a scan does not see any more are "no longer reported", which is no proof of a repair: the scanners match lines, and a formatter or a comment can end a report while the code stays. The ledger closes both (`state` is `fixed`, and `unproven` is set for the second), and either one is a regression when it comes back.

Both need a scanner that ran in full and a file that was examined in full, or is gone. Otherwise the finding is `unconfirmed`: it stays in the open list, and it is not news when it is seen again. That is so when

- a policy exclude, the size limit or a failed scanner hides the place
- the lockfile is there but could not be read, even when an ignore accepts that or the file is test input
- a line of the file is too long for the rules (1000 characters for code, 500 for the generic secret rules) and could hold a finding, unless the same long lines were there when the finding was last seen

It is so too when the entry of a package downloads something else than it states.

The ledger keeps no code, so unlike `bf routine` and `bf verify` a fleet run cannot notice that the reported line still stands.

A deleted lockfile ends its findings when nothing is left there to install. While the manifest beside it still declares dependencies, they stay `unconfirmed`.

Suppressed findings are not announced. They are counted per repository, so a growing number is visible.

A finding that is already open and only later gets on the list of exploited vulnerabilities is not announced either. It moves to the top of `RISKS.md` and is marked there.

A lower `alertAt` does not announce what was already known.

## fleet.json

Unknown keys are errors, so a typo cannot switch something off.

| Key | |
|---|---|
| `schema` | `"blackfortress.fleet-config.v1"` |
| `issue` | Number of the digest issue in the state repository. |
| `repos` | 1 to 500 entries `{ "repo": "OWNER/NAME" }`. The default branch is scanned. |
| `alertAt` | `critical`, `high` (default), `medium` or `low`. Also the severity from which a scan's verdict is `fail`; the repositories' own `failOn` is not used here. |
| `notWatched` | Repositories left out on purpose. |

Other settings come from the environment: `BF_CACHE_DIR`, and for GitHub Enterprise Server `BF_GITHUB_URL` (`https://github.example.com`) and `BF_GITHUB_API_URL` (`https://github.example.com/api/v3`). Both must use https. `--offline` skips the advisory services, not GitHub; dependency coverage is then partial without a full cache.

## The state repository

| File | |
|---|---|
| `fleet.json` | Yours. `bf` only reads it. |
| `repos/<owner>/<name>.json` | The ledger of one repository, `blackfortress.fleet-repo.v1`: last scan, failures, gaps, and each finding with its state, severity, place, `firstSeen` and the severity last announced. No snippets, secrets, descriptions, assignees, due dates or work status. |
| `RISKS.md` | For people. |
| `digest.json` | Digests not known to be posted, which unlisted repositories were named, and how many runs in a row could not read a damaged ledger. |

Take a repository off the list and its ledger stays; put it back and the comparison goes on from there. Delete the ledger to start over. A damaged ledger, which includes one with a missing or wrong field, is reported and left alone, never replaced; the other repositories are scanned as usual. Restore it from the git history. A `.gitignore` in the state repository has no effect on what `bf` stores.

**Two runs at once:** state and digest are pushed in one commit, as a fast-forward. When two runs started from the same state, one push is refused, and that run stops without posting. Editing `fleet.json` during a run has the same effect: that run is lost, and the next one reports what it would have. The same commit claims the digest for the run that posts it. Another run that finds it claimed less than 15 minutes ago leaves it alone and exits with 1.

**A crash:** the digest is stored before it is posted. The next run that starts at least 15 minutes later posts what is still stored, unless its run id is already in one of the issue's comments. It reads all of them.

## Security

- The state repository is checked to be private before anything is cloned, and again right before the push.
- Each repository is cloned fresh, shallow and without submodules, scanned in a separate process, and deleted. git runs without the repository's hooks, filters or attributes, follows no redirects, and speaks only https.
- The scan process gets no token, a time limit of 20 minutes, and no commands from the repository. One that hangs or crashes costs that repository its scan, not the others.
- Tokens are never in arguments, URLs, configuration files, state or messages. git receives its token through its environment, which the same user and root can read while it runs.
- Repository and advisory text goes into code spans, without invisible characters, shortened and with recognised secrets masked. An agent that reads digests should treat that text as data.
- A run killed with `SIGKILL` cannot delete its clones. They are in `bf-fleet-*` under the temporary directory, readable only by that user. `PrivateTmp` in the unit above takes care of them.

Not covered: branches other than the default one, git history, submodules and Git LFS content.
