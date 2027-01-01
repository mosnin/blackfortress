# Comparing BlackFortress with other scanners

`npm run bench` runs BlackFortress, osv-scanner and gitleaks on the same directories and prints where they disagree.

```sh
npm run build
npm run bench -- /path/to/repo /path/to/another
npm run bench -- --json /path/to/repo > bench.json
```

osv-scanner and gitleaks are used when they are on `PATH`; a missing one is named as left out. Exit codes: `0` compared, `1` a tool failed on a directory, `2` bad usage. The script reports differences and does not judge them.

## Method

**Dependencies.** Both tools read the same files and ask the same database, OSV.dev, so this measures lockfile parsing, version matching and grouping, not advisory quality.

- One entry is (manifest, package, installed version, advisory).
- Advisories match when their id or any alias is the same, so a GHSA id on one side and a CVE or PYSEC id on the other are one advisory.
- *Missed* is what only osv-scanner reports, *extra* what only BlackFortress reports. Lockfiles BlackFortress does not read are counted apart.
- BlackFortress can have the higher total with nothing extra: osv-scanner merges some advisories into one group that BlackFortress lists separately.

**Secrets.** gitleaks scans the files on disk, without git history. A match is the same file and line. Both tools use their default rules, and configuration found in the scanned directory is ignored. gitleaks runs with full redaction, and only rule names, files and line numbers are read and printed, never a value.

## Results on public repositories

Run on 2026-12-21 with BlackFortress 0.1.0, osv-scanner 2.3.0 and gitleaks 8.30.0. Advisories are published daily, so the totals will differ when you repeat it.

| Repository | Commit | osv-scanner | BlackFortress | Missed | Extra |
|---|---|---|---|---|---|
| OWASP/NodeGoat, master | c5cb68a | 359 | 361 | 0 | 0 |
| BurntSushi/ripgrep 13.0.0 | af6b6c5 | 7 | 7 | 0 | 0 |
| python-poetry/poetry 1.8.0 | a3789fe | 152 | 152 | 0 | 0 |
| composer/composer 2.6.0 | ea4222f | 2 | 2 | 0 | 0 |
| facebook/docusaurus v2.4.0 | 898b85e | 1048 | 1052 | 0 | 0 |
| gin-gonic/gin v1.9.0 | ea03e10 | 162 | 53 | 109 | 0 |
| fastlane/fastlane 2.219.0 | ebd6daf | 70 | 70 | 0 | 0 |
| vitejs/vite v5.0.0 | 0c31258 | failed | not compared | | |

- **gin:** all 109 are advisories on the Go standard library. BlackFortress does not query those.
- **poetry:** BlackFortress reported partial coverage, because one of the 14 lockfiles could not be parsed.
- **vite:** osv-scanner exited with 127 while reading an API response, so there is nothing to compare with.

| Repository | gitleaks | BlackFortress | Found by both | gitleaks only | BlackFortress only |
|---|---|---|---|---|---|
| NodeGoat | 3 | 3 | 3 | 0 | 0 |
| ripgrep | 0 | 0 | 0 | 0 | 0 |
| poetry | 0 | 0 | 0 | 0 | 0 |
| composer | 1 | 1 | 1 | 0 | 0 |
| docusaurus | 15 | 15 | 15 | 0 | 0 |
| vite | 1 | 1 | 1 | 0 | 0 |
| gin | 2 | 1 | 1 | 1 | 0 |
| fastlane | 25 | 211 | 13 | 12 | 198 |

fastlane is where BlackFortress does worst. Of its 198 extra matches, 194 are low severity and most are in recorded API responses used as test fixtures; the 4 medium ones look like false positives. Of the 12 that only gitleaks reports, three are two PKCS#12 files and a base64-wrapped private key, which BlackFortress has no rule for; the other nine are matches of its generic rule in Ruby sources, a spec and two JSON fixtures. gitleaks also matched 41 lines in files BlackFortress does not scan; the table leaves those out.

## Recall on generated tokens

Public repositories contain few live credentials, so they say little about recall. `test/secrets/recall.test.ts` generates random tokens in the format of each provider, writes them in several source styles and in both production and test paths, and requires every one to be found at the rule's full severity. It runs with `npm test`. It covers every provider format BlackFortress has a rule for, and real RSA, Ed25519 and X25519 keys made during the test.

Three rules are not part of that claim, because they rate by context: database URLs, Authorization headers and generic assignments. The last two are low in test, example and documentation paths. They have tests of their own, with random values in common names and alphabets, of which at least 95 in 100 must be found. JSON Web Tokens are tested for being found, not in every style and path. Formats without a rule are not covered at all.

## Limits

- **Snyk was not compared.** Its command needs an account token, and there was none in the environment these results come from. Nothing here says how BlackFortress compares with Snyk.
- Agreement with osv-scanner means both read a lockfile the same way. An advisory missing from OSV.dev is missed by both.
- Secret matches were compared, not judged one by one. Neither count is a number of leaks.
- Code, configuration and license findings are not compared with any tool.
- Eight repositories are a small sample. They were chosen to cover different lockfile formats, not at random.
