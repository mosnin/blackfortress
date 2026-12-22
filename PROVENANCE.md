# Provenance

BlackFortress is a clean-room implementation. This file records where the code came from and the rules that keep it that way.

## History

The first pull request on this repository (PR #1) proposed a tree that was a fork of Comp AI (trycompai/comp, licensed AGPL-3.0), which in turn included code from Probo (MIT). That tree was not merged. None of its code, rules, schemas, text or tests is in this codebase, and nothing here was derived from it by translation or paraphrase.

## How this codebase was written

- From scratch, in TypeScript, by the BlackFortress authors.
- From public specifications and vendor documentation only: the OSV schema and API, SARIF 2.1.0, CycloneDX 1.6, SPDX license expressions and the SPDX license list identifiers, package URL (purl), CVSS v2, v3.1 and v4.0, the Model Context Protocol specification, the Claude Code hooks documentation, GitHub Actions documentation, and the file-format documentation of each package manager.
- Detection rules (secrets, code, configuration) were written from the authors' own knowledge of the token formats and weakness classes (CWE). No rule file from another scanner was read or copied, including rule registries and secret-pattern collections of other projects.
- Optional external tools (osv-scanner, gitleaks, opengrep) are run as separate programs when a user has installed them. Their code is not included, and their output is parsed from their documented JSON formats.

## Rules that keep it clean

1. Do not open, copy, translate or paraphrase code, rules or prose from other security scanners or compliance platforms, whatever their license. Specifications and vendor documentation are fine.
2. Every file under `src/` starts with the SPDX MIT header lines.
3. `package.json` has no runtime dependencies. Development dependencies stay development-only.
4. Names of the projects in the History section appear only in this file.
5. `node scripts/provenance-check.mjs` enforces rules 2 to 4 (and bans em and en dashes); CI runs it on every push and pull request. A change that fails it does not merge.

If you find something in this repository that looks derived from another project, open an issue or follow [SECURITY.md](SECURITY.md) so it can be removed and rewritten.
