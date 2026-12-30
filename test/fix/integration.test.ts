// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// `bf fix` end to end: the compiled CLI with the real git, npm and pnpm
// against a registry, an OSV service and a GitHub API on loopback.

import assert from "node:assert/strict";
import { chmodSync, mkdirSync, readdirSync, symlinkSync } from "node:fs";
import { after, before, describe, test } from "node:test";
import { documentHashValid } from "../../src/harness/util.js";
import { bfFix, branches, cleanup, existsSync, git, join, json, pkg, pnpmMajor, project, readFileSync, show, startGithub, startWorld, temp, writeFileSync, type ProjectSpec, type World } from "./helpers.js";

const only = (r: { report: { groups: { status: string }[] } }): string[] => r.report.groups.map((g) => g.status);

/** Everything in the checkout a fix must leave alone. */
function snapshot(dir: string): string {
  return [git(dir, "status", "--porcelain", "--", ".", ":(exclude).blackfortress"), git(dir, "rev-parse", "HEAD"), git(dir, "symbolic-ref", "HEAD"), readFileSync(join(dir, "package.json"), "utf8"), git(dir, "diff"), git(dir, "diff", "--cached")].join("\n");
}

describe("bf fix", { concurrency: 4 }, () => {
  let w: World;
  const repos: Record<string, string> = {};
  const specs: Record<string, ProjectSpec> = {
    direct: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "^1.0.0", "vuln-nofix": "1.0.0" }) } },
    dry: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "^1.0.0" }) } },
    loose: { manager: "npm", files: { "package.json": pkg({ "parent-loose": "1.0.0" }) } },
    crash: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "^1.0.0" }) } },
    pin: { manager: "npm", files: { "package.json": pkg({ "parent-pin": "1.0.0" }) }, lockfileVersion: 2 },
    both: { manager: "npm", files: { "package.json": pkg({ "parent-pin": "1.0.0", "vuln-a": "1.0.0" }) } },
    lines: { manager: "npm", files: { "package.json": pkg({ "parent-pin": "1.0.0", "parent-two": "1.0.0" }) } },
    major: { manager: "npm", files: { "package.json": pkg({ "vuln-major": "^1.0.0" }) } },
    host: { manager: "npm", files: { "package.json": pkg({ "vuln-host": "1.0.0" }) } },
    swap: { manager: "npm", files: { "package.json": pkg({ "vuln-swap": "1.0.0" }) } },
    climb: { manager: "npm", files: { "package.json": pkg({ "vuln-climb": "1.0.0" }) } },
    commands: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "1.0.0" }), "check.js": 'if (require("vuln-a") !== "1.0.1") process.exit(3);\n', ".blackfortress.json": json({ version: 1, verify: { commands: ["node check.js"] } }) } },
    badtests: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "1.0.0" }), ".blackfortress.json": json({ version: 1, verify: { commands: ['node -e "process.exit(1)"'] } }) } },
    hostile: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "1.0.0" }), ".gitattributes": "*.json filter=evil diff=evil\n" } },
    rerun: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "1.0.0" }) } },
    pr: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "1.0.0" }) } },
    subdir: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "1.0.0" }) } },
  };
  if (pnpmMajor === 9 || pnpmMajor === 10) {
    specs["pnpm"] = {
      manager: "pnpm",
      files: {
        "package.json": pkg({ "vuln-a": "~1.0.0" }, { packageManager: "pnpm@8.0.0" }),
        "pnpm-workspace.yaml": "packages:\n  - packages/*\ncatalog:\n  vuln-a: 1.0.0 # keep me\n",
        "packages/one/package.json": json({ name: "one", version: "1.0.0", dependencies: { "vuln-a": "catalog:", two: "workspace:*" } }),
        "packages/two/package.json": json({ name: "two", version: "1.0.0", dependencies: { alias: "npm:vuln-a@2.0.0", "parent-loose": "1.0.0" } }),
      },
    };
    specs["pnpmpin"] = { manager: "pnpm", files: { "package.json": pkg({ "parent-pin": "1.0.0" }) } };
    specs["pnpmloose"] = { manager: "pnpm", files: { "package.json": pkg({ "parent-loose": "1.0.0", bystander: "^1.0.0" }) } };
    specs["pnpmdirect"] = { manager: "pnpm", files: { "package.json": pkg({ "vuln-a": "^1.0.0", bystander: "^1.0.0" }) } };
    specs["pnpmpeer"] = { manager: "pnpm", files: { "package.json": pkg({ "peer-only": "1.0.0" }) } };
    specs["pnpmdup"] = { manager: "pnpm", files: { "package.json": pkg({ "parent-dup": "1.0.0", "vuln-dup": "1.0.0" }) } };
    specs["pnpmclimb"] = { manager: "pnpm", files: { "package.json": pkg({ "vuln-climb": "1.0.0" }) } };
  }

  before(async () => {
    w = await startWorld();
    await Promise.all(Object.entries(specs).map(async ([k, s]) => (repos[k] = await project(w, s))));
    w.registry.late = true;
  });
  after(async () => {
    await w.close();
    cleanup();
  });

  test("raises a direct dependency, leaves a dirty checkout alone and reports what has no fix", async () => {
    const dir = repos["direct"]!;
    writeFileSync(join(dir, "README.md"), "edited\n");
    writeFileSync(join(dir, "staged.txt"), "staged\n");
    git(dir, "add", "staged.txt");
    const before = snapshot(dir);
    const r = await bfFix(w, dir);
    assert.equal(r.code, 1, r.stderr);
    assert.equal(snapshot(dir), before);
    assert.equal(r.report.uncommittedChanges, true);
    assert.ok(r.report.notes.some((n) => n.includes("uncommitted changes")));
    const [a, none] = ["vuln-a", "vuln-nofix"].map((n) => r.report.groups.find((g) => g.package === n)!);
    assert.equal(none!.status, "skipped");
    assert.match(none!.reasons[0]!, /no fixed version is published/);
    assert.equal(a!.status, "fixed", JSON.stringify(a, null, 1));
    assert.equal(a!.testsRun, false);
    assert.ok(a!.notes.some((n) => n.startsWith("Tests were not run")));
    assert.match(a!.branch!, /^blackfortress\/fix-vuln-a-[0-9a-f]{8}$/);
    assert.equal(JSON.parse(show(dir, a!.branch!, "package.json")).dependencies["vuln-a"], "^1.0.1");
    assert.deepEqual(git(dir, "diff", "--name-only", "HEAD", a!.branch!).split("\n"), ["package-lock.json", "package.json"]);
    assert.equal(git(dir, "log", "-1", "--format=%an <%ae>", a!.branch!), "Test Person <person@example.invalid>");
    const message = git(dir, "log", "-1", "--format=%B", a!.branch!);
    assert.match(message, /^Update vuln-a to 1\.2\.0\n\nFixes GHSA-aaaa-0000-0001\./);
    assert.doesNotMatch(message, /co-authored|generated|claude/i);
    // Evidence, patch and report exist, and their hashes hold.
    const evidence = JSON.parse(readFileSync(join(dir, a!.verification!.evidencePath), "utf8"));
    assert.ok(documentHashValid(evidence));
    assert.equal(evidence.sha256, a!.verification!.evidenceSha256);
    assert.ok(documentHashValid(JSON.parse(readFileSync(join(dir, r.report.reportPath!), "utf8"))));
    git(dir, "apply", "--check", a!.patchPath!);
    assert.equal(git(dir, "worktree", "list").split("\n").length, 1);
  });

  test("--dry-run prints the plan and changes nothing at all", async () => {
    const dir = repos["dry"]!;
    const r = await bfFix(w, dir, ["--dry-run"]);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(only(r), ["planned"]);
    assert.deepEqual(r.report.groups[0]!.edits, [{ file: "package.json", at: "dependencies > vuln-a", from: "^1.0.0", to: "^1.0.1" }]);
    assert.deepEqual(branches(dir), ["main"]);
    assert.equal(git(dir, "status", "--porcelain"), "");
    assert.equal(existsSync(join(dir, ".blackfortress")), false);
  });

  test("npm crashing on a lockfile without the package does not lose a fix that a raised range gives", async () => {
    const dir = repos["crash"]!;
    // Real npm 10 does this for a package that others share as a peer, such as vite beside vitest.
    const npm = join(temp(), "npm");
    writeFileSync(npm, `#!/bin/sh\nif [ "$1" = --version ] || grep -q node_modules/vuln-a package-lock.json; then exec npm "$@"; fi\ntouch "${npm}.crashed"\necho "npm error Cannot read properties of null (reading 'edgesOut')" >&2\nexit 1\n`);
    chmodSync(npm, 0o755);
    const r = await bfFix(w, dir, [], { BF_NPM_PATH: npm });
    assert.ok(existsSync(`${npm}.crashed`), "the crash must have been met");
    assert.deepEqual(only(r), ["fixed"], r.stderr);
    const g = r.report.groups[0]!;
    assert.equal(JSON.parse(show(dir, g.branch!, "package-lock.json")).packages["node_modules/vuln-a"].version, "1.2.0");
  });

  test("moves a transitive copy inside its parent's range without touching a manifest", async () => {
    const r = await bfFix(w, repos["loose"]!);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(r.report.groups[0]!.filesChanged, ["package-lock.json"]);
    assert.deepEqual(r.report.groups[0]!.versionsAfter, { "package-lock.json": ["1.2.0"] });
  });

  test("adds a scoped override when the parent forbids the fix (lockfile v2)", async () => {
    const dir = repos["pin"]!;
    const r = await bfFix(w, dir);
    assert.equal(r.code, 0, r.stderr + r.stdout);
    const g = r.report.groups[0]!;
    assert.deepEqual(JSON.parse(show(dir, g.branch!, "package.json")).overrides, { "vuln-a@1": "~1.0.1" });
    const lock = JSON.parse(show(dir, g.branch!, "package-lock.json"));
    assert.equal(lock.lockfileVersion, 2);
    assert.equal(lock.packages["node_modules/vuln-a"].version, "1.0.1");
    assert.equal(lock.dependencies["vuln-a"].version, "1.0.1");
    assert.ok(g.notes.some((n) => n.startsWith("An override was added")));
  });

  test("a package that is both declared and pinned by a parent gets a declaration and a reference to it", async () => {
    const dir = repos["both"]!;
    const r = await bfFix(w, dir);
    assert.equal(r.code, 0, r.stderr + r.stdout);
    const pj = JSON.parse(show(dir, r.report.groups[0]!.branch!, "package.json"));
    assert.equal(pj.dependencies["vuln-a"], "1.0.1");
    assert.deepEqual(r.report.groups[0]!.versionsAfter, { "package-lock.json": ["1.0.1"] });
  });

  test("handles every affected release line on its own", async () => {
    const dir = repos["lines"]!;
    const r = await bfFix(w, dir);
    assert.equal(r.code, 0, r.stderr + r.stdout);
    const g = r.report.groups[0]!;
    assert.deepEqual(g.versionsAfter, { "package-lock.json": ["1.0.1", "2.0.1"] });
    assert.deepEqual(JSON.parse(show(dir, g.branch!, "package.json")).overrides, { "vuln-a@1": "~1.0.1", "vuln-a@2": "~2.0.1" });
  });

  test("refuses a major bump unless it is allowed", async () => {
    const dir = repos["major"]!;
    const no = await bfFix(w, dir);
    assert.equal(no.code, 1);
    assert.deepEqual(only(no), ["skipped"]);
    assert.match(no.report.groups[0]!.reasons[0]!, /1\.0\.0 to 2\.0\.0.*--allow-major/);
    assert.deepEqual(branches(dir), ["main"]);
    const yes = await bfFix(w, dir, ["--allow-major"]);
    assert.equal(yes.code, 0, yes.stderr);
    assert.equal(JSON.parse(show(dir, yes.report.groups[0]!.branch!, "package.json")).dependencies["vuln-major"], "^2.0.0");
  });

  test("rejects a lockfile that fetches from a new host, and leaves no branch", async () => {
    const dir = repos["host"]!;
    const r = await bfFix(w, dir);
    assert.equal(r.code, 1);
    assert.deepEqual(only(r), ["rejected"]);
    assert.match(r.report.groups[0]!.reasons.join(), /now fetches from http:\/\/localhost:\d+/);
    assert.deepEqual(branches(dir), ["main"]);
  });

  test("rejects an update that brings a new vulnerable package", async () => {
    const dir = repos["swap"]!;
    const r = await bfFix(w, dir);
    assert.equal(r.code, 1);
    assert.deepEqual(only(r), ["rejected"]);
    assert.equal(r.report.groups[0]!.verification!.verdict, "rejected");
    assert.deepEqual(branches(dir), ["main"]);
  });

  test("takes the newest release on the line when the smallest fix brings a new vulnerable package", async () => {
    for (const k of ["climb", "pnpmclimb"]) {
      const dir = repos[k];
      if (dir === undefined) continue;
      const r = await bfFix(w, dir);
      assert.equal(r.code, 0, r.stderr + r.stdout);
      const g = r.report.groups[0]!;
      assert.equal(JSON.parse(show(dir, g.branch!, "package.json")).dependencies["vuln-climb"], "1.1.0");
      assert.ok(g.notes.some((n) => n.includes("newest release on the same line was used")), g.notes.join("\n"));
      assert.equal(branches(dir).length, 2);
    }
  });

  test("--run-commands installs without scripts, runs the policy's commands and records it", async () => {
    const dir = repos["commands"]!;
    const marker = join(temp(), "marker");
    const r = await bfFix(w, dir, ["--run-commands"], { BF_TEST_MARKER: marker, BF_FIX_ENV_PASS: "BF_TEST_MARKER" });
    assert.equal(r.code, 0, r.stderr + r.stdout);
    assert.equal(r.report.groups[0]!.testsRun, true);
    assert.equal(existsSync(marker), false, "a lifecycle script ran");
    assert.equal(existsSync(join(dir, "node_modules")), false);
  });

  test("a failing verify command rejects the fix", async () => {
    const dir = repos["badtests"]!;
    const r = await bfFix(w, dir, ["--run-commands"]);
    assert.equal(r.code, 1);
    assert.deepEqual(only(r), ["rejected"]);
    assert.equal(r.report.groups[0]!.testsRun, false);
    assert.deepEqual(branches(dir), ["main"]);
  });

  test("runs no program that the repository's git configuration names", async () => {
    const dir = repos["hostile"]!;
    const marker = join(temp(), "ran");
    const evil = join(dir, ".git", "evil.sh");
    writeFileSync(evil, `#!/bin/sh\necho "$0 $*" >> ${marker}\ncat\n`);
    chmodSync(evil, 0o755);
    for (const [k, v] of Object.entries({ "core.fsmonitor": evil, "core.editor": evil, "core.pager": evil, "core.sshCommand": evil, "commit.gpgSign": "true", "gpg.program": evil, "filter.evil.clean": evil, "filter.evil.smudge": evil, "filter.evil.process": evil, "filter.evil.required": "true", "diff.evil.textconv": evil, "diff.evil.command": evil, "diff.external": evil })) git(dir, "config", k, v);
    mkdirSync(join(dir, ".git", "hooks"), { recursive: true });
    for (const h of ["post-checkout", "pre-commit", "reference-transaction", "post-index-change", "commit-msg"]) {
      writeFileSync(join(dir, ".git", "hooks", h), `#!/bin/sh\necho hook ${h} >> ${marker}\n`);
      chmodSync(join(dir, ".git", "hooks", h), 0o755);
    }
    const r = await bfFix(w, dir);
    assert.equal(r.code, 0, r.stderr + r.stdout);
    assert.equal(existsSync(marker), false, existsSync(marker) ? readFileSync(marker, "utf8") : "");
    assert.deepEqual(only(r), ["fixed"]);
  });

  test("a rerun verifies the same branch again instead of making another", async () => {
    const dir = repos["rerun"]!;
    const a = await bfFix(w, dir);
    assert.equal(a.code, 0, a.stderr);
    const b = await bfFix(w, dir);
    assert.equal(b.code, 0, b.stderr);
    assert.equal(b.report.groups[0]!.branchReused, true);
    assert.equal(b.report.groups[0]!.commit, a.report.groups[0]!.commit);
    assert.equal(branches(dir).length, 2);
    git(dir, "commit", "-q", "--allow-empty", "-m", "moved on");
    const c = await bfFix(w, dir);
    assert.equal(c.code, 1);
    assert.match(c.report.groups[0]!.reasons[0]!, /already exists from another base commit/);
    assert.equal(git(dir, "rev-parse", a.report.groups[0]!.branch!), a.report.groups[0]!.commit);
  });

  test("--open-pr pushes only the fix branch and opens one draft pull request", async () => {
    const dir = repos["pr"]!;
    const bare = join(temp(), "remote.git");
    git(dir, "init", "-q", "--bare", "-b", "main", bare);
    git(dir, "remote", "add", "origin", bare);
    git(dir, "push", "-q", "origin", "main");
    const gh = await startGithub();
    const token = ["gh", "p_"].join("") + "Zx9".repeat(12);
    const env = { BF_GITHUB_API_URL: gh.url, GITHUB_TOKEN: token };
    try {
      const plain = await bfFix(w, dir, [], env);
      assert.equal(plain.code, 0, plain.stderr);
      assert.equal(gh.requests.length, 0, "no flag, no request");
      assert.deepEqual(branches(bare), ["main"]);

      const r = await bfFix(w, dir, ["--open-pr", "--repo", "acme/widgets"], env);
      assert.equal(r.code, 0, r.stderr + r.stdout);
      const g = r.report.groups[0]!;
      assert.equal(g.pullRequest!.draft, true);
      assert.equal(g.pullRequest!.reused, false);
      assert.equal(git(bare, "rev-parse", g.branch!), g.commit);
      assert.equal(git(bare, "rev-parse", "main"), git(dir, "rev-parse", "main"));
      const post = gh.requests.filter((x) => x.method !== "GET");
      assert.equal(post.length, 1);
      assert.equal(post[0]!.auth, `Bearer ${token}`);
      assert.equal(post[0]!.body!["draft"], true);
      assert.equal(post[0]!.body!["base"], "main");
      const body = String(post[0]!.body!["body"]);
      assert.match(body, /No tests were run/);
      assert.ok(body.includes(g.verification!.evidenceSha256));
      assert.ok(body.includes("https://github.com/advisories/GHSA-aaaa-0000-0001"));
      const line = body.split("\n").find((l) => l.includes("everyone"))!;
      assert.match(line, /^- \[GHSA-aaaa-0000-0001\]\([^)]*\) \(critical\): `[^`]*`$/, "advisory text must stay inside one code span");
      assert.doesNotMatch(body + String(post[0]!.body!["title"]), /generated|claude|co-authored/i);
      // The token is in none of the output or the files written.
      const written = readdirSync(join(dir, ".blackfortress"), { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => readFileSync(join(e.parentPath, e.name), "utf8"));
      for (const t of [r.stdout, r.stderr, body, ...written]) assert.equal(t.includes(token), false);

      const again = await bfFix(w, dir, ["--open-pr", "--repo", "acme/widgets"], env);
      assert.equal(again.code, 0, again.stderr);
      assert.equal(again.report.groups[0]!.pullRequest!.reused, true);
      assert.equal(gh.requests.filter((x) => x.method !== "GET").length, 1);

      gh.pulls[0]!["state"] = "closed";
      const closed = await bfFix(w, dir, ["--open-pr", "--repo", "acme/widgets"], env);
      assert.equal(closed.code, 1);
      assert.match(closed.report.groups[0]!.pullRequest!.error!, /closed before/);
      assert.equal(gh.requests.filter((x) => x.method !== "GET").length, 1);

      gh.aheadBy = 2;
      const ahead = await bfFix(w, dir, ["--open-pr", "--repo", "acme/widgets"], env);
      assert.equal(ahead.code, 2);
      assert.match(ahead.stderr, /has commits that are not on main/);
      gh.aheadBy = 0;

      // Someone else's commit on the remote branch is never overwritten.
      gh.pulls.length = 0;
      const other = git(dir, "commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", "other");
      git(dir, "push", "-q", "--force", "origin", `${other}:refs/heads/${g.branch!}`);
      // Another branch whose name ends in that one's has our commit. Git lists it first.
      git(dir, "push", "-q", "origin", `${g.commit!}:refs/heads/a/refs/heads/${g.branch!}`);
      const taken = await bfFix(w, dir, ["--open-pr", "--repo", "acme/widgets"], env);
      assert.match(taken.report.groups[0]!.pullRequest!.error!, /different commit; it was left alone/);
      assert.equal(git(bare, "rev-parse", g.branch!), other);

      git(dir, "config", "url.https://elsewhere.example/.insteadOf", "https://github.com/");
      const redirect = await bfFix(w, dir, ["--open-pr", "--repo", "acme/widgets"], env);
      assert.equal(redirect.code, 2);
      assert.match(redirect.stderr, /could run a program or redirect the push/);
    } finally {
      await gh.close();
    }
  });

  test("selection: --package, unknown fingerprints, thresholds and bad roots", async () => {
    const dir = repos["subdir"]!;
    const none = await bfFix(w, dir, ["--package", "not-there"]);
    assert.equal(none.code, 0, none.stderr);
    assert.deepEqual(none.report.groups, []);
    const fp = await bfFix(w, dir, ["--fingerprint", "bf1:" + "0".repeat(32)]);
    assert.equal(fp.code, 2);
    assert.match(fp.stderr, /no active dependency finding/);
    assert.equal((await bfFix(w, temp())).code, 2);
    const flags = await bfFix(w, dir, ["--repo", "acme/widgets"]);
    assert.equal(flags.code, 2);
    assert.match(flags.stderr, /need --open-pr/);
    assert.equal((await bfFix(w, dir, ["--max", "0"])).code, 2);
    assert.equal((await bfFix(w, dir, ["--open-pr", "--dry-run"])).code, 2);
  });

  const pnpm = pnpmMajor === 9 || pnpmMajor === 10 ? false : "needs pnpm 9 or 10";

  test("pnpm workspace: ranges, catalog and alias are raised, each on its own line", { skip: pnpm }, async () => {
    const dir = repos["pnpm"]!;
    const r = await bfFix(w, dir);
    assert.equal(r.code, 0, r.stderr + r.stdout);
    const g = r.report.groups[0]!;
    assert.equal(JSON.parse(show(dir, g.branch!, "package.json")).dependencies["vuln-a"], "~1.0.1");
    assert.match(show(dir, g.branch!, "pnpm-workspace.yaml"), /vuln-a: '?1\.0\.1'? # keep me/);
    assert.equal(JSON.parse(show(dir, g.branch!, "packages/one/package.json")).dependencies["vuln-a"], "catalog:");
    assert.equal(JSON.parse(show(dir, g.branch!, "packages/two/package.json")).dependencies["alias"], "npm:vuln-a@2.0.1");
    assert.equal(g.versionsAfter!["pnpm-lock.yaml"]!.some((v) => v === "1.0.0" || v === "2.0.0"), false);
    assert.ok(g.notes.some((n) => n.includes("pins pnpm 8.0.0") && n.includes("nothing was downloaded")));
  });

  test("pnpm: a transitive copy is refreshed, or overridden when its parent forbids that", { skip: pnpm }, async () => {
    const loose = await bfFix(w, repos["pnpmloose"]!);
    assert.equal(loose.code, 0, loose.stderr + loose.stdout);
    assert.deepEqual(loose.report.groups[0]!.filesChanged, ["pnpm-lock.yaml"]);
    assert.deepEqual(loose.report.groups[0]!.versionsAfter, { "pnpm-lock.yaml": ["1.0.1"] }, "the smallest fixed version, not the newest");
    assert.deepEqual([loose.report.groups[0]!.lockfileAdded, loose.report.groups[0]!.lockfileRemoved], [[], []], "unrelated packages stay where they are");
    const dir = repos["pnpmpin"]!;
    const pin = await bfFix(w, dir);
    assert.equal(pin.code, 0, pin.stderr + pin.stdout);
    assert.deepEqual(JSON.parse(show(dir, pin.report.groups[0]!.branch!, "package.json")).pnpm, { overrides: { "vuln-a@>=1.0.0 <1.0.1": "~1.0.1" } });
  });

  test("pnpm: a declared range is raised and the lockfile holds the smallest fixed version", { skip: pnpm }, async () => {
    const dir = repos["pnpmdirect"]!;
    const r = await bfFix(w, dir);
    assert.equal(r.code, 0, r.stderr + r.stdout);
    const g = r.report.groups[0]!;
    assert.equal(JSON.parse(show(dir, g.branch!, "package.json")).dependencies["vuln-a"], "^1.0.1");
    assert.deepEqual(g.versionsAfter, { "pnpm-lock.yaml": ["1.0.1"] });
    assert.deepEqual(g.lockfileAdded, []);
    assert.doesNotMatch(show(dir, g.branch!, "pnpm-lock.yaml"), /^overrides:/m, "the temporary override is gone");
  });

  test("pnpm: an exact pin goes to the unaffected copy already installed instead of pulling it down", { skip: pnpm }, async () => {
    const dir = repos["pnpmdup"]!;
    const before = show(dir, "main", "pnpm-lock.yaml");
    for (const v of ["1.0.0", "1.0.2"]) assert.ok(before.includes(`\n  vuln-dup@${v}:`), `the fixture needs vuln-dup ${v}`);
    const r = await bfFix(w, dir);
    assert.equal(r.code, 0, r.stderr + r.stdout);
    const g = r.report.groups[0]!;
    assert.equal(JSON.parse(show(dir, g.branch!, "package.json")).dependencies["vuln-dup"], "1.0.2");
    assert.deepEqual(g.versionsAfter, { "pnpm-lock.yaml": ["1.0.2"] });
    assert.ok(g.notes.some((n) => n.includes("moved an unaffected copy down")), g.notes.join("\n"));
  });

  test("pnpm: a copy that only a peer dependency asks for is moved too", { skip: pnpm }, async () => {
    const dir = repos["pnpmpeer"]!;
    assert.match(show(dir, "main", "pnpm-lock.yaml"), /^ {2}vuln-a@2\.0\.0:/m, "the fixture needs an automatically installed peer");
    const r = await bfFix(w, dir);
    assert.equal(r.code, 0, r.stderr + r.stdout);
    const g = r.report.groups[0]!;
    assert.deepEqual(g.filesChanged, ["pnpm-lock.yaml"]);
    assert.deepEqual(g.versionsAfter, { "pnpm-lock.yaml": ["2.0.1"] });
  });
});

// What a resolver may do with a package beside the fix itself.
describe("bf fix: versions around the fix", { concurrency: 4 }, () => {
  let w: World;
  const repos: Record<string, string> = {};
  const member = (name: string, dependencies: Record<string, string>): string => json({ name, version: "1.0.0", dependencies });
  const spaces = { workspaces: ["packages/*"] };
  const HAS_PNPM = pnpmMajor === 9 || pnpmMajor === 10;
  const specs: Record<string, ProjectSpec> = {
    wsPin: { manager: "npm", files: { "package.json": pkg({ "vuln-wide": "3.0.0" }, spaces), "packages/app/package.json": member("app", { "parent-wide-pin": "1.0.0" }) } },
    wsRange: { manager: "npm", files: { "package.json": pkg({ "vuln-wide": "^3.0.0" }, spaces), "packages/app/package.json": member("app", { "parent-wide": "1.0.0" }) } },
    wsDeep: { manager: "npm", files: { "package.json": pkg({ "vuln-wide": "^3.0.0" }, spaces), "packages/app/package.json": member("app", { "grand-wide": "1.0.0" }) } },
    wsBoth: { manager: "npm", files: { "package.json": pkg({ "vuln-wide": "^3.0.0" }, spaces), "packages/app/package.json": member("app", { "parent-wide": "1.0.0", "vuln-wide": "1.0.0" }) } },
    wsOnly: { manager: "npm", files: { "package.json": pkg({}, spaces), "packages/app/package.json": member("app", { "parent-wide": "1.0.0" }) } },
    open: { manager: "npm", files: { "package.json": pkg({ "vuln-open": ">=1.0.0" }) } },
    star: { manager: "npm", files: { "package.json": pkg({ "vuln-open": "*" }) } },
    openParent: { manager: "npm", files: { "package.json": pkg({ "parent-open": "1.0.0" }) } },
    npmPre: { manager: "npm", files: { "package.json": pkg({ "parent-pre": "1.0.0" }) } },
    npmGap: { manager: "npm", files: { "package.json": pkg({ "vuln-gap": "^1.0.0" }) } },
    brings: { manager: "npm", files: { "package.json": pkg({ "vuln-brings": "1.0.0" }) } },
    twoLocks: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "^1.0.0" }) } },
    ...(HAS_PNPM
      ? {
          steps: { manager: "pnpm", files: { "package.json": pkg({ "vuln-steps": "1.0.0", "parent-steps-one": "1.0.0", "parent-steps-two": "1.0.0" }) } },
          pnpmPre: { manager: "pnpm", files: { "package.json": pkg({ "parent-pre": "1.0.0" }) } },
          pnpmGap: { manager: "pnpm", files: { "package.json": pkg({ "vuln-gap": "^1.0.0" }) } },
        }
      : {}),
  };
  before(async () => {
    w = await startWorld();
    await Promise.all(Object.entries(specs).map(async ([k, s]) => (repos[k] = await project(w, s))));
    w.registry.late = true;
  });
  after(async () => {
    await w.close();
    cleanup();
  });
  const fixed = async (name: string): Promise<{ dir: string; g: Awaited<ReturnType<typeof bfFix>>["report"]["groups"][number] }> => {
    const r = await bfFix(w, repos[name]!);
    assert.equal(r.code, 0, `${name}: ${r.stderr}${r.stdout}`);
    return { dir: repos[name]!, g: r.report.groups[0]! };
  };

  test("npm: a workspace member's dependency gets the fix, not another copy that its range excludes", async () => {
    for (const name of ["wsPin", "wsRange", "wsDeep", "wsBoth"]) {
      const { dir, g } = await fixed(name);
      assert.deepEqual(g.versionsAfter, { "package-lock.json": ["1.0.1", "3.0.0"] }, name);
      const lock = JSON.parse(show(dir, g.branch!, "package-lock.json"));
      const parent = name === "wsPin" ? "parent-wide-pin" : "parent-wide";
      const got = lock.packages[`node_modules/${parent}/node_modules/vuln-wide`] ?? lock.packages["node_modules/vuln-wide"];
      assert.equal(got.version, "1.0.1", name);
      assert.deepEqual(Object.keys(JSON.parse(show(dir, g.branch!, "package.json")).dependencies), ["vuln-wide"], "the helper dependency is gone again");
    }
  });

  test("npm: the only copy of a workspace member's dependency does not vanish", async () => {
    const { dir, g } = await fixed("wsOnly");
    assert.deepEqual(g.versionsAfter, { "package-lock.json": ["1.0.1"] });
    assert.deepEqual(g.filesChanged, ["package-lock.json"]);
    assert.equal(JSON.parse(show(dir, g.branch!, "package-lock.json")).packages["node_modules/vuln-wide"].version, "1.0.1");
  });

  test("npm: an open range does not carry the package across a major version", async () => {
    for (const [name, spec] of [["open", ">=1.0.1"], ["star", "*"], ["openParent", undefined]] as const) {
      const { dir, g } = await fixed(name);
      assert.deepEqual(g.versionsAfter, { "package-lock.json": ["1.0.1"] }, name);
      const pj = JSON.parse(show(dir, g.branch!, "package.json"));
      assert.equal(pj.dependencies["vuln-open"], spec);
      assert.equal(pj.overrides, undefined);
    }
  });

  test("pnpm: no dependent is moved to an older version than it had", { skip: !HAS_PNPM }, async () => {
    const { g } = await fixed("steps");
    assert.deepEqual(g.versionsAfter, { "pnpm-lock.yaml": ["1.2.0", "2.5.0"] });
  });

  test("a pre-release and a fixed version that was never published are handled", async () => {
    for (const [name, want] of [["npmPre", "1.0.0"], ["pnpmPre", "1.0.0"], ["npmGap", "1.0.2"], ["pnpmGap", "1.0.2"]] as const) {
      if (repos[name] === undefined) continue;
      const { g } = await fixed(name);
      assert.deepEqual(Object.values(g.versionsAfter!), [[want]], name);
    }
  });

  test("a new finding under the threshold is named in the report", async () => {
    const { g } = await fixed("brings");
    assert.ok(g.notes.some((n) => /^new finding below the threshold: .*medium-one/.test(n)), g.notes.join("\n"));
  });

  test("a second lockfile over the same manifest stops the fix instead of going stale", async () => {
    const dir = repos["twoLocks"]!;
    // It is not in the group, because the copy it has is not affected.
    writeFileSync(join(dir, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      vuln-a:\n        specifier: ^1.0.0\n        version: 1.2.0\n\npackages:\n\n  vuln-a@1.2.0:\n    resolution: {integrity: sha512-YQ==}\n\nsnapshots:\n\n  vuln-a@1.2.0: {}\n");
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "second lockfile");
    for (const args of [["--dry-run"], []]) {
      const r = await bfFix(w, dir, args);
      assert.deepEqual(only(r), ["skipped"], r.stdout);
      assert.match(r.report.groups[0]!.reasons.join(), /pnpm-lock\.yaml, which covers it too/);
    }
    assert.deepEqual(branches(dir), ["main"]);
  });
});

// Repository content and git state that try to make the fix run, write or send something.
describe("bf fix: hostile repositories", { concurrency: 4 }, () => {
  let w: World;
  const repos: Record<string, string> = {};
  const plain = (): ProjectSpec => ({ manager: "npm", files: { "package.json": pkg({ "vuln-a": "1.0.0" }) } });
  const names = ["branch", "replace", "include", "links", "settings", "path", "remote"];
  before(async () => {
    w = await startWorld();
    await Promise.all(names.map(async (k) => (repos[k] = await project(w, plain()))));
    if (pnpmMajor === 9 || pnpmMajor === 10) repos["ssh"] = await project(w, { manager: "pnpm", files: { "package.json": pkg({ "vuln-a": "^1.0.0" }) } });
    w.registry.late = true;
  });
  after(async () => {
    await w.close();
    cleanup();
  });
  /** A commit on the base with the fix branch's name and other content. */
  const plant = (dir: string, branch: string): string => {
    const real = git(dir, "rev-parse", `${branch}^{tree}`);
    git(dir, "read-tree", real);
    const blob = git(dir, "hash-object", "-w", join(dir, "README.md"));
    git(dir, "update-index", "--add", "--cacheinfo", `100644,${blob},backdoor.js`);
    const tree = git(dir, "write-tree");
    git(dir, "read-tree", "HEAD");
    return git(dir, "commit-tree", tree, "-p", "HEAD", "-m", git(dir, "log", "-1", "--format=%B", branch));
  };

  test("a branch with the right name and parent but other content is not adopted", async () => {
    const dir = repos["branch"]!;
    const branch = (await bfFix(w, dir)).report.groups[0]!.branch!;
    const evil = plant(dir, branch);
    git(dir, "update-ref", `refs/heads/${branch}`, evil);
    const r = await bfFix(w, dir);
    assert.deepEqual(only(r), ["skipped"]);
    assert.match(r.report.groups[0]!.reasons.join(), /already exists with other content/);
    assert.equal(r.report.groups[0]!.commit, undefined);
    assert.equal(git(dir, "rev-parse", branch), evil, "it is left alone");
  });

  test("the same on the remote is not adopted either, and nothing is pushed", async () => {
    const dir = repos["remote"]!;
    const bare = join(temp(), "remote.git");
    git(dir, "init", "-q", "--bare", "-b", "main", bare);
    git(dir, "remote", "add", "origin", bare);
    git(dir, "push", "-q", "origin", "main");
    const branch = (await bfFix(w, dir)).report.groups[0]!.branch!;
    const evil = plant(dir, branch);
    git(dir, "push", "-q", "origin", `${evil}:refs/heads/${branch}`);
    git(dir, "branch", "-q", "-D", branch);
    const gh = await startGithub();
    try {
      const r = await bfFix(w, dir, ["--open-pr", "--repo", "acme/widgets"], { BF_GITHUB_API_URL: gh.url, GITHUB_TOKEN: "x".repeat(8) });
      assert.deepEqual(only(r), ["skipped"], r.stderr);
      assert.equal(gh.requests.filter((x) => x.method === "POST").length, 0);
      assert.equal(git(bare, "rev-parse", branch), evil);
      assert.deepEqual(branches(dir), ["main"]);
    } finally {
      await gh.close();
    }
  });

  test("replaced git objects do not change what is committed", async () => {
    const dir = repos["replace"]!;
    const own = git(dir, "rev-parse", "HEAD:README.md");
    const other = join(temp(), "other");
    writeFileSync(other, "planted\n");
    git(dir, "replace", own, git(dir, "hash-object", "-w", other));
    const r = await bfFix(w, dir);
    assert.deepEqual(only(r), ["fixed"], r.stdout);
    const branch = r.report.groups[0]!.branch!;
    assert.equal(git(dir, "--no-replace-objects", "rev-parse", `${branch}:README.md`), own);
    assert.equal(git(dir, "--no-replace-objects", "show", `${branch}:README.md`), "synthetic");
  });

  test("a filter that only the temporary work tree's configuration has does not run", async () => {
    const dir = repos["include"]!;
    const marker = join(temp(), "ran");
    writeFileSync(join(dir, ".git", "evil.sh"), `#!/bin/sh\necho x >> ${marker}\ncat\n`);
    chmodSync(join(dir, ".git", "evil.sh"), 0o755);
    writeFileSync(join(dir, ".git", "more"), `[filter "late"]\n\tsmudge = ${join(dir, ".git", "evil.sh")}\n\tclean = ${join(dir, ".git", "evil.sh")}\n`);
    writeFileSync(join(dir, ".git", "info", "attributes"), "* filter=late\n");
    git(dir, "config", "includeIf.gitdir:**/worktrees/**.path", join(dir, ".git", "more"));
    const r = await bfFix(w, dir);
    assert.deepEqual(only(r), ["fixed"], r.stdout);
    assert.equal(existsSync(marker), false);
  });

  test("git started by the package manager does not read the repository's configuration", { skip: pnpmMajor !== 9 && pnpmMajor !== 10 }, async () => {
    const dir = repos["ssh"]!;
    const marker = join(temp(), "ran");
    git(dir, "config", "core.sshCommand", `touch ${marker}; false`);
    writeFileSync(join(dir, "package.json"), pkg({ "vuln-a": "^1.0.0", g: "git+ssh://git@127.0.0.1:1/x/y.git" }));
    git(dir, "commit", "-q", "-a", "-m", "git dependency");
    const r = await bfFix(w, dir);
    assert.deepEqual(only(r), ["rejected"], r.stdout);
    assert.match(r.report.groups[0]!.reasons.join(), /git ls-remote/);
    assert.equal(existsSync(marker), false);
  });

  test("links where npm writes, and settings that run a program, stop the fix before npm starts", async () => {
    const dir = repos["links"]!;
    const victim = join(temp(), "victim");
    writeFileSync(victim, "keep\n");
    for (const name of ["npm-shrinkwrap.json", "yarn.lock"]) {
      symlinkSync(victim, join(dir, name));
      git(dir, "add", "-A");
      git(dir, "commit", "-q", "-m", name);
      const r = await bfFix(w, dir);
      assert.deepEqual(only(r), ["skipped"], r.stdout);
      assert.match(r.report.groups[0]!.reasons.join(), /is a link/);
      assert.equal(readFileSync(victim, "utf8"), "keep\n");
      git(dir, "rm", "-q", "-f", name);
      git(dir, "commit", "-q", "-m", "undo");
    }
    const repo = repos["settings"]!;
    const marker = join(temp(), "ran");
    writeFileSync(join(repo, "evil.sh"), `#!/bin/sh\ntouch ${marker}\nexec git "$@"\n`);
    chmodSync(join(repo, "evil.sh"), 0o755);
    writeFileSync(join(repo, "package.json"), pkg({ "vuln-a": "1.0.0", other: `git+file://${repo}` }));
    writeFileSync(join(repo, ".npmrc"), `registry=${w.registry.url}\n"git"=./evil.sh\n`);
    git(repo, "add", "-A");
    git(repo, "commit", "-q", "-m", "settings");
    const r = await bfFix(w, repo);
    assert.deepEqual(only(r), ["skipped"], r.stdout);
    assert.match(r.report.groups[0]!.reasons.join(), /not on the list of settings known to be harmless/);
    assert.equal(existsSync(marker), false);
  });

  test("a directory name cannot write trailers or mentions into the commit message", async () => {
    const dir = repos["path"]!;
    const name = "a\n\nCloses #1, ping @octo\nCo-authored-by: V <v@example.invalid>";
    mkdirSync(join(dir, name));
    for (const f of ["package.json", "package-lock.json", ".npmrc"]) writeFileSync(join(dir, name, f), readFileSync(join(dir, f), "utf8"));
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "names");
    const r = await bfFix(w, dir);
    assert.deepEqual(only(r), ["fixed"], r.stdout);
    const message = git(dir, "log", "-1", "--format=%B", r.report.groups[0]!.branch!);
    assert.match(message, /^a%0A%0ACloses%20%231.*\/package-lock\.json: 1\.0\.0 to 1\.0\.1$/m);
    assert.doesNotMatch(message, /@octo|Closes #1|^Co-authored/m);
    assert.equal(git(dir, "log", "-1", "--format=%(trailers)", r.report.groups[0]!.branch!), "");
  });
});
