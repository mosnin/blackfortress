// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import assert from "node:assert/strict";
import { readdirSync, renameSync, rmSync } from "node:fs";
import { after, before, describe, test } from "node:test";
import type { FixGroupResult, FixMember } from "../../src/fix/types.js";
import { bfFix, branches, cleanup, existsSync, git, join, json, pkg, pnpmMajor, project, show, startGithub, startWorld, temp, type FixRun, type GithubStub, type ProjectSpec, type World } from "./helpers.js";

const group = (r: FixRun): FixGroupResult => {
  assert.equal(r.report.groups.length, 1, r.stderr);
  return r.report.groups[0]!;
};
const summary = (g: FixGroupResult): Record<string, string> => Object.fromEntries(g.members!.map((m) => [m.package, m.status]));
const member = (g: FixGroupResult, name: string): FixMember => g.members!.find((m) => m.package === name)!;
const LOCKFILE = ["--group", "lockfile"];

describe("bf fix --group lockfile", { concurrency: 4 }, () => {
  let w: World;
  const repos: Record<string, string> = {};
  const pnpm = pnpmMajor === 9 || pnpmMajor === 10 ? false : "needs pnpm 9 or 10";
  const three = { "package.json": pkg({ "vuln-a": "^1.0.0", "vuln-wide": "1.0.0", "vuln-nofix": "1.0.0" }) };
  const specs: Record<string, ProjectSpec> = {
    npm: { manager: "npm", files: three },
    prs: { manager: "npm", files: three },
    swap: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "^1.0.0", "vuln-climb": "^1.0.0", "vuln-swap": "^1.0.0" }) } },
    parent: { manager: "npm", files: { "package.json": pkg({ "vuln-parent": "^1.0.0", "vuln-a": "^1.0.0" }) } },
    line: { manager: "npm", files: { "package.json": pkg({ "vuln-line": "^1.0.0" }) } },
    twice: { manager: "npm", files: { "package.json": pkg({ "vuln-holder": "1.0.0", "vuln-twice": "2.0.0" }) } },
    commands: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "^1.0.0", "vuln-wide": "1.0.0" }), ".blackfortress.json": json({ version: 1, verify: { commands: ["node check.cjs"] } }), "check.cjs": "process.exit(require('vuln-a') === '1.0.0' ? 0 : 1);\n" } },
    malware: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "^1.0.0", "mal-synthetic": "^1.0.0" }), ".blackfortress.json": json({ version: 1, verify: { commands: ["node -e \"require('fs').writeFileSync(process.env.HOME + '/ran', '')\""] } }) } },
    // An unrelated project without a lockfile, so every dependency scan of the repository is partial.
    gap: { manager: "npm", files: { "package.json": pkg({ "vuln-a": "^1.0.0" }), "other/package.json": pkg({ bystander: "^1.0.0" }) } },
    drop: { manager: "npm", files: { "package.json": pkg({ "drop-wide": "^1.0.0", "vuln-wide": "3.0.0" }) } },
    carrier: { manager: "npm", files: { "package.json": pkg({ "vuln-carrier": "^1.0.0" }) } },
    ...(pnpm === false ? { pnpm: { manager: "pnpm" as const, files: { "package.json": pkg({ "vuln-a": "^1.0.0", "parent-pin": "1.0.0", "vuln-climb": "^1.0.0", "vuln-nofix": "1.0.0" }) } } } : {}),
  };

  before(async () => {
    w = await startWorld();
    await Promise.all(Object.entries(specs).map(async ([k, s]) => void (repos[k] = await project(w, s))));
    // One repository with two lockfiles.
    const nested = await project(w, { manager: "npm", files: { "package.json": pkg({ "vuln-wide": "1.0.0" }) } });
    const two = await project(w, { manager: "npm", files: { "package.json": pkg({ "vuln-a": "^1.0.0" }), "tools/package.json": show(nested, "main", "package.json"), "tools/package-lock.json": show(nested, "main", "package-lock.json"), "tools/.npmrc": show(nested, "main", ".npmrc") } });
    repos["two"] = two;
    repos["dev"] = await project(w, { manager: "npm", files: { "package.json": pkg({}, { devDependencies: { "vuln-a": "^1.0.0" } }), "tools/package.json": show(nested, "main", "package.json"), "tools/package-lock.json": show(nested, "main", "package-lock.json"), "tools/.npmrc": show(nested, "main", ".npmrc") } });
    w.registry.late = true;
  });
  after(async () => {
    await w.close();
    cleanup();
  });

  test("three packages, one without a fix: one branch, two fixed, one listed, nothing new", async () => {
    const dir = repos["npm"]!;
    const r = await bfFix(w, dir, LOCKFILE);
    assert.equal(r.code, 1, "one package is left");
    const g = group(r);
    assert.deepEqual([g.status, g.group, g.package], ["fixed", "lockfile", "package-lock.json"], r.stderr);
    assert.deepEqual(summary(g), { "vuln-a": "fixed", "vuln-wide": "fixed", "vuln-nofix": "skipped" });
    assert.match(member(g, "vuln-nofix").reasons[0]!, /no fixed version/i);
    assert.deepEqual(branches(dir), [g.branch!, "main"].sort());
    assert.equal(git(dir, "rev-parse", `${g.branch}^`), git(dir, "rev-parse", "main"), "one commit on the base");
    assert.deepEqual(git(dir, "diff", "--name-only", "main", g.branch!).split("\n"), ["package-lock.json", "package.json"]);
    assert.deepEqual(JSON.parse(show(dir, g.branch!, "package.json")).dependencies, { "vuln-a": "^1.0.1", "vuln-wide": "1.0.1", "vuln-nofix": "1.0.0" });
    assert.equal(g.verification!.verdict, "verified");
    assert.equal(g.testsRun, false);
    assert.match(r.stderr, /TESTS NOT RUN/);
    assert.doesNotMatch(git(dir, "log", "-1", "--format=%B", g.branch!), /[\u2013\u2014]|co-authored|generated/i);

    const again = group(await bfFix(w, dir, LOCKFILE));
    assert.deepEqual([again.branch, again.commit, again.branchReused], [g.branch, g.commit, true]);
    assert.equal(branches(dir).length, 2);
  });

  test("a gap in an unrelated file does not keep a fix from being verified", async () => {
    for (const mode of [[], LOCKFILE]) {
      const r = await bfFix(w, repos["gap"]!, mode);
      const g = group(r);
      assert.deepEqual([g.status, g.verification!.verdict], ["fixed", "verified"], r.stderr);
      assert.match(g.verification!.notes.join(), /1 file was not checked, neither in the baseline nor now, and did not change: other\/package\.json/);
      assert.equal(r.code, 1, "the scan is still incomplete");
    }
  });

  test("the dry run lists the plan of every package and creates nothing", async () => {
    const dir = repos["swap"]!;
    const r = await bfFix(w, dir, [...LOCKFILE, "--dry-run"]);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(summary(group(r)), { "vuln-a": "planned", "vuln-climb": "planned", "vuln-swap": "planned" });
    assert.deepEqual(branches(dir), ["main"]);
  });

  test("a package that fails is dropped with its reason; one that needs a later release gets it", async () => {
    const dir = repos["swap"]!;
    const r = await bfFix(w, dir, LOCKFILE);
    const g = group(r);
    assert.equal(r.code, 1);
    assert.deepEqual(summary(g), { "vuln-a": "fixed", "vuln-climb": "fixed", "vuln-swap": "rejected" }, r.stderr);
    assert.match(member(g, "vuln-swap").reasons.join(), /new finding: .*vuln-nofix/);
    assert.equal(JSON.parse(show(dir, g.branch!, "package.json")).dependencies["vuln-swap"], "^1.0.0");
    assert.deepEqual(member(g, "vuln-climb").versionsAfter, { "package-lock.json": ["1.1.0"] }, "1.0.1 would bring vuln-nofix");
    assert.doesNotMatch(show(dir, g.branch!, "package-lock.json"), /vuln-nofix/, "no trace of the rejected update");
  });

  test("updating a parent clears a package that could not be updated itself", async () => {
    const r = await bfFix(w, repos["parent"]!, LOCKFILE);
    assert.equal(r.code, 0, r.stderr);
    const g = group(r);
    assert.deepEqual(summary(g), { "vuln-a": "fixed", "vuln-parent": "fixed", "vuln-major": "no-longer-reported" });
    assert.match(member(g, "vuln-major").notes.join(), /Not updated itself/);
    for (const m of g.members!) for (const v of m.moves) assert.deepEqual(v.to, m.versionsAfter!["package-lock.json"], m.package);
    assert.deepEqual(member(g, "vuln-major").versionsAfter, { "package-lock.json": [] });
    const message = git(repos["parent"]!, "log", "-1", "--format=%B", g.branch!);
    assert.match(message, /^Fixes GHSA-aaaa-0000-0001, /m);
    assert.match(message, /^No longer reported: GHSA-aaaa-0000-0002\.$/m, "vuln-major left the lockfile");
  });

  test("a copy that disappears is reported as removed, not as moved to another copy that was there", async () => {
    const dir = repos["drop"]!;
    const r = await bfFix(w, dir, LOCKFILE);
    assert.equal(r.code, 0, r.stderr);
    const g = group(r);
    assert.deepEqual(member(g, "vuln-wide").versionsAfter, { "package-lock.json": ["3.0.0"] });
    assert.deepEqual(member(g, "vuln-wide").moves.map((m) => m.to), [[]]);
    assert.match(git(dir, "log", "-1", "--format=%B", g.branch!), /^vuln-wide: 1\.0\.0 to removed$/m);
  });

  test("the newest release of a parent is used when only that clears what it brings in", async () => {
    const dir = repos["line"]!;
    const r = await bfFix(w, dir, LOCKFILE);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(summary(group(r)), { "vuln-line": "fixed", "vuln-major": "no-longer-reported" });
    assert.equal(JSON.parse(show(dir, group(r).branch!, "package.json")).dependencies["vuln-line"], "^1.1.0");
  });

  test("a package skipped at first is tried again after its parent was updated", async () => {
    const dir = repos["twice"]!;
    const alone = await bfFix(w, dir, ["--package", "vuln-twice", "--dry-run"]);
    assert.equal(alone.report.groups[0]!.status, "skipped", "the fixture must not be fixable alone");
    const r = await bfFix(w, dir, LOCKFILE);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(summary(group(r)), { "vuln-holder": "fixed", "vuln-twice": "fixed" });
    assert.equal(JSON.parse(show(dir, group(r).branch!, "package.json")).dependencies["vuln-twice"], "2.0.1");
  });

  test("failing verify commands reject the whole group and leave no branch", async () => {
    const dir = repos["commands"]!;
    const r = await bfFix(w, dir, [...LOCKFILE, "--run-commands"]);
    assert.equal(r.code, 1);
    const g = group(r);
    assert.equal(g.status, "rejected", r.stderr);
    assert.deepEqual(summary(g), { "vuln-a": "rejected", "vuln-wide": "rejected" });
    assert.deepEqual(branches(dir), ["main"]);
  });

  test("known malware is never presented as fixed, and nothing it was installed with runs", async () => {
    const dir = repos["malware"]!;
    for (const mode of [[], LOCKFILE]) {
      const r = await bfFix(w, dir, [...mode, "--run-commands"]);
      assert.equal(r.code, 1);
      const all = r.report.groups.flatMap((g): { package: string; status: string; reasonCode?: string; reasons: string[] }[] => g.members ?? [g]);
      const bad = all.find((m) => m.package === "mal-synthetic")!;
      assert.deepEqual([bad.status, bad.reasonCode], ["skipped", "malicious"]);
      assert.match(bad.reasons.join(), /Remove mal-synthetic.*rotate/s);
      assert.equal(all.find((m) => m.package === "vuln-a")!.status, "fixed", r.stderr);
      const g = r.report.groups.find((x) => x.branch)!;
      assert.equal(g.testsRun, false);
      assert.equal(existsSync(join(w.env["HOME"]!, "ran")), false, "no command may run beside installed malware");
      assert.equal(JSON.parse(show(dir, g.branch!, "package.json")).dependencies["mal-synthetic"], "^1.0.0");
    }
  });

  test("malware that another update removes is still not called fixed", async () => {
    const r = await bfFix(w, repos["carrier"]!, LOCKFILE);
    assert.equal(r.code, 1);
    const g = group(r);
    assert.deepEqual(summary(g), { "vuln-carrier": "fixed", "mal-synthetic": "skipped" }, r.stderr);
    assert.match(member(g, "mal-synthetic").notes.join(), /does not undo what its install did/);
  });

  test("--max keeps the runtime package of one lockfile over the development-only one of another", async () => {
    const r = await bfFix(w, repos["dev"]!, [...LOCKFILE, "--dry-run", "--max", "1"]);
    assert.deepEqual(r.report.groups.map((g) => g.package), ["tools/package-lock.json"], r.stderr);
    assert.deepEqual(r.report.notAttempted, ["vuln-a (package-lock.json)"]);
  });

  test("says that the list of exploited vulnerabilities, part of the order, could not be read", async () => {
    const r = await bfFix(w, repos["npm"]!, [...LOCKFILE, "--dry-run"]);
    assert.match(r.report.notes.join("\n"), /CISA KEV[\s\S]*part of the order fixes are tried in/, r.stderr);
  });

  test("two lockfiles make two groups; --max counts packages over both", async () => {
    const dir = repos["two"]!;
    const plan = await bfFix(w, dir, [...LOCKFILE, "--dry-run"]);
    assert.deepEqual(plan.report.groups.map((g) => g.package), ["package-lock.json", "tools/package-lock.json"]);
    const r = await bfFix(w, dir, [...LOCKFILE, "--max", "1"]);
    assert.equal(r.code, 1);
    assert.equal(r.report.groups.length, 1);
    assert.equal(r.report.notAttempted.length, 1);
    const all = await bfFix(w, dir, LOCKFILE);
    assert.equal(all.code, 0, all.stderr);
    assert.equal(new Set(all.report.groups.map((g) => g.branch)).size, 2);
  });

  test("only lockfile is a known group", async () => {
    const r = await bfFix(w, repos["npm"]!, ["--group", "everything"]);
    assert.equal(r.code, 2);
    assert.match(r.stderr, /--group must be lockfile/);
  });

  test("pnpm: overrides and raised ranges end up in one branch", { skip: pnpm }, async () => {
    const dir = repos["pnpm"]!;
    const r = await bfFix(w, dir, LOCKFILE);
    const g = group(r);
    assert.deepEqual(summary(g), { "vuln-a": "fixed", "vuln-climb": "fixed", "vuln-nofix": "skipped" }, r.stderr);
    const m = JSON.parse(show(dir, g.branch!, "package.json"));
    assert.equal(m.dependencies["vuln-a"], "^1.0.1");
    // vuln-nofix is there already, so the smallest fixed version adds no finding.
    assert.equal(m.dependencies["vuln-climb"], "^1.0.1");
    assert.deepEqual(m.pnpm, { overrides: { "vuln-a@>=1.0.0 <1.0.1": "~1.0.1" } });
  });

  test("pull requests: one per lockfile, replaced when main moves, never against a person", async () => {
    const dir = repos["prs"]!;
    const bare = join(temp(), "remote.git");
    git(dir, "init", "-q", "--bare", "-b", "main", bare);
    git(dir, "remote", "add", "origin", bare);
    git(dir, "push", "-q", "origin", "main");
    const gh = await startGithub();
    gh.repo = bare;
    const env = { BF_GITHUB_API_URL: gh.url, GITHUB_TOKEN: ["gh", "p_"].join("") + "Zx9".repeat(12) };
    const run = (...more: string[]): Promise<FixRun> => bfFix(w, dir, [...LOCKFILE, "--open-pr", "--repo", "acme/widgets", ...more], env);
    const writes = (): string[] => gh.requests.splice(0).filter((x) => x.method !== "GET").map((x) => `${x.method} ${x.path.replace("/repos/acme/widgets", "")}`);
    const move = (text: string): string => {
      git(dir, "commit", "-q", "--allow-empty", "-m", text);
      git(dir, "push", "-q", "origin", "main");
      return git(dir, "rev-parse", "main");
    };
    const states = (): unknown[] => gh.pulls.map((p) => p["state"]);
    try {
      const first = group(await run());
      assert.equal(first.pullRequest!.number, 1, JSON.stringify(first.pullRequest));
      const body = String(gh.pulls[0]!["body"]);
      assert.match(body.split("\n")[0]!, /Tests not run/);
      assert.match(body, /## Still open\n\n- `vuln-nofix`/);
      assert.match(String(gh.requests.find((x) => x.method === "POST")!.body!["title"]), /^Update 2 packages in `?package-lock\.json`? \(2 advisories\)$/);
      assert.deepEqual(writes(), ["POST /pulls"]);

      const again = group(await run());
      assert.deepEqual([again.pullRequest!.number, again.pullRequest!.reused, again.pullRequest!.error], [1, true, undefined]);
      assert.deepEqual(writes(), []);

      // Main moves: a new pull request, and only then is the old one closed.
      const older = git(dir, "rev-parse", "main");
      move("moved on");
      const second = group(await run());
      assert.equal(second.pullRequest!.number, 2, JSON.stringify(second));
      assert.deepEqual(writes(), ["POST /pulls", "POST /issues/1/comments", "PATCH /pulls/1"]);
      assert.deepEqual(states(), ["closed", "open"]);
      assert.equal(git(bare, "rev-parse", first.branch!), first.commit, "the old branch is not deleted");
      assert.notEqual(second.branch, first.branch);
      const settled = group(await run());
      assert.deepEqual([settled.pullRequest!.number, settled.pullRequest!.reused], [2, true], "closing the old one is not a refusal by a person");
      assert.deepEqual(writes(), []);

      // An older checkout does not replace the newer pull request.
      const stale = group(await run("--base", older));
      assert.deepEqual([stale.status, stale.reasonCode], ["skipped", "stale-base"]);

      // A person adds a commit: hands off.
      const extra = git(dir, "commit-tree", `${second.commit}^{tree}`, "-p", second.commit!, "-m", "by a person");
      git(dir, "push", "-q", "origin", `${extra}:refs/heads/${second.branch}`);
      move("moved again");
      const held = await run();
      assert.equal(held.code, 1);
      assert.deepEqual([group(held).status, group(held).reasonCode, group(held).pullRequest!.number], ["skipped", "pr-modified", 2]);
      assert.deepEqual(writes(), []);
      assert.deepEqual(states(), ["closed", "open"]);
      assert.equal(git(bare, "rev-parse", second.branch!), extra);

      // Closed by a person: final for these advisories, whatever main does.
      Object.assign(gh.pulls[1]!, { state: "closed", closed_at: "2026-02-01T00:00:00Z" });
      const declined = group(await run());
      assert.deepEqual([declined.status, declined.reasonCode], ["skipped", "declined"]);
      assert.match(declined.pullRequest!.error!, /closed before without being merged/);
      assert.deepEqual(writes(), []);

      // Merged and then reverted: the same advisories are back, so it is offered again.
      gh.pulls[1]!["merged_at"] = "2026-02-01T00:00:00Z";
      const back = group(await run());
      assert.equal(back.pullRequest!.number, 3, JSON.stringify(back));
      assert.deepEqual(writes(), ["POST /pulls"]);

      // Someone else's pull request on our branch name is not ours to reuse or close.
      gh.login = "somebody-else";
      const foreign = await run();
      assert.equal(foreign.code, 1);
      assert.match(group(foreign).pullRequest!.error!, /made by fixer, not by this account/);
      assert.deepEqual(writes(), []);
      move("and again");
      const beside = group(await run());
      assert.equal(beside.pullRequest!.number, 4);
      assert.deepEqual(writes(), ["POST /pulls"], "the other account's pull request stays open");
    } finally {
      await gh.close();
    }
  });
});

describe("bf fix: pull requests in the way of another one", { concurrency: 4 }, () => {
  let w: World;
  let origin: string;
  let nested: string;

  before(async () => {
    w = await startWorld();
    origin = await project(w, { manager: "npm", files: { "package.json": pkg({ "vuln-a": "^1.0.0", "vuln-wide": "1.0.0", "vuln-nofix": "1.0.0" }) } });
    const files = Object.fromEntries(["package.json", "package-lock.json", ".npmrc"].map((f) => [`tools/${f}`, show(origin, "main", f)]));
    nested = await project(w, { manager: "npm", files: { "package.json": pkg({ "vuln-a": "^1.0.0" }), ...files } });
    w.registry.late = true;
  });
  after(async () => {
    await w.close();
    cleanup();
  });

  /** A clone of its own for every test, with a bare remote and a GitHub stand-in. */
  async function setup(from: string): Promise<{ dir: string; bare: string; gh: GithubStub; run: (...args: string[]) => Promise<FixRun>; writes: () => string[] }> {
    const bare = join(temp(), "remote.git");
    git(from, "clone", "-q", "--bare", "--no-hardlinks", from, bare);
    const dir = join(temp(), "repo");
    git(from, "clone", "-q", bare, dir);
    git(dir, "config", "user.name", "Test Person");
    git(dir, "config", "user.email", "test@example.invalid");
    const gh = await startGithub();
    gh.repo = bare;
    const env = { BF_GITHUB_API_URL: gh.url, GITHUB_TOKEN: ["gh", "p_"].join("") + "Zx9".repeat(12) };
    return { dir, bare, gh, run: (...args) => bfFix(w, dir, ["--open-pr", "--repo", "acme/widgets", ...args], env), writes: () => gh.requests.splice(0).filter((x) => x.method !== "GET").map((x) => `${x.method} ${x.path.replace("/repos/acme/widgets", "")}`) };
  }
  const BOTH = [LOCKFILE, ["--package", "vuln-a"]];

  test("a checkout that lacks the merged fix is told to update, not given a second pull request", async () => {
    for (const mode of BOTH) {
      const { dir, gh, run, writes } = await setup(origin);
      try {
        const g = group(await run(...mode));
        assert.equal(g.pullRequest!.number, 1, JSON.stringify(g));
        writes();
        const squash = git(dir, "commit-tree", `${g.commit}^{tree}`, "-p", "main", "-m", "squash");
        git(dir, "push", "-q", "origin", `${squash}:refs/heads/main`, `:refs/heads/${g.branch}`);
        Object.assign(gh.pulls[0]!, { state: "closed", closed_at: "2026-01-02T00:00:00Z", merged_at: "2026-01-02T00:00:00Z", merge_commit_sha: squash });
        const again = group(await run(...mode));
        assert.deepEqual([again.status, again.reasonCode], ["skipped", "stale-base"], mode.join(" "));
        assert.match(again.reasons[0]!, /#1 was merged into main.*update the checkout/);
        assert.deepEqual(writes(), []);
        // With the merge in the checkout, and the fix taken back since, it is offered again.
        git(dir, "fetch", "-q", "origin");
        git(dir, "reset", "-q", "--hard", "origin/main");
        git(dir, "revert", "--no-edit", "HEAD");
        const reverted = git(dir, "rev-parse", "HEAD");
        git(dir, "push", "-q", "origin", "main");
        git(dir, "commit", "-q", "--allow-empty", "-m", "more");
        git(dir, "push", "-q", "origin", "main");
        if (mode === LOCKFILE) assert.equal(group(await run(...mode, "--base", reverted)).pullRequest!.number, 2, "behind the tip, but it has the merge");
      } finally {
        await gh.close();
      }
    }
  });

  test("other options do not open a second pull request for the lockfile", async () => {
    const { dir, bare, gh, run, writes } = await setup(origin);
    try {
      const first = group(await run(...LOCKFILE));
      writes();
      // Nothing else is selected: it is the same pull request.
      const same = group(await run(...LOCKFILE, "--max", "50"));
      assert.deepEqual([same.branch, same.pullRequest!.number, same.pullRequest!.reused, same.pullRequest!.error], [first.branch, 1, true, undefined]);
      for (const other of [["--max", "1"], ["--allow-major"]]) {
        const g = group(await run(...LOCKFILE, ...other));
        assert.deepEqual([g.status, g.reasonCode, g.pullRequest!.number], ["skipped", "pr-open", 1], other.join(" "));
      }
      assert.deepEqual(writes(), []);
      // Another selection from the same options replaces it, for example when an advisory is new.
      git(dir, "commit", "-q", "--allow-empty", "-m", "moved on");
      git(dir, "push", "-q", "origin", "main");
      const next = group(await run(...LOCKFILE, "--max", "50"));
      assert.equal(next.pullRequest!.number, 2, JSON.stringify(next));
      assert.deepEqual(gh.pulls.map((p) => p["state"]), ["closed", "open"]);
      writes();
      // A commit by a person on the branch for this very state.
      const extra = git(dir, "commit-tree", `${next.commit}^{tree}`, "-p", next.commit!, "-m", "by a person");
      git(dir, "push", "-q", "origin", `${extra}:refs/heads/${next.branch}`);
      const held = group(await run(...LOCKFILE));
      assert.deepEqual([held.status, held.reasonCode, held.pullRequest!.number], ["skipped", "pr-modified", 2]);
      assert.deepEqual(writes(), []);
      assert.equal(git(bare, "rev-parse", next.branch!), extra);
    } finally {
      await gh.close();
    }
  });

  test("a renamed repository is recognized under its new name", async () => {
    for (const mode of BOTH) {
      const { gh, run, writes } = await setup(origin);
      try {
        gh.fullName = "acme/new-name";
        assert.equal(group(await run(...mode)).pullRequest!.number, 1);
        const again = group(await run(...mode));
        assert.deepEqual([again.pullRequest!.reused, again.pullRequest!.error], [true, undefined]);
        Object.assign(gh.pulls[0]!, { state: "closed", closed_at: "2026-01-02T00:00:00Z" });
        writes();
        assert.equal(group(await run(...mode)).reasonCode, "declined");
        assert.deepEqual(writes(), []);
      } finally {
        await gh.close();
      }
    }
  });

  test("a pull request that a person closes while the fix is built stays closed", async () => {
    for (const mode of BOTH) {
      const { gh, run, writes } = await setup(origin);
      try {
        await run(...mode);
        writes();
        let lists = 0;
        gh.intercept = (method, path) => {
          if (method === "GET" && path.includes("/pulls?") && ++lists === 2) Object.assign(gh.pulls[0]!, { state: "closed", closed_at: "2026-01-02T00:00:00Z" });
        };
        const g = group(await run(...mode));
        assert.deepEqual([g.status, g.reasonCode], ["fixed", "declined"], JSON.stringify(g));
        assert.match(g.pullRequest!.error!, /closed before without being merged/);
        assert.deepEqual(writes(), []);
      } finally {
        await gh.close();
      }
    }
  });

  test("when GitHub does not answer for one lockfile, the other one is still done and reported", async () => {
    const { gh, run } = await setup(nested);
    try {
      let lists = 0;
      gh.intercept = (_method, path) => (path.includes("/pulls?") && ++lists === 1 ? 502 : undefined);
      const r = await run(...LOCKFILE);
      assert.equal(r.code, 1);
      const [a, b] = r.report.groups as [FixGroupResult, FixGroupResult];
      assert.deepEqual([a.status, b.status], ["skipped", "fixed"], r.stderr);
      assert.match(a.pullRequest!.error!, /cannot list pull requests \(HTTP 502\)/);
      assert.equal(b.pullRequest!.number, 1);
      assert.ok(existsSync(join(r.report.root, r.report.reportPath!)));
    } finally {
      await gh.close();
    }
  });

  test("what --max leaves out is in the pull request", async () => {
    const { gh, run } = await setup(origin);
    try {
      const r = await run(...LOCKFILE, "--max", "1");
      const g = group(r);
      assert.equal(g.notAttempted!.length, 1);
      const body = String(gh.pulls[0]!["body"]);
      assert.match(body, new RegExp(`## Still open[^#]*\`${g.notAttempted![0]!.package}\`[^#]*left out by --max`));
    } finally {
      await gh.close();
    }
  });
});

describe("bf fix: releases between two runs", () => {
  let w: World;
  let dir: string;
  /** Empties the cache as a day would, except for the record of the commits this tool made. */
  const nextDay = (all = false): void => {
    const cache = w.env["BF_CACHE_DIR"]!;
    for (const n of readdirSync(cache)) if (all || n !== "made") rmSync(join(cache, n), { recursive: true, force: true });
  };
  const one = async (args: string[], env = {}): Promise<FixGroupResult> => group(await bfFix(w, dir, args, env));
  const locked = (ref: string): string => JSON.parse(show(dir, ref, "package-lock.json")).packages["node_modules/vuln-daily"].version;

  before(async () => {
    w = await startWorld();
    dir = await project(w, { manager: "npm", files: { "package.json": pkg({ "vuln-daily": "^1.0.0" }) } });
    w.registry.late = true;
  });
  after(async () => {
    await w.close();
    cleanup();
  });

  test("the branch of an earlier run is checked again and reused, unless something is wrong with it", async () => {
    const modes = [[], LOCKFILE];
    const first = [await one(modes[0]!), await one(modes[1]!)];
    const made = join(w.env["BF_CACHE_DIR"]!, "made");
    w.registry.newest = true;
    nextDay();
    for (const [i, mode] of modes.entries()) {
      const r = await one(mode);
      assert.deepEqual([r.status, r.branch, r.commit, r.branchReused], ["fixed", first[i]!.branch, first[i]!.commit, true], r.reasons.join());
      assert.match(r.notes.join(), /Newer releases came out/);
      assert.deepEqual((r.members?.[0] ?? r).versionsAfter, { "package-lock.json": ["1.0.1"] });
      assert.equal(r.edits[0]!.to, "^1.0.1");
      assert.equal(locked(r.branch!), "1.0.1");
    }
    // Without the record it could be anybody's commit.
    renameSync(made, `${made}-away`);
    for (const mode of modes) assert.deepEqual((({ status, reasonCode }) => [status, reasonCode])(await one(mode)), ["skipped", "branch-taken"]);
    renameSync(`${made}-away`, made);
    // The version in the branch turns out to be vulnerable itself.
    w.recalled = true;
    nextDay();
    for (const mode of modes) assert.deepEqual((({ status, reasonCode }) => [status, reasonCode])(await one(mode)), ["skipped", "branch-taken"]);
    for (const f of first) assert.equal(git(dir, "rev-parse", f.branch!), f.commit);
    w.recalled = false;
  });

  test("on another machine, the open pull request of this account vouches for the commit", async () => {
    w.registry.newest = false;
    nextDay(true);
    git(dir, "commit", "-q", "--allow-empty", "-m", "moved on");
    const bare = join(temp(), "remote.git");
    git(dir, "init", "-q", "--bare", "-b", "main", bare);
    git(dir, "remote", "add", "origin", bare);
    git(dir, "push", "-q", "origin", "main");
    const gh = await startGithub();
    gh.repo = bare;
    const env = { BF_GITHUB_API_URL: gh.url, GITHUB_TOKEN: ["gh", "p_"].join("") + "Zx9".repeat(12) };
    const args = [...LOCKFILE, "--open-pr", "--repo", "acme/widgets"];
    try {
      const a = await one(args, env);
      assert.equal(a.pullRequest!.number, 1, JSON.stringify(a));
      git(dir, "branch", "-q", "-D", a.branch!);
      w.registry.newest = true;
      nextDay(true);
      gh.requests.splice(0);
      const b = await one(args, env);
      assert.deepEqual([b.status, b.commit, b.pullRequest!.number, b.pullRequest!.reused, b.pullRequest!.error], ["fixed", a.commit, 1, true, undefined], b.reasons.join());
      assert.deepEqual(gh.requests.filter((x) => x.method !== "GET"), []);
      // Another account's pull request does not.
      git(dir, "branch", "-q", "-D", a.branch!);
      nextDay(true);
      gh.login = "somebody-else";
      const c = await one(args, env);
      assert.deepEqual([c.status, c.reasonCode], ["skipped", "branch-taken"]);
    } finally {
      await gh.close();
    }
  });
});
