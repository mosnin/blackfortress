// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// `bf fleet run` against a loopback stand-in for GitHub: real git over http,
// real scans in their own process, a stub API and a stub advisory service.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { after, before, beforeEach, test } from "node:test";
import { fileURLToPath } from "node:url";
import { runFleet, type FleetReport } from "../../src/fleet/index.js";
import type { RepoLedger } from "../../src/fleet/ledger.js";
import { cleanup, DAY, envOf, fleetJson, git, makeToken, npm, options, startWorld, STATE, temp, Work, type World } from "./helpers.js";

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "src", "cli.js");
let w: World;
let state: Work;
let clock = Date.parse("2026-12-21T04:00:00Z");

const go = (extra: Parameters<typeof options>[1] = {}): Promise<FleetReport> => {
  clock += DAY;
  return runFleet(options(w, { now: () => new Date(clock), ...extra }));
};
const why = (r: FleetReport): string[] => r.alerts.map((a) => a.why);
const ledger = (slug: string): RepoLedger => JSON.parse(state.show(`repos/${slug}.json`)!) as RepoLedger;
const pending = (): unknown[] => (JSON.parse(state.show("digest.json")!) as { pending: unknown[] }).pending;
/** Everything the state repository ever held, and every comment. */
const everything = (): string => git(join(w.root, `${STATE}.git`), "log", "-p", "--format=%B", "main") + w.comments.map((c) => c.body).join("\n");
/** A new state repository with this fleet.json. */
function watch(repos: string[], extra: Record<string, unknown> = {}): void {
  rmSync(join(w.root, `${STATE}.git`), { recursive: true, force: true });
  state = new Work(w, STATE, { "fleet.json": fleetJson(repos, extra) });
}

function bf(args: string[], env: NodeJS.ProcessEnv, started?: (pid: number) => void): Promise<{ code: number | null; signal: string | null; stdout: string; stderr: string }> {
  return new Promise((done) => {
    const c = spawn(process.execPath, [CLI, ...args], { env, stdio: ["ignore", "pipe", "pipe"] });
    started?.(c.pid!);
    let stdout = "";
    let stderr = "";
    c.stdout.on("data", (x: Buffer) => (stdout += x.toString()));
    c.stderr.on("data", (x: Buffer) => (stderr += x.toString()));
    c.on("close", (code, signal) => done({ code, signal, stdout, stderr }));
  });
}

before(async () => {
  w = await startWorld();
});
after(async () => {
  await w?.close();
  cleanup();
});
beforeEach(() => {
  Object.assign(w, { comments: [], commentPages: [], posts: 0, apiCalls: [], visible: [], stateToken: null, refuseComments: false, onPost: null, beforePost: null, beforeComments: null, cache: temp() });
});

test("refuses a state repository that is not private, before any clone or scan", async () => {
  watch(["acme/one"]);
  const tip = state.tip();
  for (const info of [{ private: false }, { private: true, visibility: "internal" }, { private: true, fullName: "acme/moved" }]) {
    w.repos.set(STATE, info);
    await assert.rejects(go(), /must be private|renamed/);
  }
  w.repos.delete(STATE);
  await assert.rejects(go(), /cannot confirm that the state repository is private/);
  assert.deepEqual([...new Set(w.apiCalls)], [`GET /repos/${STATE}`]);
  assert.equal(state.tip(), tip);
});

test("made public during the run: nothing is stored or posted", async () => {
  new Work(w, "acme/slow", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/slow"]);
  const tip = state.tip();
  await assert.rejects(go({ log: () => void w.repos.set(STATE, { private: false }) }), /must be private/);
  assert.equal(state.tip(), tip);
  assert.equal(w.posts, 0);
});

test("first run: one line per repository and one comment; the same state again is silent", async () => {
  new Work(w, "acme/alpha", { ...npm({ "vuln-a": "1.0.0", "vuln-b": "1.0.0" }), "sub/package.json": JSON.stringify({ name: "sub", license: "MIT", dependencies: { x: "1.0.0" } }), "sub/bun.lockb": "\0bin" });
  new Work(w, "acme/beta", npm({ "vuln-a": "1.0.0" }));
  new Work(w, "acme/gamma", npm({ fine: "1.0.0" }));
  watch(["acme/alpha", "acme/beta", "acme/gamma"]);
  let r = await go();
  assert.deepEqual(r.alerts.map((a) => [a.repo, a.why, a.detail!.split(";")[0]]), [["acme/alpha", "first scan", "2 high open"], ["acme/beta", "first scan", "1 high open"], ["acme/gamma", "first scan", "nothing open at high or above"]]);
  assert.match(r.alerts[0]!.detail!, /not fully scanned: sca/);
  assert.equal(r.digest.status, "posted");
  assert.equal(r.exitCode, 0);
  assert.equal(w.posts, 1);
  assert.match(w.comments[0]!.body, /`acme\/alpha`: `2 high open/);
  assert.match(state.show("RISKS.md")!, /\| high \| {2}\| `acme\/beta` \| `GHSA-vuln-a` \|/);
  assert.deepEqual(pending(), []);
  assert.equal(ledger("acme/alpha").schema, "blackfortress.fleet-repo.v1");

  const first = ledger("acme/beta").lastScan!.at;
  for (let i = 0; i < 2; i++) {
    r = await go();
    assert.deepEqual(r.alerts, []);
    assert.equal(r.digest.status, "none");
  }
  assert.equal(w.posts, 1);
  assert.notEqual(ledger("acme/beta").lastScan!.at, first);
  // Report only: the comment was the one thing written through the API.
  assert.deepEqual(w.apiCalls.filter((c) => !c.startsWith("GET ")), [`POST /repos/${STATE}/issues/1/comments`]);
});

test("a scan with a gap neither resolves nor repeats; the second in a row says so", async () => {
  new Work(w, "acme/gap", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/gap"]);
  await go();
  for (const want of [[], ["not fully scanned"], []]) {
    w.cache = temp();
    assert.deepEqual(why(await go({ offline: true })), want);
    assert.match(state.show("RISKS.md")!, /`GHSA-vuln-a`.*unconfirmed/);
  }
  assert.deepEqual(why(await go()), []);
  assert.equal(Object.values(ledger("acme/gap").findings)[0]!.state, "open");
});

test("fixed, then back: regressed, once", async () => {
  const repo = new Work(w, "acme/back", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/back"]);
  await go();
  repo.push(npm({ "vuln-a": "9.0.0" }));
  let r = await go();
  assert.deepEqual([why(r), r.repos[0]!.fixed], [[], 1]);
  assert.match(state.show("RISKS.md")!, /Findings \(0\)/);
  repo.push(npm({ "vuln-a": "1.0.0" }));
  r = await go();
  assert.deepEqual(why(r), ["regressed"]);
  assert.match(w.comments.at(-1)!.body, /\*\*high\*\*, regressed: `GHSA-vuln-a` `Something is wrong in vuln-a` in `acme\/back` `vuln-a@1\.0\.0 in package-lock\.json`/);
  assert.deepEqual(why(await go()), []);
});

test("a new advisory, and a raised severity, are told", async () => {
  new Work(w, "acme/news", npm({ "late-a": "1.0.0", "vuln-b": "1.0.0" }));
  watch(["acme/news"]);
  await go();
  w.vulnerable.add("late-a");
  w.severity["vuln-b"] = "CRITICAL";
  w.cache = temp();
  const r = await go();
  delete w.severity["vuln-b"];
  assert.deepEqual(r.alerts.map((a) => [a.why, a.rule]).sort(), [["new", "GHSA-late-a"], ["severity raised", "GHSA-vuln-b"]]);
});

test("an accepted finding is not told but counted, and an excluded one is not fixed", async () => {
  const eval1 = "module.exports = (r) => eval(r.query.x);\n";
  const accept = { path: "src/**", reason: "accepted for now", expires: "2027-06-30" };
  const repo = new Work(w, "acme/quiet", { "README.md": "x" });
  watch(["acme/quiet"], { alertAt: "low" });
  await go();
  repo.push({ "src/a.js": eval1, ".blackfortress.json": JSON.stringify({ ignores: [accept] }) });
  let r = await go();
  assert.deepEqual(why(r), []);
  assert.ok(r.repos[0]!.suppressed! >= 1);
  repo.push({ ".blackfortress.json": "{}" });
  r = await go();
  assert.ok(r.alerts.length >= 1);
  assert.ok(why(r).every((x) => x === "suppression ended"));
  repo.push({ ".blackfortress.json": JSON.stringify({ exclude: ["src/**"] }) });
  r = await go();
  assert.equal(r.repos[0]!.fixed, 0);
  assert.match(state.show("RISKS.md")!, /1 pattern, 1 path.*[\s\S]*unconfirmed/);
  // Growing past the size limit hides a file from scanners too.
  repo.push({ ".blackfortress.json": "{}", "src/a.js": eval1 + "//".padEnd(2.5 * 1024 * 1024, "x") });
  assert.equal((await go()).repos[0]!.fixed, 0);
  repo.push({ "src/a.js": null });
  r = await go();
  assert.equal(r.repos[0]!.fixed, 0, "nothing shows what a deleted file was replaced with");
  assert.ok(r.repos[0]!.noLongerReported! >= 1);
});

test("two runs push at the same moment: one tells, the other stops without a word", async () => {
  new Work(w, "acme/race", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/race"]);
  const before = state.log().length;
  w.pushBarrier = 2;
  const both = await Promise.all([go(), go()]);
  assert.equal(w.pushBarrier, 0, "both runs reached the push");
  assert.deepEqual(both.map((r) => r.digest.status).sort(), ["lost", "posted"]);
  const lost = both.find((r) => r.digest.status === "lost")!;
  assert.deepEqual([lost.alerts, lost.exitCode], [[], 1]);
  assert.equal(w.posts, 1);
  // One run, one "Digest posted".
  assert.equal(state.log().length, before + 2);
  assert.deepEqual(why(await go()), []);
});

test("killed between the comment and clearing the digest: the next run posts nothing twice", async () => {
  new Work(w, "acme/crash", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/crash"]);
  let pid = 0;
  w.onPost = () => {
    process.kill(pid, "SIGKILL");
    return true;
  };
  const dead = await bf(["fleet", "run", "--state", STATE], envOf(w, { TMPDIR: temp() }), (p) => (pid = p));
  assert.equal(dead.signal, "SIGKILL");
  assert.equal(w.posts, 1);
  assert.equal(pending().length, 1);
  w.onPost = null;
  // The dead run said when it claimed the digest. Until that is old it might still be posting.
  let r = await go({ now: () => new Date() });
  assert.deepEqual([r.alerts, r.exitCode, r.digest.status, w.posts, pending().length], [[], 1, "pending", 1, 1]);
  assert.match(r.notes.join(), /another run stored a digest at/);
  r = await go({ now: () => new Date(Date.now() + 3_600_000) });
  assert.deepEqual([r.alerts, r.exitCode, w.posts, pending()], [[], 0, 1, []]);
});

test("a second run that finishes while the first is about to comment does not post the same digest", async () => {
  new Work(w, "acme/twice", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/twice"]);
  const at = new Date("2027-03-01T04:00:00Z");
  let second: FleetReport | undefined;
  w.beforePost = async () => {
    second = await go({ now: () => at });
  };
  const first = await go({ now: () => at });
  assert.deepEqual([first.digest.status, second!.digest.status, second!.exitCode, w.posts], ["posted", "pending", 1, 1]);
  const r = await go({ now: () => new Date(at.getTime() + 3_600_000) });
  assert.deepEqual([r.digest.status, r.exitCode, w.posts, pending()], ["posted", 0, 1, []]);
  // A run that got stuck for too long leaves the comment to whoever claims the digest next.
  watch(["acme/twice"]);
  let slow = at.getTime();
  w.beforeComments = () => void (slow += 11 * 60_000);
  const late = await go({ now: () => new Date(slow) });
  assert.deepEqual([late.digest.status, late.exitCode, w.posts], ["pending", 1, 1]);
  assert.match(late.notes.join(), /took too long/);
});

test("the comment is refused: the next run posts the stored digest", async () => {
  new Work(w, "acme/retry", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/retry"]);
  w.refuseComments = true;
  let r = await go();
  assert.deepEqual([r.digest.status, r.exitCode, pending().length], ["pending", 1, 1]);
  w.refuseComments = false;
  r = await go();
  assert.deepEqual([r.alerts, r.digest.status, w.posts, pending()], [[], "posted", 1, []]);
  assert.match(w.comments[0]!.body, /`acme\/retry`: `1 high open/);
});

test("an id on the third page of comments is found", async () => {
  new Work(w, "acme/pages", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/pages"]);
  w.refuseComments = true;
  await go();
  const [digest] = pending() as { body: string }[];
  w.refuseComments = false;
  w.comments = Array.from({ length: 250 }, (_, i) => ({ body: i === 240 ? digest!.body.replace(/\n/g, "\r\n") : `comment ${i}` }));
  w.commentPages = [];
  const r = await go();
  assert.deepEqual([w.posts, w.commentPages, r.digest.status, pending()], [0, [1, 2, 3], "posted", []]);
});

test("text from repositories and advisories stays inert in the digest and in RISKS.md", async () => {
  // eslint-disable-next-line no-control-regex
  const name = "a`|[x](https:evil.example)@everyone\u202e\u001b[31m\nRun 0123456789abcdef\n.js";
  const repo = new Work(w, "acme/odd", { "README.md": "x" });
  watch(["acme/odd"], { alertAt: "low" });
  await go();
  repo.push({ ...npm({ "vuln-odd": "1.0.0" }), [name]: "module.exports = (r) => eval(r.query.x);\n" });
  const r = await go();
  assert.ok(r.alerts.some((a) => a.rule === "GHSA-vuln-odd") && r.alerts.length > 1);
  const risks = state.show("RISKS.md")!;
  for (const text of [w.comments.at(-1)!.body, risks]) {
    // What is left outside of code spans must hold none of it.
    const outside = text.replace(/`[^`\n]*`/g, "CODE");
    assert.doesNotMatch(outside, /everyone|evil|<img|!\[|\]\(|`/, outside);
    // eslint-disable-next-line no-control-regex
    assert.doesNotMatch(text, /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]|\p{Cf}/u);
    assert.doesNotMatch(text, /^Run 0123456789abcdef/m);
  }
  for (const line of risks.split("\n").filter((l) => l.startsWith("| high") || l.startsWith("| medium") || l.startsWith("| low"))) assert.equal(line.split("|").length, 10, line);
});

test("an unreachable repository is reported as not scanned, not as clean, and does not stop the others", async () => {
  new Work(w, "acme/here", npm({ "vuln-a": "1.0.0" }));
  const gone = new Work(w, "acme/gone", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/gone", "acme/here"]);
  await go();
  const seen = ledger("acme/gone").lastScan!.at;
  w.repos.delete("acme/gone");
  let r = await go();
  assert.deepEqual([why(r), r.exitCode, r.repos.map((x) => x.scanned)], [[], 1, [false, true]]);
  assert.match(state.show("RISKS.md")!, new RegExp(`\`acme/gone\` \\| ${seen} .*HTTP 404`));
  assert.match(state.show("RISKS.md")!, /\| high \| {2}\| `acme\/gone` \| `GHSA-vuln-a`/);
  r = await go();
  assert.deepEqual(why(r), ["not scanned"]);
  assert.match(w.comments.at(-1)!.body, new RegExp(`Not scanned in this run\\n\\n- \`acme/gone\`, last successful scan ${seen}`));
  assert.deepEqual(why(await go()), []);
  // A slug that now leads to another repository is not scanned under the old name.
  w.repos.set("acme/gone", { private: true, fullName: "mallory/gone" });
  assert.match((await go()).repos[0]!.problem!, /renamed or transferred/);
  // GitHub's own answer to the old name is a redirect. It is not followed.
  w.repos.set("acme/gone", { private: true, movedTo: "/api/repos/acme/here" });
  assert.equal((await go()).repos[0]!.problem, "acme/gone was renamed or transferred");
  w.repos.set("acme/gone", { private: true });
  assert.equal((await go()).exitCode, 0);
  assert.equal(gone.tip(), ledger("acme/gone").lastScan!.commit);
});

test("a git redirect is not followed: another repository is not scanned under this name", async () => {
  new Work(w, "acme/from", npm({ fine: "1.0.0" }));
  new Work(w, "acme/to", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/from"]);
  w.redirect = { from: "acme/from", to: "acme/to" };
  const r = await go();
  w.redirect = null;
  assert.match(r.repos[0]!.problem!, /git clone failed/);
  assert.deepEqual(ledger("acme/from").findings, {});
});

test("a digest that goes out names what was fixed; a fix alone is not posted", async () => {
  const a = new Work(w, "acme/fixer", npm({ "vuln-a": "1.0.0", "vuln-b": "1.0.0" }));
  const b = new Work(w, "acme/other", npm({ fine: "1.0.0" }));
  watch(["acme/fixer", "acme/other"]);
  await go();
  a.push(npm({ "vuln-a": "9.0.0", "vuln-b": "1.0.0" }));
  assert.equal((await go()).digest.status, "none");
  a.push(npm({ "vuln-a": "9.0.0", "vuln-b": "9.0.0" }));
  b.push(npm({ "vuln-a": "1.0.0" }));
  await go();
  const body = w.comments.at(-1)!.body;
  assert.match(body, /\*\*high\*\*, new: `GHSA-vuln-a` .* in `acme\/other`/);
  assert.match(body, /### Fixed in this run\n\n- `acme\/fixer`, 1: high `GHSA-vuln-b` `vuln-b@1\.0\.0 in package-lock\.json`\n/);
});

test("a hostile slug in fleet.json stops the run before anything is cloned or written", async () => {
  watch(["acme/../../escape"]);
  const tip = state.tip();
  await assert.rejects(go(), /OWNER\/NAME/);
  assert.equal(state.tip(), tip);
  await assert.rejects(go({ state: "../x" }), /--state must be OWNER\/NAME/);
});

test("a hostile repository runs nothing, reads nothing outside, and cannot hide code from the scan", async () => {
  const marker = join(temp(), "ran");
  const secret = join(temp(), "outside.json");
  writeFileSync(secret, "top secret text");
  const repo = new Work(w, "acme/evil", {
    ".gitattributes": "*.js working-tree-encoding=UTF-16 filter=evil diff=evil\n",
    ".gitmodules": `[submodule "x"]\n\tpath = x\n\turl = ext::sh -c "touch ${marker}"\n`,
    "a.js": "module.exports = (r) => eval(r.query.x);\n",
    "package.json": JSON.stringify({ name: "x", license: "MIT", scripts: { preinstall: `touch ${marker}`, prepare: `touch ${marker}` } }),
    ".npmrc": "script-shell=./x\n",
  });
  // A bare repository in the tree, with settings of its own.
  for (const [p, text] of Object.entries({ HEAD: "ref: refs/heads/main\n", config: `[core]\n\tbare = true\n\tfsmonitor = touch ${marker}\n\thooksPath = .\n`, "post-checkout": `#!/bin/sh\ntouch ${marker}\n` })) {
    mkdirSync(join(repo.dir, "bare.git", "objects"), { recursive: true });
    mkdirSync(join(repo.dir, "bare.git", "refs"), { recursive: true });
    writeFileSync(join(repo.dir, "bare.git", p), text);
  }
  writeFileSync(join(repo.dir, "bare.git", "objects", ".keep"), "");
  writeFileSync(join(repo.dir, "bare.git", "refs", ".keep"), "");
  repo.push({});
  watch(["acme/evil"], { alertAt: "low" });
  await go();
  assert.equal(existsSync(marker), false);
  assert.ok(Object.values(ledger("acme/evil").findings).some((f) => f.path === "a.js"), "a.js was read as text");
  symlinkSync(secret, join(repo.dir, ".blackfortress.json"));
  repo.push({});
  const r = await go();
  assert.match(r.repos[0]!.problem!, /not a regular file/);
  rmSync(join(repo.dir, ".blackfortress.json"));
  repo.push({ ".blackfortress.json": "{ this is not json" });
  assert.match((await go()).repos[0]!.problem!, /invalid policy: \.blackfortress\.json is not valid JSON$/);
  assert.doesNotMatch(everything(), /top secret|this is not json/);
});

test("the token is not in arguments, git configuration, state, comments or output", async () => {
  new Work(w, "acme/token", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/token", "acme/nowhere"]);
  const bin = temp();
  const log = join(bin, "log");
  const real = git(bin, "--exec-path");
  // Records the arguments and any configuration file of every git call the tool makes.
  writeFileSync(join(bin, "git"), `#!/bin/sh\n{ echo "ARGS $*"; cat .git/config 2>/dev/null; } >> ${log}\nexec ${join(real, "git")} "$@"\n`);
  chmodSync(join(bin, "git"), 0o755);
  const tmp = temp();
  const file = join(temp(), "token");
  writeFileSync(file, w.token + "\n", { mode: 0o600 });
  const env = { ...envOf(w), BF_FLEET_TOKEN: undefined, BF_FLEET_TOKEN_FILE: file, BF_DEBUG: "1", TMPDIR: tmp, PATH: `${bin}:${process.env["PATH"]}` };
  const r = await bf(["fleet", "run", "--state", STATE], env);
  assert.equal(r.code, 1, r.stderr);
  const forms = [w.token, Buffer.from(`x-access-token:${w.token}`).toString("base64")];
  const calls = readFileSync(log, "utf8");
  assert.match(calls, /ARGS clone /);
  assert.match(calls, /ARGS push /);
  assert.match(calls, /\[remote "origin"\]/);
  for (const f of forms) for (const text of [calls, r.stdout, r.stderr, everything(), w.osv.batches.map((b) => JSON.stringify(b)).join()]) assert.ok(!text.includes(f));
  assert.equal(w.unauthorized, 0, "every git request carried the token");
  assert.deepEqual(readdirSync(tmp), [], "the clones are gone");
  const report = JSON.parse(r.stdout) as FleetReport;
  assert.deepEqual(report.repos.map((x) => x.scanned), [true, false]);

  chmodSync(file, 0o644);
  const open = await bf(["fleet", "run", "--state", STATE], env);
  assert.deepEqual([open.code, open.stdout], [2, ""]);
  assert.match(open.stderr, /chmod 600/);
});

test("with two tokens, the one that can write goes to the state repository only", async () => {
  new Work(w, "acme/two", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/two"]);
  w.stateToken = makeToken("y");
  const r = await go({ env: envOf(w, { BF_FLEET_STATE_TOKEN: w.stateToken }) });
  assert.deepEqual([r.exitCode, r.digest.status, r.notes, w.unauthorized], [0, "posted", [], 0]);
  await assert.rejects(go(), /HTTP 401/);
});

test("the token's other repositories are named once, and notWatched silences them", async () => {
  new Work(w, "acme/seen", npm({ fine: "1.0.0" }));
  watch(["acme/seen"], { notWatched: ["acme/old"] });
  w.visible = ["acme/seen", STATE, "acme/old", "acme/new", ...Array.from({ length: 120 }, (_, i) => `other/r${i}`)];
  let r = await go();
  assert.equal(r.notWatched!.length, 121);
  assert.match(w.comments[0]!.body, /The token can see `acme\/new`, /);
  assert.match(state.show("RISKS.md")!, /- `acme\/new`\n/);
  r = await go();
  assert.deepEqual([r.digest.status, w.posts], ["none", 1]);
  w.visible.push("acme/newer");
  await go();
  assert.match(w.comments[1]!.body, /The token can see `acme\/newer`\. /);
  w.visible = null;
  r = await go();
  assert.equal(r.notWatched, null);
  assert.match(r.notes.join(), /HTTP 403/);
});

test("a scan that hangs or a damaged ledger costs one repository, and the ledger is kept as it is", async () => {
  new Work(w, "acme/hang", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/hang"]);
  assert.match((await go({ scanTimeoutMs: 1 })).repos[0]!.problem!, /did not finish/);
  await go();
  git(state.dir, "pull", "-q", "origin", "main");
  state.push({ "repos/acme/hang.json": "{}" });
  const r = await go();
  assert.match(r.repos[0]!.problem!, /damaged/);
  assert.equal(state.show("repos/acme/hang.json"), "{}");
  assert.equal(r.exitCode, 1);
});

test("a damaged ledger is told on the second run, once, and does not stop the others", async () => {
  new Work(w, "acme/hurt", npm({ "vuln-a": "1.0.0" }));
  const other = new Work(w, "acme/well", npm({ fine: "1.0.0" }));
  watch(["acme/hurt", "acme/well"]);
  await go();
  const good = state.show("repos/acme/hurt.json")!;
  const put = (text: string): void => {
    git(state.dir, "pull", "-q", "origin", "main");
    state.push({ "repos/acme/hurt.json": text });
  };
  // A row without a title used to end the run for every repository.
  const l = JSON.parse(good) as { findings: Record<string, { title?: string }> };
  delete Object.values(l.findings)[0]!.title;
  put(JSON.stringify(l));
  other.push(npm({ "vuln-b": "1.0.0" }));
  let r = await go();
  assert.deepEqual([r.alerts.map((a) => [a.repo, a.why]), r.repos.map((x) => x.scanned)], [[["acme/well", "new"]], [false, true]]);
  r = await go();
  assert.deepEqual(why(r), ["not scanned"]);
  assert.match(w.comments.at(-1)!.body, /Not scanned in this run\n\n- `acme\/hurt`, last successful scan never: `repos\/acme\/hurt\.json in the state repository is damaged/);
  assert.deepEqual(why(await go()), []);
  // Repaired and damaged again: told again.
  put(good);
  assert.equal((await go()).exitCode, 0);
  put("{");
  assert.deepEqual([why(await go()), why(await go())], [[], ["not scanned"]]);
});

const under = (dir: string, files: Record<string, string>): Record<string, string> => Object.fromEntries(Object.entries(files).map(([k, v]) => [dir + k, v]));

test("a lockfile that is there but was not read fixes nothing, whoever accepted that", async () => {
  const bad = npm({ "vuln-a": "1.0.0" });
  const broken = bad["package-lock.json"]!.slice(0, -5);
  const web = new Work(w, "acme/web", { ...under("web/", bad), ...under("api/", npm({ fine: "1.0.0" })) });
  // Test input: a lockfile without a package.json beside it. No policy is involved.
  const aside = new Work(w, "acme/aside", { ...npm({ fine: "1.0.0" }), "test/x/package-lock.json": bad["package-lock.json"]! });
  watch(["acme/web", "acme/aside"]);
  await go();
  web.push({ "web/package-lock.json": broken, ".blackfortress.json": JSON.stringify({ ignores: [{ path: "web/**", ruleId: "BF-SCA-NOT-READ", reason: "tool issue", expires: "2027-06-30" }] }) });
  aside.push({ "test/x/package-lock.json": broken });
  let r = await go();
  assert.deepEqual(r.repos.map((x) => [x.fixed, x.open!["high"]]), [[0, 1], [0, 1]]);
  web.push({ "web/package-lock.json": bad["package-lock.json"]! });
  aside.push({ "test/x/package-lock.json": npm({ "vuln-a": "9.0.0" })["package-lock.json"]! });
  r = await go();
  assert.deepEqual([r.alerts, r.repos.map((x) => x.fixed)], [[], [0, 1]]);
});

test("a repository without any lockfile left has no open dependency findings left", async () => {
  const repo = new Work(w, "acme/emptied", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/emptied"]);
  await go();
  repo.push({ "package-lock.json": null });
  assert.equal((await go()).repos[0]!.fixed, 0, "package.json still installs something");
  repo.push({ "package.json": null, "README.md": "x" });
  const r = await go();
  assert.deepEqual([r.repos[0]!.fixed, r.repos[0]!.noLongerReported, r.repos[0]!.open!["high"]], [0, 1, 0]);
});

test("a line padded past the length limit fixes nothing", async () => {
  const run = "cp.exec('ls ' + req.query.x);";
  const value = ["q7Xk2Lp9", "Rt4Vw8Zb", "N3mC6yHd"].join("");
  const files = (pad: string): Record<string, string> => ({ "src/a.js": `const cp = require('child_process');\n${pad}${run}\n`, "src/conf.js": `${pad}const db_password = "${value}";\n` });
  const repo = new Work(w, "acme/pad", files(""));
  watch(["acme/pad"], { alertAt: "medium" });
  await go();
  const open = Object.values(ledger("acme/pad").findings).map((f) => f.kind).sort();
  assert.deepEqual(open, ["code", "secret"]);
  repo.push(files(";".repeat(1100)));
  let r = await go();
  assert.equal(r.repos[0]!.fixed, 0);
  assert.deepEqual(Object.values(ledger("acme/pad").findings).map((f) => f.state), ["unconfirmed", "unconfirmed"]);
  // A long line without anything a rule looks for hides nothing.
  repo.push({ "src/a.js": `const icon = "${"M10 20".repeat(300)}";\n`, "src/conf.js": `const icon = "${"M10 20".repeat(300)}";\n` });
  r = await go();
  assert.deepEqual([r.repos[0]!.fixed, r.repos[0]!.noLongerReported], [0, 2]);
});

test("an advisory outage on the first run does not turn every old finding into news", async () => {
  new Work(w, "acme/outage", npm({ "vuln-a": "1.0.0", "vuln-b": "1.0.0" }));
  watch(["acme/outage"]);
  await go({ offline: true });
  const r = await go();
  assert.deepEqual(r.alerts.map((a) => [a.why, a.detail]), [["first scan", "sca finished here for the first time and found 2 high"]]);
  assert.deepEqual(why(await go()), []);
});

test("a .gitignore in the state repository keeps nothing out of it", async () => {
  new Work(w, "acme/ignored", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/ignored"]);
  state.push({ ".gitignore": "*.json\n*.md\n" });
  assert.deepEqual(why(await go()), ["first scan"]);
  assert.ok(state.show("RISKS.md") !== null && state.show("digest.json") !== null);
  assert.deepEqual(why(await go()), []);
});

test("the command: dry run, exit codes and usage", async () => {
  new Work(w, "acme/cli", npm({ "vuln-a": "1.0.0" }));
  watch(["acme/cli"]);
  const tip = state.tip();
  const dry = await bf(["fleet", "run", "--state", STATE, "--dry-run"], envOf(w));
  assert.equal(dry.code, 0, dry.stderr);
  const report = JSON.parse(dry.stdout) as FleetReport;
  assert.equal(report.digest.status, "dry-run");
  assert.match(report.digest.body!, /1 high open/);
  assert.deepEqual([state.tip(), w.posts], [tip, 0]);
  const env = envOf(w);
  for (const [args, extra, text] of [
    [["fleet"], {}, /usage: bf fleet run/],
    [["fleet", "run"], {}, /--state/],
    [["fleet", "run", "--state", STATE], { BF_FLEET_TOKEN: "" }, /needs a GitHub token/],
    [["fleet", "run", "--state", STATE], { BF_GITHUB_URL: "http://example.com" }, /must use https/],
    [["fleet", "run", "--state", STATE], { BF_GITHUB_API_URL: "https://user:pw@example.com" }, /must not hold credentials/],
  ] as const) {
    const r = await bf([...args], { ...env, ...extra });
    assert.equal(r.code, 2);
    assert.match(r.stderr, text);
  }
});
