// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// "fixed" has to be shown, "no longer reported" is the smaller word, and a
// report that ended while its line still stands settles nothing.

import assert from "node:assert/strict";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { configScanner } from "../../src/config/index.js";
import { judgeGone, type GoneFinding, type ScanNow } from "../../src/harness/gone.js";
import { readSnippet, readText, standing } from "../../src/rules/words.js";
import { standingLines } from "../../src/harness/oldline.js";
import { listHistory, HISTORY_DIR, runRoutine } from "../../src/harness/routine.js";
import type { VerifyResult } from "../../src/harness/types.js";
import { git } from "../../src/harness/util.js";
import { verifyFix } from "../../src/harness/verify.js";
import type { Finding, PackageRef } from "../../src/model.js";
import { sastScanner } from "../../src/sast/index.js";
import { WRONG_DOWNLOAD_RULE_ID } from "../../src/sca/download.js";
import { createScaScanner } from "../../src/sca/index.js";
import { runScan } from "../../src/scan.js";
import { secretsScanner } from "../../src/secrets/index.js";
import { startStub } from "../sca/osv-stub.js";
import { cleanup, gitAvailable, gitInit, hooksWith, stubSca, tempRepo, writeFiles } from "./helpers.js";

const real = (): ReturnType<typeof hooksWith> => hooksWith([sastScanner, secretsScanner, configScanner]);
const commit = (root: string, message: string): void => {
  assert.notEqual(git(root, ["add", "-A"]), null);
  assert.notEqual(git(root, ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "-qm", message]), null);
};

/** Scans `before`, applies `change` and verifies the finding of `rule`, against a commit unless `noGit` is set. */
async function repaired(rule: string, before: Record<string, string>, change: Record<string, string | Buffer | null>, opts: { noGit?: boolean; committed?: boolean } = {}): Promise<VerifyResult> {
  const root = tempRepo(before);
  const outside = tempRepo();
  try {
    if (!opts.noGit) gitInit(root);
    const scan = await runScan(root, { failOn: "low" }, real());
    const target = scan.findings.filter((f) => f.ruleId === rule);
    assert.equal(target.length, 1, `${rule} in ${JSON.stringify(scan.findings.map((f) => f.ruleId))}`);
    const baseline = join(outside, "baseline.json");
    writeFileSync(baseline, JSON.stringify(scan));
    for (const [path, text] of Object.entries(change)) if (text === null) rmSync(join(root, path));
    else if (typeof text === "string") writeFiles(root, { [path]: text });
    else writeFileSync(join(root, path), text);
    if (opts.committed) commit(root, "change");
    return await verifyFix({ root, baseline, baselineSha256: scan.resultSha256, targets: [target[0]!.fingerprint], evidenceRoot: outside, scanHooks: real() });
  } finally {
    cleanup(root);
    cleanup(outside);
  }
}

const PASSES = ["verified", "no-longer-reported"];
const HOLDS = ["hold", "unconfirmed"];
const of = (r: VerifyResult): string[] => [r.verdict, r.targets[0]!.outcome];

const EVAL = "module.exports = (r) => eval(r.query.x);\n";
const SQL = `def find(cur, name):\n    cur.execute("SELECT * FROM t WHERE name = '%s'" % name)\n`;
const SQL_LINES = `def find(cur, name):\n    cur.execute(\n        "SELECT * FROM t WHERE name = '%s'" % name\n    )\n`;
const KEY = ["q7Xk2Lp9", "Rt4Vw8Zb", "N3mC6yHd"].join("");

test("verify: a repair of the reported line passes, in the smaller words", { skip: !gitAvailable() }, async () => {
  const cases: [string, Record<string, string>, Record<string, string | null>][] = [
    ["BF-CODE-JS-EVAL", { "a.js": EVAL }, { "a.js": "module.exports = (r) => JSON.parse(r.query.x);\n" }],
    ["BF-CODE-JS-EVAL", { "a.js": EVAL }, { "a.js": null }],
    // Only signs differ between the two: the words are the same in the same order.
    ["BF-CODE-PY-SQL-INJECTION", { "a.py": SQL }, { "a.py": SQL.replace(`'%s'" % name)`, `%s", (name,))`) }],
    // The line that is reported stays; the one it takes to report it is repaired.
    ["BF-CODE-PY-SQL-INJECTION", { "a.py": SQL_LINES }, { "a.py": SQL_LINES.replace(`'%s'" % name`, `%s", (name,)`) }],
    // A further argument, and a tag behind an image name.
    ["BF-CODE-PY-YAML-LOAD", { "a.py": "import yaml\nx = yaml.load(f)\n" }, { "a.py": "import yaml\nx = yaml.load(f, Loader=yaml.SafeLoader)\n" }],
    ["BF-CONFIG-DOCKER-UNPINNED-IMAGE", { Dockerfile: "FROM node\nUSER app\n" }, { Dockerfile: "FROM node:22.1.0\nUSER app\n" }],
    // The repair of something that is missing leaves the line alone.
    ["BF-CONFIG-DOCKER-ROOT-USER", { Dockerfile: "FROM node:22.1.0\nRUN true\n" }, { Dockerfile: "FROM node:22.1.0\nRUN true\nUSER app\n" }],
    ["BF-CONFIG-DOCKER-ROOT-USER", { Dockerfile: "FROM node:22.1.0\nUSER root\nRUN true\n" }, { Dockerfile: "FROM node:22.1.0\nUSER root\nRUN true\nUSER app\n" }],
    ["BF-CONFIG-DOCKER-APT-RECOMMENDS", { Dockerfile: "FROM a:1.0.0\nRUN apt-get update && \\\n  apt-get install -y curl\nUSER app\n" }, { Dockerfile: "FROM a:1.0.0\nRUN apt-get update && \\\n  apt-get install --no-install-recommends -y curl\nUSER app\n" }],
    ["BF-SECRET-GENERIC", { "conf.js": `const db_password = "${KEY}";\n` }, { "conf.js": "const db_password = process.env.DB_PASSWORD;\n" }],
  ];
  for (const [rule, before, change] of cases) {
    const r = await repaired(rule, before, change);
    assert.deepEqual(of(r), PASSES, `${rule} ${JSON.stringify(change)}: ${r.reasons.join("; ")}`);
    assert.match(r.notes.join("\n"), /1 of 1 target is no longer reported, which is no proof of a repair/);
  }
});

test("verify: a report that ended while its line still stands does not pass", { skip: !gitAvailable() }, async () => {
  const cases: [string, Record<string, string>, Record<string, string | null>][] = [
    // An apostrophe in a comment, or a string left open, hides what follows it from the rules.
    ["BF-CODE-JS-EVAL", { "a.js": EVAL }, { "a.js": "/*\n" + EVAL + "*/\n" }],
    ["BF-CODE-JS-EVAL", { "a.js": EVAL }, { "a.js": "const s = `\n" + EVAL }],
    // A formatter that breaks the line where the rule looked at one line.
    ["BF-CODE-JS-EVAL", { "a.js": EVAL }, { "a.js": "module.exports = (r) =>\n  eval\n    (\n      r.query.x,\n    )\n" }],
    // Moved, whole, to where no rule applies.
    ["BF-CODE-JS-EVAL", { "a.js": EVAL }, { "a.js": null, "a.txt": EVAL }],
    ["BF-CONFIG-DOCKER-UNPINNED-IMAGE", { Dockerfile: "FROM node\nUSER app\n" }, { Dockerfile: null, "image.txt": "FROM node\nUSER app\n" }],
    ["BF-SECRET-GENERIC", { "conf.js": `const db_password = "${KEY}";\n` }, { "conf.js": `const db_password =\n  "${KEY}";\n` }],
  ];
  for (const [rule, before, change] of cases) {
    const r = await repaired(rule, before, change);
    assert.deepEqual(of(r), HOLDS, `${rule} ${JSON.stringify(change)}: ${r.notes.join("; ")}`);
    assert.match(r.reasons.join("\n"), /is not reported any more, but the reported line still stands in /);
    assert.ok(!JSON.stringify(r.reasons).includes(KEY));
  }
});

test("verify: what is put in front of the reported code, or changed beside it, is no repair of it", { skip: !gitAvailable() }, async () => {
  const jsx = (text: string): string => `const A = () => <p><b>${text}</b> <i dangerouslySetInnerHTML={{ __html: req.query.m }} /> <b>${text}</b></p>;\n`;
  const held: [string, string, string, string][] = [
    ["XSS", "a.js", "el.innerHTML = req.query.message;", "if (!/'/.test(req.query.message)) el.innerHTML = req.query.message;"],
    ["OPEN-REDIRECT", "a.js", "res.redirect(req.query.next);", `if (/["']/.test(req.query.next)) return; res.redirect(req.query.next);`],
    ["EVAL", "a.js", "const v = eval(req.body.expr);", "const r = /[/*]/; const v = eval(req.body.expr);"],
    ["EVAL", "a.js", "const v = eval(req.body.expr);", "const r = /`/; const v = eval(req.body.expr);"],
    ["XSS", "a.jsx", jsx("Do not"), jsx("Don't")],
    // The statements around it changed as well, and the call is wrapped.
    ["XSS", "a.js", "a(1); el.innerHTML = req.query.message; b(1);", "a(/'/); el.innerHTML = req.query.message; c(2);"],
    ["EVAL", "a.js", "a(1); const v = eval(req.body.expr); b(1);", "a(/'/); const v = eval(\n  req.body.expr,\n); c(2);"],
    ["TLS-DISABLED", "a.js", "const agent = new https.Agent({ rejectUnauthorized: false });", "const agent = new https.Agent({ name: /'/, rejectUnauthorized: false, ca });"],
  ];
  const passes: [string, string, string, string][] = [
    ["XSS", "a.jsx", jsx("Do not"), jsx("Don't").replace("req.query.m", "clean(req.query.m)")],
    ["XSS", "a.js", "a(1); el.innerHTML = req.query.message; b(1);", 'a(/\'/); el.innerHTML = req.query.message.replace(/</g, "&lt;"); b(1);'],
    ["EVAL", "a.js", "const v = eval(req.body.expr);", "const r = /'/; const v = JSON.parse(req.body.expr);"],
    ["SQL-INJECTION", "a.js", 'db.query("SELECT count(" + req.query.c + ") FROM t");', 'const q = /`/; db.query("SELECT count(" + quoted(req.query.c) + ") FROM t");'],
  ];
  for (const [cases, want] of [[held, HOLDS], [passes, PASSES]] as const) {
    for (const [rule, file, before, after] of cases) {
      for (const opts of [{}, { committed: true }, { noGit: true }]) {
        const r = await repaired(`BF-CODE-JS-${rule}`, { [file]: `${before.trim()}\n` }, { [file]: `${after.trim()}\n` }, opts);
        assert.deepEqual(of(r), want, `${after} ${JSON.stringify(opts)}: ${[...r.reasons, ...r.notes].join("; ")}`);
      }
    }
  }
});

test("verify: a line that went where bf does not look, or cannot, does not pass", { skip: !gitAvailable() }, async () => {
  const large = (text: string): string => `${text}${"// filler\n".repeat(220_000)}`;
  const moved: [string, Record<string, string | Buffer | null>, RegExp][] = [
    ["below a directory with the name of bf's own", { "a.js": null, ".blackfortress/x/a.js": EVAL }, /still stands in \.blackfortress\/x\/a\.js/],
    ["in one further down", { "a.js": null, "lib/.blackfortress/last-scan.json": EVAL }, /still stands in lib\//],
    ["behind a comment that a line separator ends", { "a.js": `// note\u2028${EVAL}`.replace("eval(", "eval  (") + "'" }, /present|still stands/],
    ["in UTF-16", { "a.js": null, "a.txt": Buffer.from(`\ufeff${EVAL}`, "utf16le") }, /still stands in a\.txt/],
    ["in UTF-16 without a mark", { "a.js": null, "a.txt": Buffer.from(EVAL, "utf16le") }, /a\.txt changed and is no text to look for the reported line/],
    ["in a file that is too large", { "a.js": null, "big.js": large(EVAL) }, /big\.js changed and was too large to look for the reported line/],
  ];
  for (const [what, change, why] of moved) {
    for (const committed of [false, true]) {
      const r = await repaired("BF-CODE-JS-EVAL", { "a.js": EVAL }, change, { committed });
      assert.notEqual(r.verdict, "verified", what);
      assert.match([r.targets[0]!.outcome, ...r.reasons].join("\n"), why, what);
    }
  }
  // A large file that cannot have the line says nothing against the repair.
  assert.deepEqual(of(await repaired("BF-CODE-JS-EVAL", { "a.js": EVAL }, { "a.js": "module.exports = 1;\n", "big.js": large("ok();\n") })), PASSES);
});

test("verify: --base-ref names the commit before the change, and the scan result remembers it", { skip: !gitAvailable() }, async () => {
  const root = tempRepo({ "a.js": EVAL });
  const outside = tempRepo();
  try {
    gitInit(root);
    const scan = await runScan(root, { failOn: "low" }, real());
    assert.equal(scan.inputs.gitHead, git(root, ["rev-parse", "HEAD"])!.trim());
    writeFiles(root, { "a.js": "ok();\n", "b.txt": EVAL });
    commit(root, "change");
    const { gitHead: _, ...inputs } = scan.inputs;
    const verify = (baseline: object, baseRef?: string): Promise<VerifyResult> => {
      const file = join(outside, "baseline.json");
      writeFileSync(file, JSON.stringify(baseline));
      return verifyFix({ root, baseline: file, ...(baseRef ? { baseRef } : {}), evidenceRoot: outside, scanHooks: real() });
    };
    assert.equal((await verify(scan)).targets[0]!.outcome, "unconfirmed");
    // The caller cannot name a later commit to have the line overlooked, nor one that is not there.
    assert.equal((await verify(scan, "HEAD")).targets[0]!.outcome, "unconfirmed");
    await assert.rejects(verify(scan, "nope"), /baseRef nope is not a commit of this repository/);
    // A result that does not say its commit, and one whose commit is gone.
    for (const old of [{ ...scan, inputs }, { ...scan, inputs: { ...inputs, gitHead: "0".repeat(40) } }]) {
      assert.equal((await verify(old)).targets[0]!.outcome, "no-longer-reported");
      assert.equal((await verify(old, "HEAD~1")).targets[0]!.outcome, "unconfirmed");
    }
  } finally {
    cleanup(root);
    cleanup(outside);
  }
});

test("verify: without a commit to compare with, the snippet of the finding speaks for the line", { skip: !gitAvailable() }, async () => {
  const hidden = { "a.js": "/*\n" + EVAL + "*/\n" };
  assert.deepEqual(of(await repaired("BF-CODE-JS-EVAL", { "a.js": EVAL }, hidden, { noGit: true })), HOLDS);
  assert.deepEqual(of(await repaired("BF-CODE-JS-EVAL", { "a.js": EVAL }, hidden, { committed: true })), HOLDS);
  // Where the line may have gone is only known from git, and the result says so.
  const moved = { "a.js": "ok();\n", "b.txt": EVAL };
  const unseen = /no commit to compare with, .* moved to another file is not seen/;
  const without = await repaired("BF-CODE-JS-EVAL", { "a.js": EVAL }, moved, { noGit: true });
  assert.deepEqual(of(without), PASSES);
  assert.match(without.notes.join("\n"), unseen);
  const compared = await repaired("BF-CODE-JS-EVAL", { "a.js": EVAL }, moved);
  assert.deepEqual(of(compared), HOLDS);
  assert.doesNotMatch(compared.notes.join("\n"), unseen);
  const secret = { "conf.js": `const db_password = "${KEY}";\n` };
  const env = { "conf.js": "const db_password = process.env.DB_PASSWORD;\n" };
  for (const opts of [{ noGit: true }, { committed: true }]) {
    assert.deepEqual(of(await repaired("BF-CODE-JS-EVAL", { "a.js": EVAL }, { "a.js": "module.exports = 1;\n" }, opts)), PASSES);
    assert.deepEqual(of(await repaired("BF-SECRET-GENERIC", secret, env, opts)), PASSES);
    // The masked value is known by its first characters only.
    assert.deepEqual(of(await repaired("BF-SECRET-GENERIC", secret, { "conf.js": `const db_password =\n  "${KEY}";\n` }, opts)), HOLDS);
  }
});

test("verify: the same line elsewhere counts only when none of them went away", { skip: !gitAvailable() }, async () => {
  const service = (name: string, privileged: string): string => `  ${name}:\n    image: ${name}:1.0.0\n${privileged}`;
  const both = `services:\n${service("a", "    privileged: true\n")}# kept in a comment since long ago:\n#    privileged: true\n`;
  assert.deepEqual(of(await repaired("BF-CONFIG-COMPOSE-PRIVILEGED", { "compose.yml": both }, { "compose.yml": both.replace("    privileged: true\n#", "#") })), PASSES);
});

test("words and signs: what a formatter moves is left out, what changes the line is not", () => {
  const stands = (old: string, now: string): boolean => standing(readText(now), readSnippet(old)) > 0;
  for (const now of ["run( a, 'b' )", 'run(\n  a,\n  "b",\n);', "// run(a, 'b')", "run(a, 'b'); // reviewed", "run(a, 'b') # noqa", "await run(a, 'b')", "if (!/'/.test(a)) run(a, 'b');"]) assert.ok(stands("run(a, 'b')", now), now);
  for (const now of ["run(a, 'c')", "run(a, 'b', safe)", "run(a + 'b')", "rerun(a, 'b')", "run(b, 'a')", ""]) assert.ok(!stands("run(a, 'b')", now), now);
  // Cut and masked snippets: the rest of the last word is not known.
  assert.ok(stands("run(a, longna...", "run(a, longname, more)"));
  assert.ok(stands('key = "abcd****"; x()', 'key = "abcdefgh"'));
  assert.ok(!stands('key = "abcd****"', "key = process.env.KEY"));
  assert.ok(!stands('key = "****"', "key = process.env.KEY"));
});

test("looking for a line is linear in the text", () => {
  // Words that agree with the start of the line again and again.
  const time = (n: number): number => {
    const text = "a ".repeat(n / 2) + "\n" + "a ".repeat(n / 2);
    const old = readSnippet("a ".repeat(n / 2) + "b");
    const t0 = process.cpuUsage();
    const file = readText(text + "\nb");
    assert.equal(standing(file, old), 1);
    const t = process.cpuUsage(t0);
    return (t.user + t.system) / 1000;
  };
  time(20_000);
  assert.ok(time(400_000) < 4000);
});

test("looking for many lines in a large change ends, and says that it did not look everywhere", { skip: !gitAvailable() }, () => {
  const root = tempRepo({ "a.js": "x\n" });
  try {
    gitInit(root);
    // Every line has only words that the changed file has too.
    writeFiles(root, { "a.js": "y\n", "b.js": "a b c d e f g h ".repeat(100_000) });
    const findings = Array.from({ length: 4000 }, (_, i) => ({ fingerprint: `bf1:${i}`, kind: "code", ruleId: "X", location: { path: "a.js", snippet: `${[...i.toString(8)].map((d) => "abcdefgh"[Number(d)]).join(" ")} a a` } }) as unknown as Finding);
    const t0 = process.cpuUsage();
    const why = standingLines(root, "HEAD", findings, true);
    const t = process.cpuUsage(t0);
    assert.ok((t.user + t.system) / 1e6 < 60, `${(t.user + t.system) / 1e6} s`);
    assert.match(why.get("bf1:3999")!, /too large to look for/);
  } finally {
    cleanup(root);
  }
});

const NPM: PackageRef = { ecosystem: "npm", name: "two", version: "1.0.0", manifest: "package-lock.json" };
const dep = (over: Partial<GoneFinding> = {}): GoneFinding => ({ kind: "dependency", ruleId: "GHSA-x", source: "bf-sca", package: NPM, ...over });
const now = (packages: PackageRef[], over: Partial<ScanNow> = {}): ScanNow => ({ packages, findings: [], coverage: [{ scanner: "sca", status: "ran" }], ...over });

test("fixed is for a package that is installed in another version from an address that was compared", () => {
  const at = (version: string, over: Partial<PackageRef> = {}): PackageRef => ({ ...NPM, version, ...over });
  const wrong = { kind: "dependency", ruleId: WRONG_DOWNLOAD_RULE_ID, package: at("1.0.1") } as Finding;
  const uncompared = { coverage: [{ scanner: "sca", status: "ran" as const, notCompared: [{ path: "package-lock.json", name: "two", from: "git.example.test/two" }] }] };
  assert.deepEqual(judgeGone(dep(), now([at("1.0.1")])), { outcome: "fixed" });
  const small = (f: GoneFinding, n: ScanNow, why: RegExp): void => {
    const g = judgeGone(f, n);
    assert.equal(g.outcome, "no-longer-reported");
    assert.match(g.why!, why);
  };
  small(dep(), now([]), /not in package-lock\.json any more/);
  small(dep(), now([at("1.0.1", { manifest: "web/package-lock.json" })]), /not in package-lock\.json any more/);
  small(dep(), now([at("1.0.1")], uncompared), /no advisory is compared with/);
  small(dep({ source: "osv-scanner" }), now([at("1.0.1")]), /osv-scanner found it/);
  assert.equal(judgeGone(dep({ source: "bf-sca,osv-scanner" }), now([at("1.0.1")])).outcome, "fixed");
  small(dep({ package: { ...NPM, ecosystem: "Packagist" } }), now([at("1.0.1", { ecosystem: "Packagist" })]), /names a commit/);
  const pip = (over: Partial<PackageRef>): PackageRef => ({ ecosystem: "PyPI", name: "two", version: "1.0.1", manifest: "requirements.txt", ...over });
  small(dep({ package: pip({ version: "1.0.0" }) }), now([pip({ conditional: true })]), /only for some environments/);
  assert.equal(judgeGone(dep({ package: pip({ version: "1.0.0" }) }), now([pip({ conditional: true }), pip({})])).outcome, "fixed");
  small(dep({ kind: "license" }), now([at("1.0.1")]), /not shown to be allowed/);
  assert.equal(judgeGone(dep(), now([at("1.0.0"), at("1.0.1")])).untouched, true, "an affected copy is still there");
  // The entry of the good version downloads something else.
  assert.equal(judgeGone(dep(), now([at("1.0.1")], { findings: [wrong], ...uncompared })).outcome, "unconfirmed");
  // That finding itself is fixed by the right address for the same version.
  assert.equal(judgeGone(dep({ ruleId: WRONG_DOWNLOAD_RULE_ID }), now([at("1.0.0")])).outcome, "fixed");
});

test("verify: an advisory that is not reported for a version that is still installed holds", async () => {
  const root = tempRepo({ "package-lock.json": "{}\n" });
  try {
    const state = { packages: [NPM], advisories: [{ id: "GHSA-test-test-test", pkg: NPM }] };
    const scan = await runScan(root, {}, hooksWith([stubSca(state)]));
    writeFiles(root, { ".blackfortress/baseline.json": JSON.stringify(scan) });
    const verify = (packages: PackageRef[]): Promise<VerifyResult> => verifyFix({ root, baseline: ".blackfortress/baseline.json", baselineSha256: scan.resultSha256, scanHooks: hooksWith([stubSca({ packages, advisories: [] })]) });
    const at = (version: string): PackageRef => ({ ...scan.findings[0]!.package!, version });
    const held = await verify([at("1.0.0")]);
    assert.deepEqual(of(held), HOLDS);
    assert.match(held.reasons.join(), /1\.0\.0 is still installed/);
    assert.deepEqual(of(await verify([at("9.0.0")])), ["verified", "fixed"]);
    assert.deepEqual(of(await verify([])), PASSES);
  } finally {
    cleanup(root);
  }
});

test("verify: a good version whose entry downloads something else is no proof", async () => {
  const id = "GHSA-aaaa-bbbb-cccc";
  const stub = await startStub({ query: (q) => ({ vulns: q.version === "1.0.0" ? [{ id }] : [] }), vulns: { [id]: { id, summary: "x", database_specific: { severity: "CRITICAL" }, affected: [{ package: { ecosystem: "npm", name: "evil" }, versions: ["1.0.0"] }] } } });
  const lock = (version: string, resolved: string): Record<string, string> => ({ "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { evil: "^1.0.0" } }, "node_modules/evil": { version, resolved } } }) });
  const good = "https://registry.npmjs.org/evil/-/evil-1.0.1.tgz";
  const root = tempRepo({ "package.json": JSON.stringify({ dependencies: { evil: "^1.0.0" } }), ...lock("1.0.0", good.replace("1.0.1", "1.0.0")) });
  const outside = tempRepo();
  try {
    const hooks = (): ReturnType<typeof hooksWith> => hooksWith([createScaScanner({ baseUrl: stub.url })]);
    const scanOptions = { cacheDir: join(outside, "cache"), failOn: "critical" as const };
    const scan = await runScan(root, scanOptions, hooks());
    const baseline = join(outside, "baseline.json");
    writeFileSync(baseline, JSON.stringify(scan));
    const verify = (): Promise<VerifyResult> => verifyFix({ root, baseline, baselineSha256: scan.resultSha256, failOn: "critical", evidenceRoot: outside, scanOptions, scanHooks: hooks() });
    writeFiles(root, lock("1.0.1", "https://files.example.test/old.tgz"));
    const r = await verify();
    assert.equal(r.targets[0]!.outcome, "unconfirmed");
    assert.notEqual(r.verdict, "verified");
    assert.match(r.reasons.join(), /downloads something else than it states/);
    writeFiles(root, lock("1.0.1", good));
    assert.deepEqual(of(await verify()), ["verified", "fixed"]);
  } finally {
    cleanup(root);
    cleanup(outside);
    await stub.close();
  }
});

test("routine: a line that still stands in a changed file stays open until it goes", { skip: !gitAvailable() }, async () => {
  const root = tempRepo({ "a.js": EVAL, "b.js": "ok();\n" });
  try {
    gitInit(root);
    const run = (scanners = real()): ReturnType<typeof runRoutine> => runRoutine({ root, scanHooks: scanners });
    const ids = (l: readonly { path?: string }[] | undefined): (string | undefined)[] => (l ?? []).map((f) => f.path);
    assert.deepEqual(ids((await run()).added), ["a.js"]);
    writeFiles(root, { "a.js": "/*\n" + EVAL + "*/\n" });
    commit(root, "format");
    let r = await run();
    assert.deepEqual([ids(r.fixed), ids(r.noLongerReported), ids(r.unconfirmed)], [[], [], ["a.js"]]);
    // Nothing changed since the last run, but it did since the finding was last seen.
    writeFiles(root, { "b.js": "ok(1);\n" });
    commit(root, "else");
    r = await run();
    assert.deepEqual([ids(r.noLongerReported), ids(r.unconfirmed)], [[], ["a.js"]]);
    writeFiles(root, { "a.js": "ok(2);\n" });
    commit(root, "repair");
    r = await run();
    assert.deepEqual([ids(r.fixed), ids(r.noLongerReported), ids(r.unconfirmed)], [[], ["a.js"], []]);
    // And its return is a regression.
    writeFiles(root, { "a.js": EVAL });
    commit(root, "back");
    r = await run();
    assert.deepEqual(ids(r.regressed), ["a.js"]);
    // The rules changed and the file did not.
    r = await run(hooksWith([{ ...sastScanner, run: async () => ({ findings: [], coverage: { scanner: "sast", status: "ran" } }) }, secretsScanner, configScanner]));
    assert.deepEqual([ids(r.noLongerReported), ids(r.unconfirmed)], [["a.js"], []]);
    assert.equal(listHistory(join(root, HISTORY_DIR)).length, 6);
  } finally {
    cleanup(root);
  }
});

test("routine: a file that is there and not handed to a scanner settles nothing", async () => {
  const root = tempRepo({ "a.js": EVAL });
  try {
    const run = (): ReturnType<typeof runRoutine> => runRoutine({ root, scanHooks: real() });
    assert.equal((await run()).added.length, 1);
    writeFiles(root, { "a.js": "ok();\n", ".blackfortress.json": JSON.stringify({ exclude: ["a.js"] }) });
    const r = await run();
    assert.deepEqual([r.fixed.length, r.noLongerReported?.length, r.unconfirmed?.length], [0, 0, 1]);
  } finally {
    cleanup(root);
  }
});

test("a pin behind a marker is one only as long as no scanner saw it without", async () => {
  const root = tempRepo();
  try {
    const pin: PackageRef = { ecosystem: "PyPI", name: "two", version: "1.0.0", manifest: "requirements.txt" };
    const of = async (...packages: PackageRef[]): Promise<(true | undefined)[]> => (await runScan(root, {}, hooksWith([stubSca({ packages, advisories: [] })]))).packages.map((p) => p.conditional);
    assert.deepEqual(await of({ ...pin, conditional: true }), [true]);
    assert.deepEqual(await of({ ...pin, conditional: true }, pin), [undefined]);
    assert.deepEqual(await of(pin, { ...pin, conditional: true }), [undefined]);
  } finally {
    cleanup(root);
  }
});

test("the further lines of a finding are redacted like its snippet", async () => {
  const root = tempRepo({ "a.js": `app.use(cors({\n  origin: "*",\n  credentials: true, api_key: "${KEY}",\n}));\n` });
  try {
    const scan = await runScan(root, {}, real());
    const rests = scan.findings.find((f) => f.ruleId === "BF-CODE-JS-CORS-CREDENTIALS")!.location!.restsOn!;
    assert.match(rests[0]!, /^credentials: true, api_key: /);
    assert.ok(!JSON.stringify(scan).includes(KEY));
  } finally {
    cleanup(root);
  }
});
