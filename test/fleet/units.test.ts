// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The pure parts: fleet.json, the ledger, and escaping.

import assert from "node:assert/strict";
import { test } from "node:test";
import { isSlug, parseFleetConfig } from "../../src/fleet/config.js";
import { afterFailure, afterScan, plain, readLedger, type RepoLedger } from "../../src/fleet/ledger.js";
import { code, digestIds, makeDigests, risksMarkdown } from "../../src/fleet/report.js";
import type { FleetScan } from "../../src/fleet/scan-child.js";
import type { Finding, PackageRef, Severity } from "../../src/model.js";
import { fleetJson } from "./helpers.js";

test("only a plain owner/name is a slug", () => {
  for (const good of ["acme/alpha", "a/b", "acme/.github", "acme/a..b", "Acme-1/x_y.z", "octo_corp/x"]) assert.equal(isSlug(good), true, good);
  for (const bad of ["acme/..", "acme/.", "../acme", "../../etc/passwd", "acme/../x", "acme/a/b", "/acme/a", "acme", "acme/", "acme/a.git", "acme/a.GIT", "-x/a", ".x/a", "acme/a b", "acme/a\n", "acme/a\0", "acme\\a", "acme/a?x=1", "acme/a#1", "acme/%2e%2e", "https://github.com/acme/a", "acme/\u0430", "acme/" + "a".repeat(101), 7, null]) assert.equal(isSlug(bad), false, JSON.stringify(bad));
});

test("fleet.json: hostile slugs, duplicates, typos and wrong types are refused", () => {
  const ok = parseFleetConfig(fleetJson(["acme/alpha"], { notWatched: ["acme/old"] }));
  assert.equal(ok.alertAt, "high");
  const bad = (text: string, why: RegExp): void => assert.throws(() => parseFleetConfig(text), (e: Error & { code?: string }) => e.code === "BF_INVALID_INPUT" && why.test(e.message));
  bad(fleetJson(["acme/../../../etc/cron.d/x"]), /OWNER\/NAME/);
  bad(fleetJson(["acme/\u001b[2Jx"]), /OWNER\/NAME, not "acme\/\\u001b/);
  bad(fleetJson(["acme/alpha", "ACME/Alpha"]), /second time/);
  bad(fleetJson(["acme/alpha"], { notWatched: ["acme/alpha"] }), /second time/);
  bad(fleetJson(["acme/alpha"], { alertat: "low" }), /unknown key "alertat"/);
  bad(fleetJson(["acme/alpha"], { alertAt: "info" }), /alertAt/);
  bad(fleetJson(["acme/alpha"], { issue: "1/../2" }), /issue/);
  bad(fleetJson([]), /1 to 500/);
  bad(JSON.stringify({ schema: "blackfortress.fleet-config.v1", issue: 1, repos: [{ repo: "acme/a", fix: true }] }), /unknown key "fix"/);
  bad("{", /not valid JSON/);
});

const finding = (fp: string, severity: Severity, extra: Partial<Finding> = {}): Finding => ({ fingerprint: fp, kind: "code", ruleId: "BF-CODE-X", title: "t", description: "long text", severity, confidence: 1, source: "bf-sast", location: { path: "a.js", startLine: 3, snippet: "eval(secret)" }, ...extra });
const scan = (findings: Finding[], extra: Partial<FleetScan> = {}): FleetScan => ({ verdict: "pass", tool: "0", resultSha256: "0", coverage: ["sca", "secrets", "sast", "config", "license"].map((scanner) => ({ scanner, status: "ran" as const })), findings, excludes: 0, excludedFiles: 0, tooLarge: 0, unexamined: [], gone: [], ...extra });
const without = (id: string, change: object): FleetScan["coverage"] => scan([]).coverage.map((c) => (c.scanner === id ? { ...c, ...change } : c));
const meta = { repo: "acme/a", now: "2026-01-01T00:00:00.000Z", commit: "c".repeat(40), alertAt: "high" as Severity };
/** Runs the scans in order and returns the reasons given after each. */
function runs(...scans: FleetScan[]): { why: string[][]; last: RepoLedger } {
  let l: RepoLedger | null = null;
  const why: string[][] = [];
  for (const s of scans) {
    const step = afterScan(l, s, meta);
    // Through JSON, as it is stored.
    l = readLedger(JSON.parse(JSON.stringify(step.ledger)));
    assert.ok(l);
    why.push(step.alerts.map((a) => a.why));
  }
  return { why, last: l! };
}

test("new, raised and regressed are told once; the first scan is one line", () => {
  const { why } = runs(scan([finding("1", "high"), finding("2", "critical")]), scan([finding("1", "high"), finding("2", "critical"), finding("3", "high"), finding("4", "medium")]), scan([finding("1", "critical"), finding("4", "high")]), scan([finding("1", "critical"), finding("4", "high")]), scan([finding("1", "high"), finding("3", "high"), finding("4", "high")]), scan([finding("1", "critical"), finding("3", "high"), finding("4", "high")]));
  assert.deepEqual(why, [["first scan"], ["new"], ["severity raised", "severity raised"], [], ["regressed"], []]);
});

test("the line about a first scan counts exploited findings", () => {
  const exploited = { source: "cisa-kev" as const, cves: ["CVE-2026-1"], dateAdded: "2026-01-01", ransomware: false };
  const step = afterScan(null, scan([finding("1", "critical", { exploited }), finding("2", "high"), finding("3", "high", { exploited, suppressed: { reason: "r", by: "policy" } })]), meta);
  assert.equal(step.alerts[0]!.detail, "1 critical, 1 high open; 1 exploited in the wild; 1 suppressed");
});

test("suppressed findings are never announced; the end of a suppression is", () => {
  const off = { suppressed: { reason: "accepted", by: "policy" as const } };
  const { why, last } = runs(scan([]), scan([finding("1", "critical", off)]), scan([finding("1", "critical")]), scan([finding("1", "critical", off)]));
  assert.deepEqual(why, [["first scan"], [], ["suppression ended"], []]);
  assert.equal(last.lastScan!.suppressed, 1);
});

test("an end needs full coverage of the scanner and of the file, and is not called fixed for code", () => {
  const f = finding("1", "high");
  assert.equal(runs(scan([f]), scan([], { coverage: without("sast", { status: "partial" }) })).last.findings["1"]!.state, "unconfirmed");
  assert.equal(runs(scan([f]), scan([], { unexamined: ["a.js"] })).last.findings["1"]!.state, "unconfirmed");
  const ended = runs(scan([f]), scan([], { coverage: without("license", { status: "partial" }) })).last.findings["1"]!;
  assert.deepEqual([ended.state, ended.unproven], ["fixed", true]);
  // Seen again after a gap: known, not news.
  assert.deepEqual(runs(scan([f]), scan([], { unexamined: ["a.js"] }), scan([f])).why, [["first scan"], [], []]);
});

test("a file that was not taken in full settles nothing, unless the same was left out before", () => {
  const f = finding("1", "high");
  const partly = (sha256?: string): Partial<FleetScan> => ({ coverage: without("sast", { incompleteFiles: [{ path: "a.js", reason: "long lines", ...(sha256 ? { sha256 } : {}) }] }) });
  const end = (...s: FleetScan[]): string => runs(...s).last.findings["1"]!.state;
  assert.equal(end(scan([f]), scan([], partly("x"))), "unconfirmed");
  assert.equal(end(scan([f]), scan([], partly("x")), scan([], partly("x"))), "unconfirmed", "not on the second run either");
  assert.equal(end(scan([f]), scan([], partly("x")), scan([])), "fixed");
  assert.equal(end(scan([f], partly("x")), scan([], partly("x"))), "fixed", "a long line that was always there");
  assert.equal(end(scan([f], partly("x")), scan([], partly("y"))), "unconfirmed");
  assert.equal(end(scan([f], partly()), scan([], partly())), "unconfirmed", "content nobody read");
});

test("a finding in a lockfile that is gone is fixed when nothing is left to scan", () => {
  const dep = (kind: "dependency" | "license"): Finding => finding("1", "high", { kind, location: undefined, package: { ecosystem: "npm", name: "a", version: "1.0.0", manifest: "web/package-lock.json" } } as Partial<Finding>);
  const gone = ["web/package-lock.json"];
  const none = without("sca", { status: "skipped", detail: "no lockfiles found" });
  const end = (kind: "dependency" | "license", extra: Partial<FleetScan>): string => runs(scan([dep(kind)]), scan([], extra)).last.findings["1"]!.state;
  for (const kind of ["dependency", "license"] as const) {
    assert.equal(end(kind, { gone, coverage: none }), "fixed");
    assert.equal(end(kind, { gone }), "fixed");
    const manifest = [{ path: "web/package.json", reason: "declares 1 dependency", sha256: "x" }];
    assert.equal(end(kind, { gone, coverage: without("sca", { incompleteFiles: manifest }) }), "unconfirmed", "an accepted gap: the manifest is still there");
  }
  assert.equal(end("dependency", { coverage: none }), "unconfirmed", "still there, but not taken for a lockfile");
  assert.equal(end("dependency", { gone, coverage: without("sca", { status: "skipped", detail: "disabled by policy" }) }), "unconfirmed");
  assert.equal(end("dependency", { gone, coverage: without("sca", { status: "partial" }) }), "unconfirmed", "it may have moved to where nobody looked");
});

test("fixed is for a package that is installed in another version; the digest tells the two apart", () => {
  const at = (version: string): PackageRef => ({ ecosystem: "npm", name: "a", version, manifest: "package-lock.json" });
  const dep = finding("1", "high", { kind: "dependency", source: "bf-sca", ruleId: "GHSA-a", location: undefined, package: at("1.0.0") } as Partial<Finding>);
  const end = (extra: Partial<FleetScan>): unknown[] => {
    const step = afterScan(afterScan(null, scan([dep, finding("2", "high")]), meta).ledger, scan([], extra), meta);
    const row = step.ledger.findings["1"]!;
    return [row.state, row.unproven, step.fixed, step.noLongerReported];
  };
  assert.deepEqual(end({ packages: [at("1.0.1")] }), ["fixed", undefined, ["1"], ["2"]]);
  assert.deepEqual(end({ packages: [] }), ["fixed", true, [], ["1", "2"]]);
  assert.deepEqual(end({}), ["fixed", true, [], ["1", "2"]], "a scan that does not name the packages shows nothing");
  assert.deepEqual(end({ packages: [at("1.0.0")] }), ["fixed", true, [], ["1", "2"]]);
  assert.deepEqual(end({ packages: [at("1.0.1")], coverage: without("sca", { notCompared: [{ path: "package-lock.json", name: "a", from: "git.example.test/a" }] }) }), ["fixed", true, [], ["1", "2"]]);

  const step = afterScan(afterScan(null, scan([dep, finding("2", "high")]), meta).ledger, scan([finding("3", "high")], { packages: [at("1.0.1")] }), meta);
  const body = makeDigests(step.alerts, [], [{ repo: "acme/a", ledger: step.ledger, problem: null, fixed: step.fixed, noLongerReported: step.noLongerReported }], meta.now, "base")[0]!.body;
  assert.match(body, /### Fixed in this run\n\n- `acme\/a`, 1: high `GHSA-a` /);
  assert.match(body, /### No longer reported in this run, which is no proof of a repair\n\n- `acme\/a`, 1: high `BF-CODE-X` `a\.js`\n/);
});

test("a package whose entry downloads something else stays open", () => {
  const pkg: PackageRef = { ecosystem: "npm", name: "a", version: "1.0.0", manifest: "package-lock.json" };
  const dep = finding("1", "high", { kind: "dependency", source: "bf-sca", ruleId: "GHSA-a", location: undefined, package: pkg } as Partial<Finding>);
  const wrong = finding("2", "high", { kind: "dependency", source: "bf-sca", ruleId: "BF-SCA-WRONG-DOWNLOAD", package: { ...pkg, version: "1.0.1" } });
  assert.equal(runs(scan([dep]), scan([wrong], { packages: [{ ...pkg, version: "1.0.1" }] })).last.findings["1"]!.state, "unconfirmed");
});

test("a scanner that finishes for the first time brings old findings: one line, not one each", () => {
  const dep = (fp: string, severity: Severity = "high"): Finding => finding(fp, severity, { kind: "dependency" });
  const outage = { coverage: without("sca", { status: "partial" as const }) };
  const step1 = afterScan(null, scan([], outage), meta);
  const step2 = afterScan(step1.ledger, scan([dep("1"), dep("2", "critical"), dep("3", "low"), finding("4", "high")]), meta);
  assert.deepEqual(step2.alerts.map((a) => [a.why, a.detail]), [["new", undefined], ["first scan", "sca finished here for the first time and found 1 critical, 1 high"]]);
  assert.deepEqual(afterScan(step2.ledger, scan([dep("1"), dep("2", "critical"), dep("5")]), meta).alerts.map((a) => a.why), ["new"]);
  // While it does not finish, what it does find is told.
  assert.deepEqual(afterScan(step1.ledger, scan([dep("1")], outage), meta).alerts.map((a) => a.why), ["new"]);
  // A file it could not read does not stop a scanner from finishing.
  const oneFile = { coverage: without("sca", { status: "partial" as const, notRead: [{ path: "bun.lockb", reason: "x" }] }) };
  assert.deepEqual(runs(scan([], oneFile), scan([dep("1")])).why[1], ["new"]);
});

test("a ledger with a wrong or missing field is not one", () => {
  const pkg = { ecosystem: "npm" as const, name: "a", version: "1.0.0", manifest: "package-lock.json" };
  const good = afterScan(null, scan([finding("1", "high", { package: pkg, references: ["CVE-2026-1"], exploited: { source: "cisa-kev", cves: ["CVE-2026-1"], dateAdded: "2026-01-01", ransomware: false }, exposure: { scope: "dev", basis: "lockfile" } })]), meta).ledger;
  type Loose = Record<string, unknown>;
  const read = (change: (l: Loose, row: Loose, last: Loose) => void): unknown => {
    const l = JSON.parse(JSON.stringify(good)) as { findings: Record<string, Loose>; lastScan: Loose };
    change(l as unknown as Loose, l.findings["1"]!, l.lastScan);
    return readLedger(l);
  };
  assert.ok(read(() => undefined));
  const fields = Object.keys(good.findings["1"]!);
  assert.ok(fields.length >= 13, fields.join());
  for (const k of fields) {
    assert.equal(read((_, row) => void (row[k] = { no: 1 })), null, `finding.${k}`);
    if (!["path", "package", "references", "exploited", "exposure"].includes(k)) assert.equal(read((_, row) => void delete row[k]), null, `finding without ${k}`);
  }
  for (const k of Object.keys(good.lastScan!)) assert.equal(read((_, __, last) => void (last[k] = { no: 1 })), null, `lastScan.${k}`);
  for (const k of Object.keys(good)) assert.equal(read((l) => void (l[k] = 7)), null, k);
  assert.equal(read((_, row) => void (row["package"] = "x")), null);
  assert.equal(read((l) => void (l["failing"] = { runs: 1 })), null);
  assert.ok(read((_, row) => void (row["unproven"] = true)));
  assert.equal(read((_, row) => void (row["unproven"] = "yes")), null);
});

test("a standing gap is told once, and does not hide a new one", () => {
  const gap = (...paths: string[]): FleetScan => scan([], { coverage: without("sca", { status: "partial", notRead: paths.map((path) => ({ path, reason: "x" })) }) });
  const whole = scan([], { coverage: without("sca", { status: "partial" }) });
  assert.deepEqual(runs(gap("a.lockb"), gap("a.lockb"), gap("a.lockb"), gap("a.lockb", "b.lockb"), gap("a.lockb", "b.lockb"), gap("a.lockb", "b.lockb")).why, [["first scan"], [], [], [], ["not fully scanned"], []]);
  // One bad run does not make the known file news again.
  assert.deepEqual(runs(gap("a.lockb"), whole, gap("a.lockb"), gap("a.lockb")).why, [["first scan"], [], [], []]);
  // Switching a scanner off in the policy counts as a gap.
  const off = scan([], { coverage: without("secrets", { status: "skipped", detail: "disabled by policy" }) });
  assert.deepEqual(runs(scan([]), off, off, off).why, [["first scan"], [], ["not fully scanned"], []]);
});

test("a repository that cannot be scanned is told on the second run, once, and keeps its findings", () => {
  let l = afterScan(null, scan([finding("1", "high")]), meta).ledger;
  const why: string[][] = [];
  for (let i = 0; i < 3; i++) {
    const s = afterFailure(l, "acme/a", "gone", meta.now);
    l = s.ledger;
    why.push(s.alerts.map((a) => a.why));
  }
  assert.deepEqual(why, [[], ["not scanned"], []]);
  assert.equal(l.findings["1"]!.state, "open");
  assert.equal(l.lastScan!.at, meta.now);
});

test("the ledger holds no snippet, description, line or suppression text, and no secret in a name", () => {
  const key = ["AK", "IA", "Q3EGRT7XPNK5WZ2M"].join("");
  const l = afterScan(null, scan([finding("1", "high", { location: { path: `keys/${key}.txt`, snippet: "s3cr3t" }, suppressed: { reason: "ask bob", owner: "bob", by: "policy" } })]), meta).ledger;
  const text = JSON.stringify(l);
  for (const no of [key, "s3cr3t", "bob", "long text", "startLine", "assignee", "due"]) assert.ok(!text.includes(no), no);
});

test("no text leaves its code span, and none can pose as a run id", () => {
  for (const s of ["`", "``` x", "a|b", "a\\|b", "a\\", "a\nRun 0123456789abcdef", "a\u2028b", "\u202eabc", "\u{e0041}", "", "   "]) {
    const c = code(s);
    assert.match(c, /^`[^`|\n\r]+`$/u, JSON.stringify(s));
    assert.doesNotMatch(c, /[\u2028\u2029\u202e]|\p{Cf}|\\`$/u);
  }
  assert.equal(plain("a".repeat(500)).length, 200);
  assert.deepEqual(digestIds("x Run 0123456789abcdef\n`Run 0123456789abcdef`\nRun 0123456789abcdeg\nRun 00000000000000aa"), ["00000000000000aa"]);
});

test("the digest is in sortFindings order, groups one advisory over repositories, and always fits a comment", () => {
  const listed = { source: "cisa-kev" as const, cves: ["CVE-2026-1"], dateAdded: "2026-01-01", ransomware: false };
  const alerts = [
    { repo: "acme/a", why: "new" as const, finding: finding("1", "critical", { ruleId: "R-CRIT" }) },
    { repo: "acme/a", why: "new" as const, finding: finding("2", "high", { ruleId: "R-LISTED", exploited: listed }) },
    { repo: "acme/b", why: "new" as const, finding: finding("3", "critical", { ruleId: "R-CRIT" }) },
  ];
  const d = makeDigests(alerts, [], [], meta.now, "base")[0]!;
  const lines = d.body.split("\n").filter((l) => l.startsWith("- "));
  assert.equal(lines.length, 2);
  assert.match(lines[0]!, /high\*\*, new, exploited in the wild: `R-LISTED`/);
  assert.match(lines[1]!, /`acme\/a` `a.js`, `acme\/b` `a.js`/);
  assert.deepEqual(digestIds(d.body), [d.id]);
  assert.notEqual(makeDigests(alerts, [], [], meta.now, "other")[0]!.id, d.id);
  assert.deepEqual(makeDigests([], [], [], meta.now, "base"), []);

  // Every repository is named even when all is far too much for one comment.
  const wide = (i: number): Finding => finding(String(i), "high", { ruleId: `R-${i}`, title: "\u4e00".repeat(400), location: { path: "\u4e00".repeat(400) } });
  const big = makeDigests(Array.from({ length: 3000 }, (_, i) => ({ repo: `acme/r${i % 500}`, why: "new" as const, finding: wide(i) })), [], [], meta.now, "base");
  assert.ok(big.length > 1 && big.length < 6, String(big.length));
  assert.equal(new Set(big.map((d) => d.id)).size, big.length);
  for (const d of big) {
    assert.ok(d.body.length < 65_536, String(d.body.length));
    assert.deepEqual(digestIds(d.body), [d.id]);
  }
  const all = big.map((d) => d.body).join("\n");
  for (let i = 0; i < 500; i++) assert.ok(all.includes(`\`acme/r${i}\``), `r${i}`);
  assert.match(all, /`acme\/r499`, not named above: 6 high/);
});

test("one noisy repository takes no line from the others", () => {
  const noisy = Array.from({ length: 150 }, (_, i) => ({ repo: "acme/noisy", why: "new" as const, finding: finding(`n${i}`, "critical", { ruleId: `N-${i}` }) }));
  const others = [
    { repo: "acme/quiet", why: "new" as const, finding: finding("q", "high", { ruleId: "R-QUIET" }) },
    { repo: "acme/blind", why: "not scanned" as const, detail: "HTTP 404" },
  ];
  const [d, more] = makeDigests([...noisy, ...others], ["acme/new"], [{ repo: "acme/blind", ledger: null, problem: "HTTP 404" }], meta.now, "base");
  assert.equal(more, undefined);
  assert.match(d!.body, /`R-QUIET` .* in `acme\/quiet`/);
  assert.match(d!.body, /Not scanned in this run\n\n- `acme\/blind`/);
  assert.match(d!.body, /The token can see `acme\/new`/);
  assert.match(d!.body, /`acme\/noisy`, not named above: 51 critical/);
  // An advisory in more repositories than a line names is still told for each.
  const [wide] = makeDigests(Array.from({ length: 8 }, (_, i) => ({ repo: `acme/w${i}`, why: "new" as const, finding: finding(`w${i}`, "high", { ruleId: "R-WIDE" }) })), [], [], meta.now, "base");
  for (let i = 0; i < 8; i++) assert.ok(wide!.body.includes(`\`acme/w${i}\``));
});

test("RISKS.md shows gaps, exclusions, suppressions and the last successful scan", () => {
  const l = afterScan(null, scan([finding("1", "high"), finding("2", "low", { suppressed: { reason: "", by: "inline" } })], { excludes: 2, excludedFiles: 7, exploitedCatalog: "unavailable", coverage: without("sca", { status: "failed" }) }), meta).ledger;
  const md = risksMarkdown([{ repo: "acme/a", ledger: l, problem: null }, { repo: "acme/b", ledger: null, problem: "gone | `x`" }], ["acme/new"], meta.now);
  assert.match(md, /\| `acme\/a` \| 2026-01-01T00:00:00.000Z \| `cccccccccccc` \| pass \| 0 \| 1 \| 0 \| 0 \| 1 \| `sca` \| 2 patterns, 7 paths \| {2}\|/);
  assert.match(md, /\| `acme\/b` \| never \|.*`gone \/ 'x'` \|/);
  assert.match(md, /could not be read for `acme\/a`/);
  assert.match(md, /- `acme\/new`/);
});
