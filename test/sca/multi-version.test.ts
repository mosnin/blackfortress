// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Several installed versions of one package hit by the same advisory, in
// synthetic npm, pnpm and yarn lockfiles. Every version must survive into the
// finding, the reports and the before and after comparison.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { compareScans, computeResultSha256 } from "../../src/baseline.js";
import { fingerprint } from "../../src/fingerprint.js";
import type { AffectedVersion, Finding, PackageRef, ScanResult } from "../../src/model.js";
import { runScan } from "../../src/scan.js";
import { combinedFix } from "../../src/sca/fix.js";
import { createScaScanner } from "../../src/sca/index.js";
import { toCycloneDx } from "../../src/report/cyclonedx.js";
import { startStub, type Stub } from "./osv-stub.js";

// These scans run online against a stand-in advisory service; none may ask CISA.
process.env["BF_KEV_URL"] = "off";

const semver = (name: string, events: Record<string, string>[]) => ({ package: { ecosystem: "npm", name }, ranges: [{ type: "SEMVER", events }] });

/** Fixed separately on the 1.x and 5.x lines. */
const BOTH = { id: "GHSA-aaaa-aaaa-aaaa", summary: "Slow pattern in two-line", aliases: ["CVE-2099-0001"], affected: [semver("two-line", [{ introduced: "0" }, { fixed: "1.1.13" }, { introduced: "5.0.0" }, { fixed: "5.0.6" }])] };
/** Hits only the 5.x line, and needs a later release than BOTH does. */
const ONLY5 = { id: "GHSA-bbbb-bbbb-bbbb", summary: "Second issue in two-line", affected: [semver("two-line", [{ introduced: "5.0.0" }, { fixed: "5.0.8" }])] };
/** Fixed on 1.x, never fixed on 5.x. */
const HALF = { id: "GHSA-cccc-cccc-cccc", summary: "Half fixed issue in half-fixed", affected: [semver("half-fixed", [{ introduced: "0" }, { fixed: "1.2.0" }, { introduced: "5.0.0" }])] };
/** Two advisories on the same 9.x copy: one fixed on that line, one only in a later major. */
const NEAR = { id: "GHSA-dddd-dddd-dddd", summary: "Fixed on every line", affected: [semver("line-bound", [{ introduced: "9.0.0" }, { fixed: "9.0.7" }])] };
const FAR = { id: "GHSA-eeee-eeee-eeee", summary: "Fixed only in 11.x", affected: [semver("line-bound", [{ introduced: "0" }, { fixed: "11.0.0" }])] };
const RECORDS: Record<string, unknown> = Object.fromEntries([BOTH, ONLY5, HALF, NEAR, FAR].map((a) => [a.id, a]));

function stub(): Promise<Stub> {
  const hits: Record<string, string[]> = {
    "two-line@1.1.12": [BOTH.id],
    "two-line@5.0.4": [BOTH.id, ONLY5.id],
    "half-fixed@1.0.0": [HALF.id],
    "half-fixed@5.0.0": [HALF.id],
    "line-bound@9.0.0": [NEAR.id, FAR.id],
  };
  return startStub({ query: (q) => ({ vulns: (hits[`${q.package.name}@${q.version}`] ?? []).map((id) => ({ id })) }), vulns: RECORDS });
}

const tarball = (name: string, version: string): string => `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`;
const npmLock = (copies: Record<string, string>): string =>
  JSON.stringify({
    name: "synthetic",
    lockfileVersion: 3,
    packages: {
      "": { name: "synthetic", dependencies: { "two-line": "^5.0.0", parent: "^1.0.0" } },
      "node_modules/parent": { version: "1.0.0", resolved: "https://registry.npmjs.org/parent/-/parent-1.0.0.tgz" },
      ...Object.fromEntries(Object.entries(copies).map(([path, version]) => [path, { version, resolved: tarball(path.slice(path.lastIndexOf("/") + 1), version) }])),
    },
  });
const NPM = npmLock({ "node_modules/two-line": "5.0.4", "node_modules/parent/node_modules/two-line": "1.1.12" });

const PNPM = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      parent:
        specifier: ^1.0.0
        version: 1.0.0
      two-line:
        specifier: ^5.0.0
        version: 5.0.4

packages:

  parent@1.0.0:
    resolution: {integrity: sha512-aaaa}

  two-line@1.1.12:
    resolution: {integrity: sha512-bbbb}

  two-line@5.0.4:
    resolution: {integrity: sha512-cccc}

snapshots:

  parent@1.0.0:
    dependencies:
      two-line: 1.1.12

  two-line@1.1.12: {}

  two-line@5.0.4: {}
`;

const YARN = `# yarn lockfile v1


parent@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/parent/-/parent-1.0.0.tgz#aaaa"
  dependencies:
    two-line "^1.1.0"

two-line@^1.1.0:
  version "1.1.12"
  resolved "https://registry.yarnpkg.com/two-line/-/two-line-1.1.12.tgz#bbbb"

two-line@^5.0.0:
  version "5.0.4"
  resolved "https://registry.yarnpkg.com/two-line/-/two-line-5.0.4.tgz#cccc"
`;
const YARN_PACKAGE = JSON.stringify({ name: "synthetic", dependencies: { "two-line": "^5.0.0", parent: "^1.0.0" } });

/** Runs the real orchestrator with the sca scanner over a throwaway tree. */
async function scan(files: Record<string, string>): Promise<ScanResult> {
  const osv = await stub();
  const dir = mkdtempSync(join(tmpdir(), "bf-multi-"));
  try {
    const root = join(dir, "repo");
    mkdirSync(root);
    for (const [name, text] of Object.entries(files)) writeFileSync(join(root, name), text);
    return await runScan(root, { cacheDir: join(dir, "cache") }, { scanners: [createScaScanner({ baseUrl: osv.url })] });
  } finally {
    await osv.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const byRule = (r: ScanResult, id: string): Finding => {
  const found = r.findings.filter((f) => f.ruleId === id);
  assert.equal(found.length, 1, `one finding for ${id}`);
  return found[0]!;
};

const CASES: [string, Record<string, string>][] = [
  ["package-lock.json", { "package-lock.json": NPM }],
  ["pnpm-lock.yaml", { "pnpm-lock.yaml": PNPM }],
  ["yarn.lock", { "yarn.lock": YARN, "package.json": YARN_PACKAGE }],
];
for (const [manifest, files] of CASES) {
  test(`${manifest}: both installed versions hit by one advisory are kept with their own targets`, async () => {
    const r = await scan(files);
    assert.equal(r.findings.length, 2);
    const both = byRule(r, BOTH.id);
    assert.equal(both.fingerprint, fingerprint({ kind: "dependency", ruleId: BOTH.id, path: manifest, packageKey: "npm/two-line" }), "no version in the fingerprint");
    assert.equal(both.package!.version, "1.1.12", "the lowest version leads");
    const seen = both.package!.affected!.map(({ version, direct, targetVersion }) => ({ version, direct, targetVersion }));
    // 5.0.4 needs 5.0.8, which clears the second advisory on that line too.
    assert.deepEqual(seen, [
      { version: "1.1.12", direct: false, targetVersion: "1.1.13" },
      { version: "5.0.4", direct: true, targetVersion: "5.0.8" },
    ]);
    assert.equal(both.title, "two-line@1.1.12, 5.0.4: Slow pattern in two-line");
    assert.ok(both.description.includes(`Installed: two-line 1.1.12 (transitive), 5.0.4 (direct) in ${manifest}.`), both.description);
    assert.ok(both.description.includes("Fixed in: 1.1.13 for 1.1.12, 5.0.8 for 5.0.4."), both.description);
    assert.equal(both.fix!.targetVersion, "5.0.8");
    assert.match(both.fix!.summary, /1\.1\.12 to 1\.1\.13, 5\.0\.4 to 5\.0\.8/);

    const only = byRule(r, ONLY5.id);
    assert.deepEqual(only.package!.affected!.map((v) => v.version), ["5.0.4"]);
    assert.equal(only.fix!.targetVersion, "5.0.8");

    // The inventory is not annotated, and the result hash covers the new field.
    assert.ok(r.packages.every((p) => p.affected === undefined));
    assert.equal(r.resultSha256, computeResultSha256(r));
    const bare = structuredClone(r);
    delete byRule(bare, BOTH.id).package!.affected;
    assert.notEqual(computeResultSha256(bare), r.resultSha256);

    const bom = toCycloneDx(r);
    assert.deepEqual(bom.vulnerabilities.find((v) => v.id === BOTH.id)!.affects.map((a) => a.ref), ["pkg:npm/two-line@1.1.12", "pkg:npm/two-line@5.0.4"]);
  });
}

test("fixing one of two versions leaves the finding present; fixing both removes it", async () => {
  const before = await scan({ "package-lock.json": NPM });
  const partial = await scan({ "package-lock.json": npmLock({ "node_modules/two-line": "5.0.8", "node_modules/parent/node_modules/two-line": "1.1.12" }) });
  const done = await scan({ "package-lock.json": npmLock({ "node_modules/two-line": "5.0.8", "node_modules/parent/node_modules/two-line": "1.1.13" }) });
  const d = compareScans(before, partial);
  assert.deepEqual(d.fixed.map((f) => f.ruleId), [ONLY5.id]);
  assert.deepEqual(d.unchanged.map((f) => f.ruleId), [BOTH.id]);
  assert.deepEqual(d.versionChanges, [{ fingerprint: byRule(before, BOTH.id).fingerprint, resolved: ["5.0.4"], introduced: [], remaining: ["1.1.12"] }]);
  assert.deepEqual(compareScans(before, done).fixed.map((f) => f.ruleId).sort(), [BOTH.id, ONLY5.id]);
});

test("a version without a fix keeps the finding from claiming one, and the other keeps its target", async () => {
  const r = await scan({ "package-lock.json": npmLock({ "node_modules/half-fixed": "1.0.0", "node_modules/parent/node_modules/half-fixed": "5.0.0" }) });
  const f = byRule(r, HALF.id);
  assert.deepEqual(f.package!.affected!.map((v) => [v.version, v.targetVersion]), [["1.0.0", "1.2.0"], ["5.0.0", undefined]]);
  assert.ok(!("targetVersion" in f.package!.affected![1]!));
  assert.equal(f.fix!.targetVersion, undefined);
  assert.equal(f.fix!.automatable, false);
  assert.ok(f.description.includes("Fixed in: 1.2.0 for 1.0.0, none published for 5.0.0."), f.description);
});

test("an advisory without a fix on the installed line does not push the others across it", async () => {
  const r = await scan({ "package-lock.json": npmLock({ "node_modules/line-bound": "9.0.0" }) });
  const near = byRule(r, NEAR.id);
  const far = byRule(r, FAR.id);
  assert.equal(near.package!.affected![0]!.targetVersion, "9.0.7");
  assert.equal(near.fix!.targetVersion, "9.0.7");
  assert.equal(far.package!.affected![0]!.targetVersion, "11.0.0");
  assert.equal(far.fix!.targetVersion, "11.0.0");
});

test("combined fix commands never drag one release line to another line's target", () => {
  const fix = (manifest: string, affected: AffectedVersion[], ecosystem: PackageRef["ecosystem"] = "npm") => combinedFix({ ecosystem, name: "x", version: affected[0]!.version, manifest, affected });
  const mixed: AffectedVersion[] = [{ version: "1.0.0", direct: false, targetVersion: "1.0.1" }, { version: "2.0.0", direct: true, targetVersion: "2.0.1" }];
  assert.deepEqual(fix("package-lock.json", mixed).commands, ["npm install x@2.0.1", "npm update x"]);
  const pnpm = fix("pnpm-lock.yaml", mixed);
  assert.equal(pnpm.commands, undefined);
  assert.equal(pnpm.automatable, false);
  assert.match(pnpm.summary, /pin each release line separately/);
  assert.deepEqual(fix("Cargo.lock", mixed, "crates.io").commands, ["cargo update -p x@1.0.0 --precise 1.0.1", "cargo update -p x@2.0.0 --precise 2.0.1"]);
  const shared = mixed.map((v) => ({ version: v.version, targetVersion: "2.0.1" }));
  assert.deepEqual(fix("pnpm-lock.yaml", shared).commands, ["pnpm up x@2.0.1"]);
  assert.equal(fix("pnpm-lock.yaml", shared).automatable, true);
  const oneTarget = mixed.map((v) => ({ ...v, targetVersion: "2.0.1" }));
  assert.deepEqual(fix("pnpm-lock.yaml", oneTarget).commands, ["pnpm up -r x@2.0.1", "pnpm up x@2.0.1"]);
});
