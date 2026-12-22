// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Known malicious packages are critical and never "fixed" by an upgrade.
// Every package, id and record here is made up.

import { test } from "node:test";
import assert from "node:assert/strict";
import { parseOsvScannerJson } from "../../src/external/osv-scanner.js";
import { fingerprint } from "../../src/fingerprint.js";
import type { Finding } from "../../src/model.js";
import { dedupeFindings } from "../../src/scan.js";
import { decideSeverity } from "../../src/sca/cvss.js";
import { applyMaliciousRemedy, isMaliciousAdvisory } from "../../src/sca/malicious.js";

const MAL = "MAL-0000-1";

function dep(over: Partial<Finding> = {}): Finding {
  const ruleId = over.ruleId ?? MAL;
  return {
    fingerprint: fingerprint({ kind: "dependency", ruleId, path: "package-lock.json", packageKey: "npm/bad-example" }),
    kind: "dependency",
    ruleId,
    title: "bad-example@1.0.0: test",
    description: "About it.\n\nFixed in 1.0.1.",
    severity: "medium",
    confidence: 0.5,
    package: { ecosystem: "npm", name: "bad-example", version: "1.0.0", manifest: "package-lock.json", affected: [{ version: "1.0.0", targetVersion: "1.0.1" }] },
    fix: { type: "upgrade", summary: "Upgrade", targetVersion: "1.0.1", commands: ["npm install bad-example@1.0.1"], automatable: true },
    source: "bf-sca",
    ...over,
  };
}

function assertRemoved(f: Finding): void {
  assert.equal(f.fix?.type, "remove");
  assert.equal(f.fix.targetVersion, undefined);
  assert.equal(f.fix.commands, undefined);
  assert.equal(f.fix.automatable, false);
  assert.match(f.fix.summary, /Remove bad-example 1\.0\.0.*exposed.*rotate the credentials/);
  assert.ok(f.package!.affected!.every((v) => v.targetVersion === undefined));
  assert.doesNotMatch(f.description, /Fixed in/);
}

test("isMaliciousAdvisory judges ids, lists, findings and records", () => {
  assert.equal(isMaliciousAdvisory(MAL), true);
  assert.equal(isMaliciousAdvisory([" mal-2000-7 "]), true);
  assert.equal(isMaliciousAdvisory(new Set(["GHSA-x", MAL])), true);
  assert.equal(isMaliciousAdvisory(dep()), true);
  assert.equal(isMaliciousAdvisory(dep({ ruleId: "GHSA-aaaa-aaaa-aaaa", references: [MAL] })), true);
  assert.equal(isMaliciousAdvisory({ id: "GHSA-aaaa-aaaa-aaaa", aliases: [MAL] }), true);
  for (const x of ["GHSA-MAL-1", "CVE-2024-1", "https://example.invalid/MAL-0000-1", "", [], {}, null, undefined, { aliases: "MAL-1" as unknown as string[] }, { references: [{ url: MAL }] }]) assert.equal(isMaliciousAdvisory(x), false, JSON.stringify(x));
});

test("decideSeverity: malicious wins over any score, label or missing data", () => {
  for (const rec of [{ id: MAL }, { id: "GHSA-x", aliases: [MAL] }, { id: MAL, database_specific: { severity: "LOW" }, severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L" }] }]) {
    const d = decideSeverity(rec);
    assert.equal(d.severity, "critical");
    assert.equal(d.basis, "malicious");
  }
});

test("applyMaliciousRemedy: no upgrade for the malicious version, whichever advisory proposes it; idempotent", () => {
  const other = dep({ ruleId: "GHSA-aaaa-aaaa-aaaa" });
  const elsewhere = dep({ ruleId: "GHSA-aaaa-aaaa-aaaa", package: { ...dep().package!, manifest: "b/package-lock.json" } });
  const input = [dep(), other, elsewhere];
  const before = structuredClone(input);
  const out = applyMaliciousRemedy(input);
  assert.deepEqual(input, before, "the input is not changed");
  assertRemoved(out[0]!);
  assert.equal(out[0]!.severity, "critical");
  assertRemoved(out[1]!);
  assert.equal(out[1]!.severity, "medium", "the other advisory keeps its own severity");
  assert.deepEqual(out[2], elsewhere);
  assert.deepEqual(applyMaliciousRemedy(out), out);
});

test("dedupe: an external tool that knows the package is malicious overrides the built-in upgrade", () => {
  const builtin = dep({ ruleId: "GHSA-aaaa-aaaa-aaaa" });
  const external = dep({ ruleId: MAL, references: ["GHSA-aaaa-aaaa-aaaa"], source: "osv-scanner", severity: "critical" });
  const out = dedupeFindings([{ finding: builtin, external: false }, { finding: external, external: true }]);
  assert.equal(out.length, 1);
  assert.equal(out[0]!.severity, "critical");
  assertRemoved(out[0]!);
});

test("osv-scanner output: a MAL id or alias is critical, with or without the record, whatever max_severity says", () => {
  const pkg = (groups: unknown[], vulnerabilities: unknown[]): string =>
    JSON.stringify({ results: [{ source: { path: "/r/package-lock.json" }, packages: [{ package: { name: "bad-example", version: "1.0.0", ecosystem: "npm" }, groups, vulnerabilities }] }] });
  const fixed = [{ package: { ecosystem: "npm", name: "bad-example" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }] }];
  const cases = [
    pkg([{ ids: [MAL], aliases: [MAL], max_severity: "" }], [{ id: MAL }]),
    pkg([{ ids: [MAL], aliases: [] }], []),
    pkg([], [{ id: "GHSA-aaaa-aaaa-aaaa", aliases: [MAL], affected: fixed }]),
    pkg([{ ids: ["GHSA-aaaa-aaaa-aaaa", MAL], aliases: [], max_severity: "3.1" }], [{ id: MAL, affected: fixed }]),
  ];
  for (const c of cases) {
    const [f] = parseOsvScannerJson(c, "/r").findings;
    assert.equal(f!.severity, "critical", c);
    assertRemoved(f!);
  }
});
