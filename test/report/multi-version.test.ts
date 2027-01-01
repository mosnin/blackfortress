// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Every report format names every installed version and every location.

import { test } from "node:test";
import assert from "node:assert/strict";
import type { ScanResult } from "../../src/model.js";
import { toCycloneDx } from "../../src/report/cyclonedx.js";
import { toJsonForAgents } from "../../src/report/agent.js";
import { toMarkdown } from "../../src/report/markdown.js";
import { toSarif } from "../../src/report/sarif.js";
import { sampleFindings, sampleResult } from "./sample.js";
import { validateSarif } from "./sarif-validate.js";

const AFFECTED = [
  { version: "3.10.1", direct: false, path: "old-parent > lodash", targetVersion: "3.10.2" },
  { version: "4.17.15", direct: true },
];

function sample(): ScanResult {
  const [f] = sampleFindings();
  const code = sampleFindings().find((x) => x.fingerprint === "bf1:code-eval-2")!;
  delete code.suppressed;
  return sampleResult({
    findings: [
      { ...f!, package: { ...f!.package!, version: "3.10.1", direct: false, affected: AFFECTED }, fix: { type: "upgrade", summary: "Upgrade lodash from 3.10.1 to 3.10.2. No fixed version is published for the installed 4.17.15.", automatable: false } },
      { ...code, otherLocations: [{ path: "src/admin/run.js", startLine: 77 }] },
    ],
  });
}

test("markdown lists each installed version, its target and further locations", () => {
  const md = toMarkdown(sample());
  assert.ok(md.includes("`lodash@3.10.1, 4.17.15`"), md);
  assert.ok(md.includes("  - Installed `3.10.1` (transitive, via `old-parent > lodash`): fixed in `3.10.2`"), md);
  assert.ok(md.includes("  - Installed `4.17.15` (direct): no fixed version published"), md);
  assert.ok(md.includes("  - Also at `src/admin/run.js:77`"), md);
});

test("agent JSON carries every version and location", () => {
  const { findings } = toJsonForAgents(sample());
  assert.deepEqual(findings.find((f) => f.kind === "dependency")!.package!.affected, AFFECTED);
  assert.deepEqual(findings.find((f) => f.kind === "code")!.otherLocations, ["src/admin/run.js:77"]);
  assert.equal(toJsonForAgents(sampleResult()).findings.find((f) => f.kind === "dependency")!.package!.affected, undefined);
});

test("SARIF names every version in the message and keeps the structured list", () => {
  const log = toSarif(sample());
  assert.deepEqual(validateSarif(log), []);
  const results = log.runs[0]!.results;
  const dep = results.find((r) => r.properties["kind"] === "dependency")!;
  for (const text of ["lodash@3.10.1, 4.17.15", "3.10.1 to 3.10.2", "installed 4.17.15"]) assert.ok(dep.message.text.includes(text), dep.message.text);
  assert.deepEqual((dep.properties["package"] as { affected: unknown }).affected, AFFECTED);
  const code = results.find((r) => r.properties["kind"] === "code")!;
  assert.deepEqual(code.relatedLocations!.map((l) => [l.id, l.physicalLocation.artifactLocation.uri, l.physicalLocation.region!.startLine]), [[1, "src/admin/run.js", 77]]);
});

test("SARIF rule help keeps the fix of every finding that shares the rule", () => {
  const [f] = sampleFindings();
  const second = { ...f!, fingerprint: "bf1:second", package: { ...f!.package!, manifest: "apps/web/package-lock.json" }, fix: { ...f!.fix!, summary: "Upgrade lodash to 4.17.22" } };
  const [rule] = toSarif(sampleResult({ findings: [f!, second] })).runs[0]!.tool.driver.rules;
  assert.ok(rule!.help.text.includes("Upgrade lodash to 4.17.21") && rule!.help.text.includes("Upgrade lodash to 4.17.22"), rule!.help.text);
});

test("CycloneDX has a component per version, each referenced by the vulnerability", () => {
  const bom = toCycloneDx(sample());
  const [v] = bom.vulnerabilities;
  assert.deepEqual(v!.affects, [
    { ref: "pkg:npm/lodash@3.10.1", versions: [{ version: "3.10.1", status: "affected" }] },
    { ref: "pkg:npm/lodash@4.17.15", versions: [{ version: "4.17.15", status: "affected" }] },
  ]);
  const refs = bom.components.map((c) => c["bom-ref"]);
  assert.equal(new Set(refs).size, refs.length);
  for (const a of v!.affects) assert.ok(refs.includes(a.ref), a.ref);
});

test("CycloneDX components name every manifest that locks the same version", () => {
  const c = toCycloneDx(sampleResult()).components.find((x) => x["bom-ref"] === "pkg:npm/lodash@4.17.15")!;
  assert.deepEqual(c.properties!.filter((p) => p.name === "blackfortress:manifest").map((p) => p.value), ["package-lock.json", "packages/web/package-lock.json"]);
});
