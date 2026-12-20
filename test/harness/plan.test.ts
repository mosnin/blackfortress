// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { planFixes } from "../../src/harness/plan.js";
import { fingerprint } from "../../src/fingerprint.js";
import { SCHEMA_VERSION, type Finding, type PackageRef, type ScanResult } from "../../src/model.js";
import { cleanup, tempRepo } from "./helpers.js";

function dep(id: string, pkg: PackageRef, target: string | undefined, severity: Finding["severity"] = "high"): Finding {
  return {
    fingerprint: fingerprint({ kind: "dependency", ruleId: id, path: pkg.manifest, packageKey: `${pkg.ecosystem}/${pkg.name}` }),
    kind: "dependency",
    ruleId: id,
    title: id,
    description: "fake",
    severity,
    confidence: 1,
    package: pkg,
    fix: target ? { type: "upgrade", summary: `to ${target}`, targetVersion: target, automatable: true } : { type: "upgrade", summary: "none", automatable: false },
    source: "bf-sca",
  };
}

function result(findings: Finding[]): ScanResult {
  return {
    schema: SCHEMA_VERSION,
    tool: { name: "blackfortress", version: "0.1.0" },
    startedAt: "2026-12-20T00:00:00.000Z",
    finishedAt: "2026-12-20T00:00:01.000Z",
    inputs: { root: "/x", inputSha256: "", filesExamined: 0, packages: 0, advisorySource: "offline" },
    coverage: [],
    findings,
    packages: [],
    summary: { total: 0, active: 0, suppressed: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, byKind: { dependency: 0, secret: 0, code: 0, config: 0, license: 0, policy: 0 } },
    verdict: "fail",
    failOn: "high",
    resultSha256: "",
  };
}

test("dependency findings group per package and manifest into one upgrade to the highest target", () => {
  const root = tempRepo({ "package-lock.json": "{}", "package.json": "{}", "web/package-lock.json": "{}" });
  try {
    const lodash: PackageRef = { ecosystem: "npm", name: "lodash", version: "4.17.15", manifest: "package-lock.json", direct: true };
    const webLodash: PackageRef = { ...lodash, manifest: "web/package-lock.json", direct: false };
    const plans = planFixes(
      result([
        dep("GHSA-1111-1111-1111", lodash, "4.17.21", "medium"),
        dep("GHSA-2222-2222-2222", lodash, "4.18.0", "critical"),
        dep("GHSA-3333-3333-3333", lodash, "4.17.19"),
        dep("GHSA-1111-1111-1111", webLodash, "4.17.21"),
      ]),
      root,
    );
    assert.equal(plans.length, 2);
    const top = plans.find((p) => p.package?.manifest === "package-lock.json")!;
    assert.equal(top.kind, "upgrade");
    assert.equal(top.severity, "critical");
    assert.equal(top.package?.targetVersion, "4.18.0");
    assert.deepEqual(top.ruleIds, ["GHSA-1111-1111-1111", "GHSA-2222-2222-2222", "GHSA-3333-3333-3333"]);
    assert.equal(top.fingerprints.length, 3);
    assert.deepEqual(top.commands, ["npm install lodash@4.18.0"]);
    assert.deepEqual(top.filesExpectedToChange, ["package-lock.json", "package.json"]);
    assert.equal(top.workingDirectory, ".");
    assert.equal(top.automatable, true);
    assert.equal(top.requiresHuman, false);
    assert.ok(top.verification.some((v) => v.includes("bf verify")));
    assert.equal(plans[0], top, "critical plan sorts first");

    const web = plans.find((p) => p.package?.manifest === "web/package-lock.json")!;
    assert.equal(web.workingDirectory, "web");
    assert.deepEqual(web.filesExpectedToChange, ["web/package-lock.json"], "web/package.json does not exist");
    assert.deepEqual(web.commands, ["npm update lodash"]);
    assert.ok(web.notes.some((n) => n.includes("transitive")));
  } finally {
    cleanup(root);
  }
});

test("a package with an advisory that has no fix is not automatable", () => {
  const root = tempRepo({});
  try {
    const pkg: PackageRef = { ecosystem: "PyPI", name: "requests", version: "2.0.0", manifest: "requirements.txt", direct: true };
    const [p] = planFixes(result([dep("PYSEC-1", pkg, "2.31.0"), dep("PYSEC-2", pkg, undefined)]), root);
    assert.equal(p!.package?.targetVersion, "2.31.0");
    assert.equal(p!.automatable, false);
    assert.equal(p!.requiresHuman, true);
    assert.ok(p!.notes.some((n) => n.includes("PYSEC-2")));
  } finally {
    cleanup(root);
  }
});

test("secrets get a rotate plan, code gets an edit plan, suppressed findings are skipped", () => {
  const secret: Finding = {
    fingerprint: "bf1:secret",
    kind: "secret",
    ruleId: "BF-SECRET-AWS-ACCESS-KEY",
    title: "AWS key",
    description: "d",
    severity: "critical",
    confidence: 0.9,
    location: { path: "src/config.ts", startLine: 4, snippet: "AKIA****" },
    source: "bf-secrets",
  };
  const code: Finding = {
    fingerprint: "bf1:code",
    kind: "code",
    ruleId: "BF-CODE-JS-EVAL",
    title: "eval",
    description: "d",
    severity: "high",
    confidence: 0.9,
    location: { path: "src/a.js", startLine: 10 },
    fix: { type: "edit", summary: "Replace eval with JSON.parse.", automatable: false },
    source: "bf-sast",
  };
  const ignored: Finding = { ...code, fingerprint: "bf1:ignored", suppressed: { reason: "accepted", by: "policy" } };
  const root = tempRepo({});
  const plans = planFixes(result([code, secret, ignored]), root);
  cleanup(root);
  assert.equal(plans.length, 2);
  const [s, c] = plans;
  assert.equal(s!.kind, "rotate-secret");
  assert.equal(s!.automatable, false);
  assert.equal(s!.requiresHuman, true);
  assert.ok(s!.steps[0]!.includes("rotate"));
  assert.ok(s!.steps.some((x) => x.includes("history")));
  assert.ok(s!.steps.some((x) => x.includes("environment")));
  assert.equal(s!.locations[0]!.snippet, undefined, "snippets never copied into plans");
  assert.equal(c!.kind, "edit");
  assert.ok(c!.steps.some((x) => x.includes("Replace eval with JSON.parse.")));
  assert.ok(c!.title.includes("src/a.js:10"));
  assert.deepEqual(c!.filesExpectedToChange, ["src/a.js"]);
});
