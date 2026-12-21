// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { compareScans, computeResultSha256, markStatus } from "../src/baseline.js";
import type { Finding, ScanResult } from "../src/model.js";

function f(fp: string): Finding {
  return { fingerprint: fp, kind: "code", ruleId: "R", title: "t", description: "d", severity: "low", confidence: 1, source: "bf-sast" };
}

function result(fps: string[]): ScanResult {
  return {
    schema: "blackfortress.scan.v1",
    tool: { name: "blackfortress", version: "0.1.0" },
    startedAt: "2026-01-01T00:00:00.000Z",
    finishedAt: "2026-01-01T00:00:01.000Z",
    inputs: { root: "/r", inputSha256: "x", filesExamined: 0, packages: 0, advisorySource: "offline" },
    coverage: [],
    findings: fps.map(f),
    packages: [],
    summary: { total: 0, active: 0, suppressed: 0, bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, byKind: { dependency: 0, secret: 0, code: 0, config: 0, license: 0, policy: 0 } },
    verdict: "pass",
    failOn: "high",
    resultSha256: "",
  };
}

const fps = (xs: Finding[]) => xs.map((x) => x.fingerprint);

test("compareScans: added, fixed, unchanged", () => {
  const d = compareScans(result(["a", "b"]), result(["b", "c"]));
  assert.deepEqual(fps(d.added), ["c"]);
  assert.deepEqual(fps(d.fixed), ["a"]);
  assert.deepEqual(fps(d.unchanged), ["b"]);
  assert.deepEqual(fps(d.regressed), []);
});

test("compareScans: reappearing fixed fingerprint is a regression", () => {
  const d = compareScans(result(["b"]), result(["b", "c", "d"]), ["c"]);
  assert.deepEqual(fps(d.regressed), ["c"]);
  assert.deepEqual(fps(d.added), ["d"]);
});

test("markStatus sets status and reseals the hash", () => {
  const r = markStatus(result(["a", "b", "c"]), result(["a"]), ["b"]);
  assert.deepEqual(r.findings.map((x) => x.status), ["existing", "regressed", "new"]);
  assert.equal(r.resultSha256, computeResultSha256(r));
  const none = markStatus(result(["a"]), null);
  assert.equal(none.findings[0]!.status, "new");
});

function withVersions(fp: string, versions: string[] | null): ScanResult {
  const r = result([fp]);
  const pkg = { ecosystem: "npm" as const, name: "x", version: versions?.[0] ?? "1.0.0", manifest: "package-lock.json" };
  r.findings[0]!.package = versions ? { ...pkg, affected: versions.map((version) => ({ version })) } : pkg;
  return r;
}

test("compareScans: fixing one of two installed versions is not fixed", () => {
  const d = compareScans(withVersions("a", ["1.1.0", "2.0.0"]), withVersions("a", ["2.0.0"]));
  assert.deepEqual(fps(d.fixed), []);
  assert.deepEqual(fps(d.unchanged), ["a"]);
  assert.deepEqual(d.versionChanges, [{ fingerprint: "a", resolved: ["1.1.0"], introduced: [], remaining: ["2.0.0"] }]);
});

test("compareScans: a further vulnerable version on a known finding is reported", () => {
  const d = compareScans(withVersions("a", ["1.1.0"]), withVersions("a", ["1.1.0", "2.0.0"]));
  assert.deepEqual(fps(d.added), []);
  assert.deepEqual(d.versionChanges, [{ fingerprint: "a", resolved: [], introduced: ["2.0.0"], remaining: ["1.1.0"] }]);
  assert.deepEqual(compareScans(withVersions("a", ["1.1.0"]), withVersions("a", ["1.1.0"])).versionChanges, []);
  // A baseline from before package.affected cannot say what it covered.
  assert.deepEqual(compareScans(withVersions("a", null), withVersions("a", ["1.0.0", "2.0.0"])).versionChanges, []);
});
