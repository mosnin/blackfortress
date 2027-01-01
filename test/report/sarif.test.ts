// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { toSarif, SARIF_FINGERPRINT_KEY } from "../../src/report/sarif.js";
import { sampleResult } from "./sample.js";
import { validateSarif } from "./sarif-validate.js";

test("SARIF output passes the structural validator", () => {
  const log = toSarif(sampleResult());
  assert.deepEqual(validateSarif(log), []);
  assert.deepEqual(validateSarif(JSON.parse(JSON.stringify(log))), []);
});

test("validator catches broken documents", () => {
  const log = JSON.parse(JSON.stringify(toSarif(sampleResult())));
  log.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri = "/etc/passwd";
  log.runs[0].results[1].locations[0].physicalLocation.region.startLine = 0;
  log.runs[0].results[2].ruleId = "NOPE";
  const errs = validateSarif(log);
  assert.ok(errs.some((e) => e.includes("absolute")));
  assert.ok(errs.some((e) => e.includes("startLine")));
  assert.ok(errs.some((e) => e.includes("not in rules")));
});

test("driver metadata and schema", () => {
  const log = toSarif(sampleResult());
  assert.equal(log.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
  assert.equal(log.version, "2.1.0");
  assert.equal(log.runs.length, 1);
  const d = log.runs[0]!.tool.driver;
  assert.equal(d.name, "BlackFortress");
  assert.equal(d.informationUri, "https://github.com/mosnin/blackfortress");
  assert.equal(d.version, "0.1.0");
});

test("rules are deduplicated by ruleId and keep the highest severity", () => {
  const log = toSarif(sampleResult());
  const run = log.runs[0]!;
  const ids = run.tool.driver.rules.map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(ids.filter((i) => i === "BF-CODE-EVAL").length, 1);
  assert.equal(run.results.filter((r) => r.ruleId === "BF-CODE-EVAL").length, 2);
  const evalRule = run.tool.driver.rules.find((r) => r.id === "BF-CODE-EVAL")!;
  assert.equal(evalRule.properties["security-severity"], "8.0");
  assert.ok(evalRule.properties.tags.includes("code"));
  assert.ok(evalRule.properties.tags.includes("external/cwe/cwe-95"));
  assert.ok(evalRule.properties.tags.includes("CWE-95"));
});

test("security-severity comes from CVSS when present, else the mapping", () => {
  const rules = toSarif(sampleResult()).runs[0]!.tool.driver.rules;
  const byId = new Map(rules.map((r) => [r.id, r]));
  assert.equal(byId.get("GHSA-p6mc-m468-83gw")!.properties["security-severity"], "7.4");
  assert.equal(byId.get("BF-SECRET-AWS-KEY")!.properties["security-severity"], "9.5");
  assert.equal(byId.get("GHSA-aaaa-bbbb-cccc")!.properties["security-severity"], "5.5");
  assert.equal(byId.get("BF-POLICY-IGNORE-EXPIRED")!.properties["security-severity"], "3.0");
  assert.equal(byId.get("GHSA-p6mc-m468-83gw")!.helpUri, "https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw");
});

test("levels map critical and high to error, medium to warning, low to note", () => {
  const results = toSarif(sampleResult()).runs[0]!.results;
  const level = (fp: string) => results.find((r) => r.partialFingerprints[SARIF_FINGERPRINT_KEY] === fp)!.level;
  assert.equal(level("bf1:secret-aws"), "error");
  assert.equal(level("bf1:dep-lodash-proto"), "error");
  assert.equal(level("bf1:code-eval"), "warning");
  assert.equal(level("bf1:policy-expired"), "note");
});

test("locations are relative and line numbers at least 1", () => {
  const results = toSarif(sampleResult()).runs[0]!.results;
  const loc = (fp: string) => results.find((r) => r.partialFingerprints[SARIF_FINGERPRINT_KEY] === fp)!.locations[0]!.physicalLocation;
  assert.equal(loc("bf1:secret-aws").artifactLocation.uri, "config/dev.env");
  assert.equal(loc("bf1:secret-aws").region!.startLine, 3);
  assert.equal(loc("bf1:secret-aws").region!.startColumn, 19);
  assert.equal(loc("bf1:code-eval").region!.startLine, 1);
  assert.equal(loc("bf1:dep-lodash-proto").artifactLocation.uri, "package-lock.json");
  assert.equal(loc("bf1:dep-lodash-proto").region!.startLine, 1);
  assert.equal(loc("bf1:dep-scoped").artifactLocation.uri, "packages/web/package-lock.json");
  assert.equal(loc("bf1:policy-expired").artifactLocation.uri, ".blackfortress.json");
});

test("suppressed findings carry suppressions with justification", () => {
  const results = toSarif(sampleResult()).runs[0]!.results;
  const scoped = results.find((r) => r.partialFingerprints[SARIF_FINGERPRINT_KEY] === "bf1:dep-scoped")!;
  assert.deepEqual(scoped.suppressions, [{ kind: "external", status: "accepted", justification: "False positive: the vulnerable code path is never bundled" }]);
  const inline = results.find((r) => r.partialFingerprints[SARIF_FINGERPRINT_KEY] === "bf1:code-eval-2")!;
  assert.equal(inline.suppressions![0]!.kind, "inSource");
  const active = results.find((r) => r.partialFingerprints[SARIF_FINGERPRINT_KEY] === "bf1:secret-aws")!;
  assert.equal(active.suppressions, undefined);
});

test("result properties carry package info", () => {
  const results = toSarif(sampleResult()).runs[0]!.results;
  const r = results.find((x) => x.partialFingerprints[SARIF_FINGERPRINT_KEY] === "bf1:dep-lodash-proto")!;
  assert.deepEqual(r.properties.package, { ecosystem: "npm", name: "lodash", version: "4.17.15", manifest: "package-lock.json", direct: true });
  assert.equal(r.properties.fixVersion, "4.17.21");
  assert.match(r.message.text, /lodash@4\.17\.15/);
});

test("failed coverage becomes a tool execution notification", () => {
  const inv = toSarif(sampleResult()).runs[0]!.invocations[0]!;
  assert.equal(inv.executionSuccessful, false);
  assert.equal(inv.toolExecutionNotifications.length, 1);
  assert.match(inv.toolExecutionNotifications[0]!.message.text, /gitleaks: failed/);
});

test("empty result is still valid SARIF", () => {
  const log = toSarif(sampleResult({ findings: [], coverage: [] }));
  assert.deepEqual(validateSarif(log), []);
  assert.equal(log.runs[0]!.results.length, 0);
  assert.equal(log.runs[0]!.invocations[0]!.executionSuccessful, true);
});

test("paths with spaces and Windows separators are encoded", () => {
  const r = sampleResult({
    findings: [
      { fingerprint: "bf1:x", kind: "code", ruleId: "R", title: "t", description: "d", severity: "low", confidence: 1, location: { path: "dir with space\\file#1.js", startLine: 2 }, source: "s" },
    ],
  });
  const log = toSarif(r);
  assert.deepEqual(validateSarif(log), []);
  assert.equal(log.runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri, "dir%20with%20space/file%231.js");
});

test("output is deterministic", () => {
  assert.equal(JSON.stringify(toSarif(sampleResult())), JSON.stringify(toSarif(sampleResult())));
});
