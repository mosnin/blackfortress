// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import * as report from "../../src/report/index.js";
import { sampleResult } from "./sample.js";

test("index re-exports the writers", () => {
  assert.equal(typeof report.toSarif, "function");
  assert.equal(typeof report.toCycloneDx, "function");
  assert.equal(typeof report.toMarkdown, "function");
  assert.equal(typeof report.toJsonForAgents, "function");
});

test("agent JSON wraps finding text as untrusted and caps length", () => {
  const j = report.toJsonForAgents(sampleResult());
  assert.equal(j.note, report.UNTRUSTED_NOTE);
  assert.equal(j.verdict, "fail");
  assert.equal(j.findings.length, 7);
  assert.equal(j.findings[0]!.severity, "critical");
  for (const f of j.findings) {
    assert.ok(f.untrusted.description.length <= 400);
    assert.ok(f.untrusted.title.length <= 400);
    assert.equal((f as unknown as Record<string, unknown>).title, undefined);
    assert.equal((f as unknown as Record<string, unknown>).description, undefined);
  }
  const evalF = j.findings.find((f) => f.fingerprint === "bf1:code-eval")!;
  assert.ok(evalF.untrusted.description.endsWith("..."));
  const dep = j.findings.find((f) => f.fingerprint === "bf1:dep-lodash-proto")!;
  assert.equal(dep.location, "package-lock.json");
  assert.deepEqual(dep.fix, { type: "upgrade", automatable: true, targetVersion: "4.17.21", commands: ["npm install lodash@4.17.21"] });
  const sec = j.findings.find((f) => f.fingerprint === "bf1:secret-aws")!;
  assert.equal(sec.location, "config/dev.env:3");
  const sup = j.findings.find((f) => f.fingerprint === "bf1:dep-scoped")!;
  assert.deepEqual(sup.suppressed, { by: "policy", expires: "2027-06-30" });
  assert.match(sup.untrusted.suppressionReason!, /False positive/);
  assert.equal(j.inputSha256, "a".repeat(64));
});
