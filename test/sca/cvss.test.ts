// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { cvss2BaseScore, cvss3BaseScore, decideSeverity, isCvss4Vector, roundup31, severityFromLabel, severityFromScore } from "../../src/sca/cvss.js";

test("CVSS v3.1 base scores for known vectors", () => {
  const cases: [string, number][] = [
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
    // Spec arithmetic: 6.42*0.22 + 8.22*0.55*0.44*0.27*0.62 = 1.7454, Roundup gives 1.8.
    ["CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10],
    ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8],
    ["CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9],
    ["CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8],
    ["CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4],
    ["CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0],
    ["CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8],
  ];
  for (const [v, s] of cases) assert.equal(cvss3BaseScore(v)?.score, s, v);
});

test("CVSS v3 rejects malformed vectors and ignores temporal metrics", () => {
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H"), null);
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), null);
  assert.equal(cvss3BaseScore("CVSS:2.0/AV:N"), null);
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O")?.score, 9.8);
});

test("roundup per v3.1 avoids floating point artefacts", () => {
  assert.equal(roundup31(4.0), 4.0);
  assert.equal(roundup31(4.02), 4.1);
  assert.equal(roundup31(4.000000000000001), 4.0);
});

test("CVSS v2 base scores", () => {
  assert.equal(cvss2BaseScore("AV:N/AC:L/Au:N/C:P/I:P/A:P"), 7.5);
  assert.equal(cvss2BaseScore("AV:N/AC:M/Au:N/C:N/I:P/A:N"), 4.3);
  assert.equal(cvss2BaseScore("AV:N/AC:L/Au:N/C:C/I:C/A:C"), 10);
});

test("severity bands", () => {
  assert.equal(severityFromScore(9.8), "critical");
  assert.equal(severityFromScore(9.0), "critical");
  assert.equal(severityFromScore(8.9), "high");
  assert.equal(severityFromScore(7.0), "high");
  assert.equal(severityFromScore(6.1), "medium");
  assert.equal(severityFromScore(4.0), "medium");
  assert.equal(severityFromScore(1.9), "low");
  assert.equal(severityFromScore(0), "info");
  assert.equal(severityFromLabel("MODERATE"), "medium");
  assert.equal(severityFromLabel("unknown"), null);
});

test("decideSeverity prefers computed v3, then the database label for v4-only records, then the default", () => {
  const v3 = decideSeverity({ severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" }], database_specific: { severity: "HIGH" } });
  assert.equal(v3.severity, "medium");
  assert.equal(v3.basis, "cvss");
  assert.equal(v3.cvss?.score, 6.1);
  const v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
  assert.equal(isCvss4Vector(v4), true);
  const only4 = decideSeverity({ severity: [{ type: "CVSS_V4", score: v4 }], database_specific: { severity: "CRITICAL" } });
  assert.deepEqual([only4.severity, only4.basis, only4.cvss], ["critical", "database", undefined]);
  const eco = decideSeverity({ affected: [{ ecosystem_specific: { severity: "low" } }] });
  assert.deepEqual([eco.severity, eco.basis], ["low", "ecosystem"]);
  const none = decideSeverity({});
  assert.equal(none.severity, "medium");
  assert.equal(none.basis, "default");
  assert.ok(none.confidence < 0.9);
});
