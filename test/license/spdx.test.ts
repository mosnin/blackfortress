// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateExpression, formatSpdx, parseSpdx, SpdxParseError, toDnf, termString } from "../../src/license/spdx.js";

test("parser precedence and formatting", () => {
  const cases: [string, string][] = [
    ["MIT", "MIT"],
    ["mit or apache-2.0", "mit OR apache-2.0"],
    ["MIT AND BSD-3-Clause OR Apache-2.0", "MIT AND BSD-3-Clause OR Apache-2.0"],
    ["MIT AND (BSD-3-Clause OR Apache-2.0)", "MIT AND (BSD-3-Clause OR Apache-2.0)"],
    ["((MIT))", "MIT"],
    ["GPL-2.0-only WITH Classpath-exception-2.0 OR MIT", "GPL-2.0-only WITH Classpath-exception-2.0 OR MIT"],
    ["GPL-2.0+", "GPL-2.0+"],
    ["LicenseRef-Custom AND DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2", "LicenseRef-Custom AND DocumentRef-spdx-tool-1.2:LicenseRef-MIT-Style-2"],
  ];
  for (const [input, expected] of cases) assert.equal(formatSpdx(parseSpdx(input)), expected, input);
  const tree = parseSpdx("A-1 OR B-1 AND C-1");
  assert.equal(tree.type, "or");
});

test("parser rejects malformed expressions", () => {
  for (const bad of ["", "MIT OR", "(MIT", "MIT)", "AND MIT", "MIT WITH", "MIT License", "MIT,Apache-2.0", "MIT Or Apache-2.0"]) {
    assert.throws(() => parseSpdx(bad), SpdxParseError, bad);
  }
});

test("DNF expansion", () => {
  const dnf = toDnf(parseSpdx("(A-1 OR B-1) AND (C-1 OR D-1)")).map((b) => b.map(termString).join("+"));
  assert.deepEqual(dnf, ["A-1+C-1", "A-1+D-1", "B-1+C-1", "B-1+D-1"]);
});

test("policy evaluation table", () => {
  const deny = ["GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later"];
  const rows: [string, { deny: string[]; allow?: string[] }, boolean][] = [
    ["MIT", { deny }, true],
    ["GPL-3.0-only", { deny }, false],
    ["MIT OR GPL-3.0-only", { deny }, true],
    ["(MIT AND AGPL-3.0-only)", { deny }, false],
    ["MIT AND (Apache-2.0 OR GPL-3.0-only)", { deny }, true],
    ["(MIT OR GPL-3.0-only) AND AGPL-3.0-only", { deny }, false],
    ["GPL-3.0", { deny }, false],
    ["GPL-3.0+", { deny }, false],
    ["gpl-3.0-only", { deny }, false],
    ["GPL-2.0-only", { deny }, true],
    ["MIT", { deny: [], allow: ["MIT", "Apache-2.0"] }, true],
    ["BSD-3-Clause", { deny: [], allow: ["MIT", "Apache-2.0"] }, false],
    ["BSD-3-Clause OR Apache-2.0", { deny: [], allow: ["MIT", "Apache-2.0"] }, true],
    ["MIT AND BSD-3-Clause", { deny: [], allow: ["MIT", "Apache-2.0"] }, false],
    ["MIT", { deny: ["MIT"], allow: ["MIT"] }, false],
    ["GPL-2.0-only WITH Classpath-exception-2.0", { deny: ["GPL-2.0-only"] }, false],
    ["GPL-2.0-only WITH Classpath-exception-2.0", { deny: ["GPL-2.0-only"], allow: ["GPL-2.0-only WITH Classpath-exception-2.0"] }, true],
    ["GPL-2.0-only", { deny: ["GPL-2.0"] }, false],
  ];
  for (const [expr, policy, ok] of rows) {
    assert.equal(evaluateExpression(expr, policy).acceptable, ok, `${expr} with ${JSON.stringify(policy)}`);
  }
});

test("evaluation explains why", () => {
  const denied = evaluateExpression("MIT AND AGPL-3.0-only", { deny: ["AGPL-3.0-only"] });
  assert.deepEqual(denied.denied, ["AGPL-3.0-only"]);
  const notAllowed = evaluateExpression("BSD-2-Clause", { deny: [], allow: ["MIT"] });
  assert.deepEqual(notAllowed.notAllowed, ["BSD-2-Clause"]);
  const chosen = evaluateExpression("GPL-3.0-only OR MIT", { deny: ["GPL-3.0-only"] });
  assert.deepEqual(chosen.chosen, ["MIT"]);
});
