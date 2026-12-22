// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { sastScanner } from "../../src/sast/index.js";
import type { ScanContext, SourceFile } from "../../src/model.js";
import { DEFAULT_POLICY } from "../../src/policy.js";

function file(path: string, content: string): SourceFile {
  return { path, absPath: "/virtual/" + path, size: content.length, read: () => content };
}

test("sastScanner.run scans supported files and reports coverage", async () => {
  const ctx: ScanContext = {
    root: "/virtual",
    files: [file("src/a.js", "eval(req.body.x);\n"), file("README.md", "eval(x)\n"), file("bin/setup", "#!/bin/bash\nchmod 777 /tmp/x\n"), file("Makefile", "all:\n")],
    policy: structuredClone(DEFAULT_POLICY),
    options: { offline: true, cacheDir: "/tmp/none", useExternal: false, failOn: "high" },
    log: () => {},
  };
  const out = await sastScanner.run(ctx);
  assert.deepEqual(out.findings.map((f) => f.ruleId).sort(), ["BF-CODE-JS-EVAL", "BF-CODE-SH-CHMOD-WORLD-WRITABLE"]);
  assert.equal(out.coverage.scanner, "sast");
  assert.equal(out.coverage.status, "ran");
  assert.equal(out.coverage.filesExamined, 2);
});
