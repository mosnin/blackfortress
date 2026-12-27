// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { scanCode } from "../../src/sast/engine.js";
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

test("code after a comment that ends in a lone carriage return is checked", () => {
  const at = (text: string): number[] => scanCode("src/a.js", text).map((f) => f.location!.startLine!);
  const code = 'const { exec } = require("child_process"); // note\nexec("ls " + req.query.dir);\n';
  assert.ok(at(code).includes(2));
  assert.deepEqual(at(code.replaceAll("\n", "\r")), at(code));
  // These end a comment for JavaScript, and no line for an editor.
  for (const sep of ["\u2028", "\u2029"]) assert.ok(at(code.replace("note\n", `note${sep}`)).includes(1));
});

test("a finding names every line it takes to report it, and no more", () => {
  const lines = (text: string): (number | undefined)[][] => scanCode("a.py", text).filter((f) => f.ruleId === "BF-CODE-PY-SQL-INJECTION").map((f) => [f.location!.startLine, f.location!.endLine]);
  assert.deepEqual(lines(`cur.execute("SELECT * FROM t WHERE name = '%s'" % name)\nlog(name)\n`), [[1, 1]]);
  assert.deepEqual(lines(`cur.execute(\n    "SELECT * FROM t WHERE name = '%s'" % name\n)\nlog(name)\n`), [[1, 2]]);
});
