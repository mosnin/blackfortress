// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { cleanup, gitAvailable, gitInit, tempRepo, writeFiles } from "./helpers.js";

const SCRIPT = resolve(import.meta.dirname, "..", "..", "..", "scripts", "provenance-check.mjs");
const HEADER = "// SPDX-License-Identifier: MIT\n// Copyright (c) 2026 mosnin\n";

function run(root: string): { code: number | null; err: string } {
  const r = spawnSync(process.execPath, [SCRIPT, root], { encoding: "utf8" });
  return { code: r.status, err: r.stderr };
}

test("provenance check passes a clean tree and flags each kind of problem", { skip: !gitAvailable() }, () => {
  const root = tempRepo({
    "package.json": JSON.stringify({ name: "x", devDependencies: { typescript: "1" } }),
    "src/a.ts": HEADER + "export const a = 1;\n",
    "src/cli.ts": "#!/usr/bin/env node\n" + HEADER + "export {};\n",
    "PROVENANCE.md": "History: a fork of Comp " + "AI was rejected.\n",
  });
  try {
    gitInit(root);
    assert.equal(run(root).code, 0);

    writeFiles(root, {
      "src/b.ts": "export const b = 2;\n",
      "docs/x.md": "Ported from tryc" + "ompai.\n",
      "README.md": "A dash \u2014 here.\n",
      "package.json": JSON.stringify({ name: "x", dependencies: { leftpad: "1" } }),
    });
    const r = run(root);
    assert.equal(r.code, 1);
    assert.match(r.err, /src\/b\.ts:1: missing the SPDX MIT header/);
    assert.match(r.err, /docs\/x\.md:1: names a project/);
    assert.match(r.err, /README\.md:1: contains an em or en dash/);
    assert.match(r.err, /package\.json: dependencies must stay empty/);
    assert.doesNotMatch(r.err, /^PROVENANCE\.md:/m);
  } finally {
    cleanup(root);
  }
});
