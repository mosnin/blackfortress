// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Optional: runs the real osv-scanner and gitleaks against the fixture
// project. Enabled only when BF_EXTERNAL_BIN points at a directory holding
// the binaries (osv-scanner needs network access to api.osv.dev).

import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import type { ScanContext } from "../../src/model.js";
import { DEFAULT_POLICY } from "../../src/policy.js";
import { detectExternalScanners } from "../../src/external/index.js";

const binDir = process.env.BF_EXTERNAL_BIN;
const root = fileURLToPath(new URL("../../../test/fixtures/external/project", import.meta.url)).replace(/\/$/, "");

function ctx(): ScanContext {
  return { root, files: [], policy: structuredClone(DEFAULT_POLICY), options: { offline: false, cacheDir: "", useExternal: true, failOn: "high" }, log: () => {} };
}

test("real osv-scanner and gitleaks on the fixture project", { skip: binDir ? false : "set BF_EXTERNAL_BIN to run" }, async () => {
  const scanners = detectExternalScanners({ env: { PATH: binDir } });
  const osv = scanners.find((s) => s.id === "osv-scanner");
  const gl = scanners.find((s) => s.id === "gitleaks");
  assert.ok(osv && gl, "both tools must be in BF_EXTERNAL_BIN");
  const o = await osv.run(ctx());
  assert.equal(o.coverage.status, "ran", o.coverage.detail);
  const ids = o.findings.map((f) => f.ruleId);
  assert.ok(ids.includes("GHSA-xvch-5gv4-984h"), ids.join(","));
  assert.ok(ids.includes("GHSA-p6mc-m468-83gw"), ids.join(","));
  for (const f of o.findings) assert.equal(f.package!.manifest, "package-lock.json");
  const g = await gl.run(ctx());
  assert.equal(g.coverage.status, "ran", g.coverage.detail);
  assert.deepEqual(g.findings.map((f) => f.ruleId).sort(), ["gitleaks/aws-access-token", "gitleaks/github-pat"]);
  assert.ok(!JSON.stringify(g.findings).includes("AKIA"));
});
