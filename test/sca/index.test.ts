// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ScanContext, SourceFile } from "../../src/model.js";
import { DEFAULT_POLICY } from "../../src/policy.js";
import { fingerprint } from "../../src/fingerprint.js";
import { createScaScanner, scaScanner } from "../../src/sca/index.js";
import { loadFixtureFiles, memFile } from "./helpers.js";
import { startStub } from "./osv-stub.js";

function ctx(files: SourceFile[], cacheDir: string, offline = false, logs: string[] = []): ScanContext {
  return {
    root: "/repo",
    files,
    policy: structuredClone(DEFAULT_POLICY),
    options: { offline, cacheDir, useExternal: false, failOn: "high" },
    log: (m) => logs.push(m),
  };
}

const LODASH_ADV = {
  id: "GHSA-p6mc-m468-83gw",
  summary: "Prototype Pollution in lodash",
  details: "Versions of lodash prior to 4.17.19 are vulnerable to Prototype Pollution.",
  aliases: ["CVE-2020-8203"],
  severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H" }],
  affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "3.7.0" }, { fixed: "4.17.19" }] }] }],
  references: [{ type: "ADVISORY", url: "https://nvd.nist.gov/vuln/detail/CVE-2020-8203" }],
  database_specific: { cwe_ids: ["CWE-1321", "CWE-770"], severity: "HIGH" },
};
const LODASH_CMD = {
  id: "GHSA-35jh-r3h4-6jhm",
  summary: "Command Injection in lodash",
  aliases: ["CVE-2021-23337"],
  severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" }],
  affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
  database_specific: { cwe_ids: ["CWE-77", "CWE-94"], severity: "HIGH" },
};
const QS_OSV_ONLY = {
  id: "OSV-2022-0001",
  summary: "qs prototype poisoning",
  affected: [{ package: { ecosystem: "npm", name: "qs" }, ranges: [{ type: "SEMVER", events: [{ introduced: "6.7.0" }, { last_affected: "6.7.0" }] }] }],
};

async function lodashStub() {
  return startStub({
    query: (q) => {
      if (q.package.name === "lodash") return { vulns: [{ id: LODASH_ADV.id }, { id: LODASH_CMD.id }, { id: "CGA-aaaa-bbbb-cccc" }] };
      if (q.package.name === "qs") return { vulns: [{ id: QS_OSV_ONLY.id }] };
      return { vulns: [] };
    },
    vulns: { [LODASH_ADV.id]: LODASH_ADV, [LODASH_CMD.id]: LODASH_CMD, [QS_OSV_ONLY.id]: QS_OSV_ONLY },
  });
}

test("scaScanner emits one finding per package and advisory with a shared fix target", async () => {
  const stub = await lodashStub();
  const dir = mkdtempSync(join(tmpdir(), "bf-sca-"));
  const prev = process.env["BF_OSV_URL"];
  process.env["BF_OSV_URL"] = stub.url;
  try {
    const files = loadFixtureFiles("npm-v3");
    const out = await scaScanner.run(ctx(files, dir));
    assert.equal(scaScanner.id, "sca");
    assert.equal(scaScanner.version, "1");
    assert.equal(out.coverage.status, "ran");
    assert.equal(out.advisorySource, "network");
    assert.equal(out.packages?.length, 7);
    assert.deepEqual(out.findings.map((f) => `${f.package?.name}:${f.ruleId}:${f.severity}`), [
      "lodash:GHSA-35jh-r3h4-6jhm:high",
      "lodash:GHSA-p6mc-m468-83gw:high",
      "qs:OSV-2022-0001:medium",
    ]);
    const f = out.findings[1]!;
    assert.equal(f.kind, "dependency");
    assert.equal(f.source, "bf-sca");
    assert.equal(f.title, "lodash@4.17.15: Prototype Pollution in lodash");
    assert.deepEqual(f.location, { path: "npm-v3/package-lock.json" });
    assert.deepEqual(f.references, ["GHSA-p6mc-m468-83gw", "CVE-2020-8203", "https://nvd.nist.gov/vuln/detail/CVE-2020-8203"]);
    assert.deepEqual(f.cwe, ["CWE-1321", "CWE-770"]);
    assert.deepEqual(f.cvss, { version: "3.1", vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H", score: 7.4 });
    assert.equal(f.fingerprint, fingerprint({ kind: "dependency", ruleId: "GHSA-p6mc-m468-83gw", path: "npm-v3/package-lock.json", packageKey: "npm/lodash" }));
    // Both lodash advisories share the target that clears them all.
    for (const x of out.findings.slice(0, 2)) {
      assert.equal(x.fix?.targetVersion, "4.17.21");
      assert.deepEqual(x.fix?.commands, ["npm install lodash@4.17.21"]);
      assert.equal(x.fix?.automatable, true);
    }
    const qs = out.findings[2]!;
    assert.equal(qs.fix?.automatable, false);
    assert.equal(qs.package?.direct, false);
    assert.ok(!out.findings.some((x) => x.ruleId.startsWith("CGA-")));

    // A second run is served from cache.
    const again = await scaScanner.run(ctx(files, dir));
    assert.equal(again.advisorySource, "cache");
    assert.deepEqual(again.findings.map((x) => x.fingerprint), out.findings.map((x) => x.fingerprint));
  } finally {
    if (prev === undefined) delete process.env["BF_OSV_URL"];
    else process.env["BF_OSV_URL"] = prev;
    await stub.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a package from a git address is named in the coverage, which it does not make partial", async () => {
  const stub = await lodashStub();
  const dir = mkdtempSync(join(tmpdir(), "bf-sca-"));
  const prev = process.env["BF_OSV_URL"];
  process.env["BF_OSV_URL"] = stub.url;
  try {
    const lock = (resolved?: string) => memFile("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/lodash": { version: "4.17.15", resolved } } }));
    const git = await scaScanner.run(ctx([lock("git+ssh://git@github.com/lodash/lodash.git#abc")], dir));
    assert.equal(git.coverage.status, "ran");
    assert.deepEqual(git.findings, []);
    assert.deepEqual(git.coverage.notCompared, [{ path: "package-lock.json", name: "lodash", from: "github.com/lodash/lodash.git" }]);
    const registry = await scaScanner.run(ctx([lock()], dir));
    assert.ok(registry.findings.length > 0);
    assert.equal("notCompared" in registry.coverage, false);
  } finally {
    if (prev === undefined) delete process.env["BF_OSV_URL"];
    else process.env["BF_OSV_URL"] = prev;
    rmSync(dir, { recursive: true, force: true });
    await stub.close();
  }
});

test("offline without cache is partial and emits no findings", async () => {
  const dir = mkdtempSync(join(tmpdir(), "bf-sca-"));
  try {
    const out = await createScaScanner({ baseUrl: "http://127.0.0.1:1" }).run(ctx(loadFixtureFiles("cargo"), dir, true));
    assert.equal(out.coverage.status, "partial");
    assert.match(out.coverage.detail ?? "", /3 of 3 packages not matched/);
    assert.equal(out.advisorySource, "offline");
    assert.equal(out.findings.length, 0);
    assert.equal(out.packages?.length, 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("no lockfiles means skipped; parse errors mean partial", async () => {
  const dir = mkdtempSync(join(tmpdir(), "bf-sca-"));
  const stub = await startStub({ query: () => ({ vulns: [] }), vulns: {} });
  try {
    const skipped = await scaScanner.run(ctx([memFile("src/app.ts", "export {}")], dir));
    assert.equal(skipped.coverage.status, "skipped");
    const logs: string[] = [];
    const partial = await createScaScanner({ baseUrl: stub.url }).run(ctx([memFile("package-lock.json", "{oops"), memFile("requirements.txt", "six==1.16.0\n")], dir, false, logs));
    assert.equal(partial.coverage.status, "partial");
    assert.match(partial.coverage.detail ?? "", /1 lockfiles failed to parse/);
    assert.ok(logs.some((l) => l.includes("package-lock.json")));
  } finally {
    await stub.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("live OSV query for lodash@4.17.15 (BF_LIVE=1)", { skip: process.env["BF_LIVE"] !== "1" }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "bf-sca-live-"));
  const prev = process.env["BF_OSV_URL"];
  delete process.env["BF_OSV_URL"];
  try {
    const out = await scaScanner.run(ctx([memFile("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { lodash: "4.17.15" } }, "node_modules/lodash": { version: "4.17.15", resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz" } } }))], dir));
    assert.equal(out.coverage.status, "ran", out.coverage.detail);
    assert.equal(out.advisorySource, "network");
    const ids = out.findings.map((f) => f.ruleId);
    assert.ok(ids.includes("GHSA-p6mc-m468-83gw"), ids.join(","));
    assert.ok(ids.includes("GHSA-35jh-r3h4-6jhm"), ids.join(","));
    for (const f of out.findings) assert.ok(f.fix?.targetVersion, f.ruleId);
    process.stdout.write(`# live: ${out.findings.length} findings: ${out.findings.map((f) => `${f.ruleId}/${f.severity}/fix ${f.fix?.targetVersion}`).join(", ")}\n`);
  } finally {
    if (prev !== undefined) process.env["BF_OSV_URL"] = prev;
    rmSync(dir, { recursive: true, force: true });
  }
});
