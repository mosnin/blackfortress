// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import { ALNUM, Fake } from "./secrets/fake.js";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { computeResultSha256 } from "../src/baseline.js";
import { fingerprint } from "../src/fingerprint.js";
import type { Finding, PackageRef, ScanContext, Scanner, ScannerOutput } from "../src/model.js";
import { DEFAULT_POLICY, loadPolicy, PolicyError } from "../src/policy.js";
import { computeVerdict, dedupeFindings, runScan, runScanners, ScanInputError, type ScanHooks } from "../src/scan.js";

// These scans run online with stand-in scanners; none may ask CISA.
process.env["BF_KEV_URL"] = "off";

function tree(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "bf-scan-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, ...rel.split("/"));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return root;
}

const PKG: PackageRef = { ecosystem: "npm", name: "lodash", version: "4.17.20", manifest: "package-lock.json" };

function dep(over: Partial<Finding> = {}): Finding {
  return {
    fingerprint: fingerprint({ kind: "dependency", ruleId: "GHSA-aaaa-bbbb-cccc", path: "package-lock.json", packageKey: "npm/lodash" }),
    kind: "dependency",
    ruleId: "GHSA-aaaa-bbbb-cccc",
    title: "Prototype pollution in lodash",
    description: "desc",
    severity: "high",
    confidence: 0.9,
    package: PKG,
    references: ["CVE-2021-0001"],
    source: "bf-sca",
    ...over,
  };
}

function code(over: Partial<Finding> = {}): Finding {
  return {
    fingerprint: fingerprint({ kind: "code", ruleId: "BF-CODE-EVAL", path: "a.js", matched: "eval(x)" }),
    kind: "code",
    ruleId: "BF-CODE-EVAL",
    title: "eval",
    description: "d",
    severity: "medium",
    confidence: 0.8,
    location: { path: "a.js", startLine: 1 },
    source: "bf-sast",
    ...over,
  };
}

function fake(id: string, out: Partial<ScannerOutput> | (() => never), version = "1.0.0"): Scanner {
  return {
    id,
    version,
    async run(): Promise<ScannerOutput> {
      if (typeof out === "function") out();
      const o = out as Partial<ScannerOutput>;
      return { findings: o.findings ?? [], coverage: o.coverage ?? { scanner: id, status: "ran" }, packages: o.packages, advisorySource: o.advisorySource };
    },
  };
}

const fixedClock = () => new Date("2026-06-01T00:00:00.000Z");

function hooks(scanners: Scanner[], extra: Partial<ScanHooks> = {}): ScanHooks {
  return {
    now: fixedClock,
    scanners,
    licenseScan: (_root, _pkgs) => ({ findings: [], coverage: { scanner: "license", status: "ran" } }),
    ...extra,
  };
}

const ctx: ScanContext = {
  root: "/nonexistent",
  files: [],
  policy: structuredClone(DEFAULT_POLICY),
  options: { offline: true, cacheDir: "/tmp/x", useExternal: false, failOn: "high" },
  log: () => {},
};

test("runScanners: a throwing scanner becomes failed coverage, others still run", async () => {
  const runs = await runScanners(ctx, [
    fake("sca", () => {
      throw new Error("boom");
    }),
    fake("secrets", { findings: [code()] }),
  ]);
  assert.equal(runs.length, 2);
  assert.equal(runs[0]!.output.coverage.status, "failed");
  assert.equal(runs[0]!.output.coverage.detail, "boom");
  assert.equal(runs[1]!.output.coverage.status, "ran");
  assert.equal(runs[1]!.output.findings.length, 1);
  assert.equal(runs[1]!.external, false);
});

test("computeVerdict rules", () => {
  const ran = [{ scanner: "sca", status: "ran" as const }];
  assert.equal(computeVerdict([], ran, "high"), "pass");
  assert.equal(computeVerdict([code({ severity: "medium" })], ran, "high"), "pass");
  assert.equal(computeVerdict([code({ severity: "high" })], ran, "high"), "fail");
  assert.equal(computeVerdict([code({ severity: "critical", suppressed: { reason: "r", by: "policy" } })], ran, "high"), "pass");
  assert.equal(computeVerdict([], [{ scanner: "sca", status: "partial" }], "high"), "hold");
  assert.equal(computeVerdict([], [{ scanner: "sca", status: "failed" }], "high"), "hold");
  assert.equal(computeVerdict([], [{ scanner: "sca", status: "skipped" }], "high"), "pass");
  assert.equal(computeVerdict([code({ severity: "high" })], [{ scanner: "sca", status: "failed" }], "high"), "fail");
});

test("dedupeFindings: same fingerprint merges, highest severity wins, refs union, sources joined", () => {
  const a = dep({ severity: "medium", references: ["CVE-1"], source: "bf-sca" });
  const b = dep({ severity: "critical", references: ["CVE-2"], source: "bf-sca2" });
  const out = dedupeFindings([
    { finding: a, external: false },
    { finding: b, external: false },
  ]);
  assert.equal(out.length, 1);
  assert.equal(out[0]!.severity, "critical");
  assert.deepEqual(out[0]!.references, ["CVE-1", "CVE-2"]);
  assert.equal(out[0]!.source, "bf-sca,bf-sca2");
});

test("dedupeFindings: external dependency finding merges into the built-in one by alias", () => {
  const builtin = dep();
  const ext = dep({ fingerprint: "bf1:external", ruleId: "CVE-2021-0001", references: ["GHSA-zzzz"], source: "osv-scanner", severity: "critical" });
  const otherVersion = dep({ fingerprint: "bf1:other", ruleId: "CVE-2021-0001", package: { ...PKG, version: "4.17.21" }, source: "osv-scanner" });
  const out = dedupeFindings([
    { finding: ext, external: true },
    { finding: builtin, external: false },
    { finding: otherVersion, external: true },
  ]);
  assert.equal(out.length, 1);
  const merged = out[0]!;
  assert.equal(merged.fingerprint, builtin.fingerprint);
  assert.equal(merged.ruleId, "GHSA-aaaa-bbbb-cccc");
  assert.equal(merged.severity, "critical");
  assert.equal(merged.source, "bf-sca,osv-scanner");
  assert.ok(merged.references!.includes("GHSA-zzzz"));
  // The version only the external tool saw is kept, not dropped.
  assert.equal(merged.package!.version, "4.17.20");
  assert.deepEqual(merged.package!.affected!.map((v) => v.version), ["4.17.20", "4.17.21"]);
  assert.match(merged.title, /^lodash@4\.17\.20, 4\.17\.21: /);
});

test("dedupeFindings: an external finding in another manifest stays separate", () => {
  const ext = dep({ fingerprint: "bf1:other", ruleId: "CVE-2021-0001", references: [], source: "osv-scanner", package: { ...PKG, manifest: "apps/web/package-lock.json" } });
  const out = dedupeFindings([{ finding: dep(), external: false }, { finding: ext, external: true }]);
  assert.deepEqual(out.map((f) => f.package!.manifest), ["package-lock.json", "apps/web/package-lock.json"]);
});

test("dedupeFindings: a shared CWE or URL does not make two advisories the same", () => {
  const url = "https://example.test/commit/1";
  const same = dep({ references: ["CVE-2021-0001", "CWE-79", url], source: "osv-scanner" });
  const other = dep({ fingerprint: "bf1:other", ruleId: "GHSA-dddd-eeee-ffff", references: ["CVE-2021-0002", "CWE-79", url], source: "osv-scanner" });
  const out = dedupeFindings([
    { finding: dep({ references: ["CVE-2021-0001", url] }), external: false },
    { finding: same, external: true },
    { finding: other, external: true },
  ]);
  assert.deepEqual(out.map((f) => f.ruleId), ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"]);
});

test("dedupeFindings: findings that differ only in version merge with every version and target", () => {
  const one = (version: string, targetVersion: string | undefined, over: Partial<Finding> = {}): Finding =>
    dep({
      title: `lodash@${version}: Prototype pollution`,
      description: `Details.\n\nInstalled: lodash ${version} in package-lock.json.\n\n${targetVersion ? `Fixed in ${targetVersion}.` : "No fixed version published."}`,
      package: { ...PKG, version, affected: [targetVersion ? { version, targetVersion } : { version }] },
      fix: targetVersion ? { type: "upgrade", summary: "s", targetVersion, commands: [`npm install lodash@${targetVersion}`], automatable: true } : { type: "remove", summary: "none", automatable: false },
      ...over,
    });
  // The higher version comes first and the lower one is more severe.
  for (const external of [false, true]) {
    const [f, ...rest] = dedupeFindings([
      { finding: one("4.17.20", "4.17.21"), external },
      { finding: one("3.10.1", "3.10.2", { severity: "critical" }), external },
    ]);
    assert.equal(rest.length, 0);
    assert.equal(f!.severity, "critical");
    assert.equal(f!.package!.version, "3.10.1");
    assert.deepEqual(f!.package!.affected, [{ version: "3.10.1", targetVersion: "3.10.2" }, { version: "4.17.20", targetVersion: "4.17.21" }]);
    assert.equal(f!.title, "lodash@3.10.1, 4.17.20: Prototype pollution");
    assert.equal(f!.description, "Details.\n\nInstalled: lodash 3.10.1, 4.17.20 in package-lock.json.\n\nFixed in: 3.10.2 for 3.10.1, 4.17.21 for 4.17.20.");
    assert.equal(f!.fix!.targetVersion, "4.17.21");
    assert.match(f!.fix!.summary, /3\.10\.1 to 3\.10\.2, 4\.17\.20 to 4\.17\.21/);
  }
  // One of the two has no fix: no single target may claim to clear the finding.
  const [g] = dedupeFindings([{ finding: one("3.10.1", undefined), external: false }, { finding: one("4.17.20", "4.17.21"), external: false }]);
  assert.equal(g!.fix!.targetVersion, undefined);
  assert.equal(g!.fix!.automatable, false);
  assert.match(g!.fix!.summary, /No fixed version is published for the installed 3\.10\.1/);
});

test("dedupeFindings: repeated occurrences keep every location, and an inline accept covers only its own line", () => {
  const at = (startLine: number, over: Partial<Finding> = {}): { finding: Finding; external: boolean } => ({ finding: code({ location: { path: "a.js", startLine, snippet: "eval(x)" }, ...over }), external: false });
  const [f] = dedupeFindings([at(3), at(9), at(9), at(20)]);
  assert.equal(f!.location!.startLine, 3);
  assert.deepEqual(f!.otherLocations, [{ path: "a.js", startLine: 9 }, { path: "a.js", startLine: 20 }]);

  const ok = { reason: "constant input", by: "inline" as const };
  const [g] = dedupeFindings([at(3, { suppressed: ok }), at(9)]);
  assert.equal(g!.suppressed, undefined);
  assert.equal(g!.location!.startLine, 9, "the active occurrence leads");
  assert.deepEqual(g!.otherLocations, [{ path: "a.js", startLine: 3 }]);
  const [h] = dedupeFindings([at(3, { suppressed: ok }), at(9, { suppressed: ok })]);
  assert.deepEqual(h!.suppressed, ok);
});

test("runScan: invalid root throws with a code", async () => {
  const root = tree({ "file.txt": "x" });
  try {
    await assert.rejects(runScan(join(root, "missing"), {}, hooks([])), (e: unknown) => e instanceof ScanInputError && e.code === "BF_INVALID_INPUT");
    await assert.rejects(runScan(join(root, "file.txt"), {}, hooks([])), (e: unknown) => e instanceof ScanInputError && e.code === "BF_INVALID_INPUT");
    await assert.rejects(runScan(root, { failOn: "bogus" as never }, hooks([])), (e: unknown) => (e as { code?: string }).code === "BF_INVALID_INPUT");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("runScan: invalid policy throws with BF_INVALID_POLICY", async () => {
  const root = tree({ ".blackfortress.json": "{ not json" });
  try {
    await assert.rejects(runScan(root, {}, hooks([])), (e: unknown) => (e as { code?: string }).code === "BF_INVALID_POLICY");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("runScan: fail verdict, sorting, summary, packages and license after sca", async () => {
  const root = tree({ "a.js": "eval(x)", "package-lock.json": "{}" });
  let licensePackages: PackageRef[] = [];
  try {
    const r = await runScan(
      root,
      { offline: true },
      hooks([fake("sca", { findings: [dep()], packages: [PKG], advisorySource: "cache" }), fake("sast", { findings: [code()] })], {
        licenseScan: (_root, pkgs) => {
          licensePackages = pkgs;
          return { findings: [], coverage: { scanner: "license", status: "ran" }, packages: [{ ...PKG, license: "MIT" }] };
        },
      }),
    );
    assert.equal(r.schema, "blackfortress.scan.v1");
    assert.equal(r.verdict, "fail");
    assert.equal(r.failOn, "high");
    assert.deepEqual(r.findings.map((f) => f.ruleId), ["GHSA-aaaa-bbbb-cccc", "BF-CODE-EVAL"]);
    assert.equal(r.summary.total, 2);
    assert.equal(r.summary.bySeverity.high, 1);
    assert.equal(r.summary.byKind.code, 1);
    assert.deepEqual(licensePackages, [PKG]);
    assert.equal(r.packages.length, 1);
    assert.equal(r.packages[0]!.license, "MIT");
    assert.equal(r.inputs.packages, 1);
    assert.equal(r.inputs.filesExamined, 2);
    assert.equal(r.inputs.advisorySource, "cache");
    assert.deepEqual(r.coverage.map((c) => `${c.scanner}:${c.status}`), ["sca:ran", "sast:ran", "license:ran"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("runScan: failed scanner gives hold; policy and option disables give skipped", async () => {
  const root = tree({ "a.js": "x", ".blackfortress.json": JSON.stringify({ scanners: { disable: ["secrets"] } }) });
  try {
    const r = await runScan(
      root,
      { scanners: ["sca", "sast", "secrets", "license"] },
      hooks([
        fake("sca", { findings: [] }),
        fake("secrets", { findings: [code({ severity: "critical" })] }),
        fake("sast", () => {
          throw new Error("parser crashed");
        }),
        fake("config", { findings: [code({ severity: "critical" })] }),
      ]),
    );
    assert.equal(r.verdict, "hold");
    const cov = Object.fromEntries(r.coverage.map((c) => [c.scanner, c]));
    assert.equal(cov["sast"]!.status, "failed");
    assert.equal(cov["sast"]!.detail, "parser crashed");
    assert.equal(cov["secrets"]!.status, "skipped");
    assert.equal(cov["secrets"]!.detail, "disabled by policy");
    assert.equal(cov["config"]!.status, "skipped");
    assert.equal(cov["license"]!.status, "ran");
    assert.equal(r.findings.length, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("runScan: skipped coverage alone does not hold; suppressed findings do not fail", async () => {
  const f = code({ severity: "critical" });
  const root = tree({
    "a.js": "x",
    ".blackfortress.json": JSON.stringify({ ignores: [{ fingerprint: f.fingerprint, reason: "accepted for test", expires: "2026-12-31" }] }),
  });
  try {
    const r = await runScan(root, {}, hooks([fake("sast", { findings: [f] })]));
    assert.equal(r.coverage.find((c) => c.scanner === "license")!.status, "skipped");
    assert.equal(r.verdict, "pass");
    assert.equal(r.summary.suppressed, 1);
    assert.equal(r.summary.active, 0);
    assert.equal(r.findings[0]!.suppressed?.by, "policy");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("runScan: failOn option overrides the policy", async () => {
  const root = tree({ "a.js": "x" });
  try {
    const r = await runScan(root, { failOn: "medium" }, hooks([fake("sast", { findings: [code()] })]));
    assert.equal(r.verdict, "fail");
    assert.equal(r.failOn, "medium");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("runScan: hashes are deterministic across runs and track inputs", async () => {
  const root = tree({ "a.js": "eval(x)", "b.txt": "hello" });
  try {
    const scanners = () => [fake("sast", { findings: [code()] })];
    const r1 = await runScan(root, {}, hooks(scanners()));
    const r2 = await runScan(root, {}, hooks(scanners()));
    assert.match(r1.inputs.inputSha256, /^[0-9a-f]{64}$/);
    assert.equal(r1.inputs.inputSha256, r2.inputs.inputSha256);
    assert.equal(r1.resultSha256, r2.resultSha256);
    assert.equal(computeResultSha256(r1), r1.resultSha256);

    const r3 = await runScan(root, {}, hooks([fake("sast", { findings: [code()] }, "2.0.0")]));
    assert.notEqual(r3.inputs.inputSha256, r1.inputs.inputSha256);

    writeFileSync(join(root, "b.txt"), "changed");
    const r4 = await runScan(root, {}, hooks(scanners()));
    assert.notEqual(r4.inputs.inputSha256, r1.inputs.inputSha256);
    assert.notEqual(r4.resultSha256, r1.resultSha256);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("runScan: cacheDir defaults to a per-user dir outside the scan root, and BF_CACHE_DIR", async () => {
  const root = tree({ "a.js": "x" });
  let seen = "";
  const probe: Scanner = {
    id: "sast",
    version: "1",
    async run(c) {
      seen = c.options.cacheDir;
      return { findings: [], coverage: { scanner: "sast", status: "ran" } };
    },
  };
  const prev = process.env["BF_CACHE_DIR"];
  try {
    delete process.env["BF_CACHE_DIR"];
    await runScan(root, {}, hooks([probe]));
    assert.ok(seen.endsWith("blackfortress"), seen);
    assert.ok(!seen.startsWith(root), "the advisory cache must never default to a path inside the scanned repository");
    process.env["BF_CACHE_DIR"] = "/tmp/bf-cache-env";
    await runScan(root, {}, hooks([probe]));
    assert.equal(seen, "/tmp/bf-cache-env");
  } finally {
    if (prev === undefined) delete process.env["BF_CACHE_DIR"];
    else process.env["BF_CACHE_DIR"] = prev;
    rmSync(root, { recursive: true, force: true });
  }
});

test("computeVerdict: nothing attempted or zero files examined holds", () => {
  const off = [
    { scanner: "sca", status: "skipped" as const, detail: "disabled by policy" },
    { scanner: "secrets", status: "skipped" as const, detail: "not selected" },
  ];
  assert.equal(computeVerdict([], off, "high"), "hold");
  assert.equal(computeVerdict([], [{ scanner: "sast", status: "ran" }], "high", 0), "hold");
  assert.equal(computeVerdict([], [{ scanner: "sca", status: "skipped", detail: "no lockfiles found" }, { scanner: "secrets", status: "ran" }], "high", 3), "pass");
});

test("runScan: a policy that disables every scanner, or excludes everything, holds", async () => {
  const token = "ghp" + "_" + new Fake(1).chars(ALNUM, 36);
  const root = tree({ "a.js": `const t = "${token}";\n`, ".blackfortress.json": JSON.stringify({ scanners: { disable: ["sca", "secrets", "sast", "config", "license"] } }) });
  const root2 = tree({ "a.js": `const t = "${token}";\n`, ".blackfortress.json": JSON.stringify({ exclude: ["**"] }) });
  try {
    const r = await runScan(root, { offline: true });
    assert.equal(r.verdict, "hold");
    const r2 = await runScan(root2, { offline: true });
    assert.equal(r2.inputs.filesExamined, 0);
    assert.equal(r2.verdict, "hold");
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(root2, { recursive: true, force: true });
  }
});

test("runScan: --scanners license without sca holds instead of passing", async () => {
  const root = tree({ "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "x" }, "node_modules/zz": { version: "1.0.0", license: "AGPL-3.0-only" } } }) });
  try {
    const r = await runScan(root, { offline: true, scanners: ["license"] });
    assert.equal(r.coverage.find((c) => c.scanner === "license")!.status, "failed");
    assert.equal(r.verdict, "hold");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("runScan: git-tracked files in build/ and vendor/ are checked for secrets only", async (t) => {
  const { execFileSync } = await import("node:child_process");
  try {
    execFileSync("git", ["--version"], { stdio: "ignore" });
  } catch {
    t.skip("git not installed");
    return;
  }
  const token = "ghp" + "_" + new Fake(1).chars(ALNUM, 36);
  const root = tree({ "build/app.js": `const t = "${token}";\neval(req.query.x);\n`, "vendor/lib.js": "eval(req.query.x);\n", "dist/untracked.js": `const t = "${token}";\n`, "src/ok.js": "ok();\n" });
  try {
    const g = (...a: string[]): void => void execFileSync("git", ["-c", "user.name=T", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...a], { cwd: root, stdio: "ignore" });
    g("init", "-q");
    g("add", "build/app.js", "vendor/lib.js", "src/ok.js");
    g("commit", "-q", "-m", "x");
    const r = await runScan(root, { offline: true, scanners: ["secrets", "sast"] });
    const secret = r.findings.filter((f) => f.kind === "secret").map((f) => f.location?.path);
    assert.deepEqual(secret, ["build/app.js"]);
    assert.ok(!r.findings.some((f) => f.kind === "code"), "vendored and built code is not SAST-scanned");
    assert.equal(r.verdict, "fail");
    assert.ok((r.inputs.notScanned?.skipDirs ?? 0) >= 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("runScan: code and config snippets are redacted like secret snippets", async () => {
  const token = "ghp" + "_" + new Fake(1).chars(ALNUM, 36);
  const root = tree({
    "app.py": `import requests\nrequests.get("https://x", headers={"Authorization": "Bearer ${token}"}, verify=False)\n`,
    Dockerfile: `FROM alpine:3.19\nENV DB_PASSWORD=Sup3rS3cretPassw0rdQ\nRUN curl -H "Authorization: token ${token}" https://x.example/i.sh | sh\n`,
  });
  try {
    const r = await runScan(root, { offline: true });
    const text = JSON.stringify(r);
    assert.ok(!text.includes(token.slice(4, 20)), "token leaked into the result");
    assert.ok(!text.includes("Sup3rS3cretPassw0rdQ"), "password leaked into the result");
    assert.ok(r.findings.some((f) => f.kind === "code" || f.kind === "config"), "the code/config findings still exist");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("an error in the policy names the file it is in", () => {
  const root = tree({ ".blackfortress.json": JSON.stringify({ ignores: [{ path: "a", reason: "known" }] }) });
  try {
    assert.throws(() => loadPolicy(root), (e: Error) => e instanceof PolicyError && /^\.blackfortress\.json: ignores\[0\]\.expires must be/.test(e.message));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a policy that links out of the scanned directory is refused, and the error does not quote the file", () => {
  const outside = tree({ "secret.txt": "not for the log" });
  const root = tree({ "conf/policy.json": JSON.stringify({ failOn: "low" }) });
  try {
    symlinkSync(join(outside, "secret.txt"), join(root, ".blackfortress.json"));
    assert.throws(() => loadPolicy(root), (e: Error) => /link to a file outside/.test(e.message) && !e.message.includes("not for"));
    rmSync(join(root, ".blackfortress.json"));
    symlinkSync("conf/policy.json", join(root, ".blackfortress.json"));
    assert.equal(loadPolicy(root).policy.failOn, "low");
  } finally {
    rmSync(outside, { recursive: true, force: true });
    rmSync(root, { recursive: true, force: true });
  }
});
