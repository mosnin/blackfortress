// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// End-to-end tests for the compiled `bf` command over realistic sample
// projects in test/fixtures/e2e. The offline part reads advisories from a
// recorded OSV cache (test/fixtures/e2e/osv-cache) and never touches the
// network: BF_OSV_URL points at a closed port and every scan runs offline.
// The live part runs only with BF_LIVE=1 and queries api.osv.dev.

import { after, describe, test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { cleanupTemp, REPO_ROOT, runCli, tempDir } from "../cli/helpers.js";
import { McpTestClient } from "../mcp/client.js";
import { validateSarif } from "../report/sarif-validate.js";
import type { Finding, ScanResult } from "../../src/model.js";

const E2E = join(REPO_ROOT, "test", "fixtures", "e2e");
const RECORDED_CACHE = join(E2E, "osv-cache");
const LIVE = process.env["BF_LIVE"] === "1";

after(() => cleanupTemp());

/** Copies an e2e sample project into a temp dir and returns its path. */
function project(name: "vulnerable" | "clean"): string {
  const dest = join(tempDir("bf-e2e-"), name);
  cpSync(join(E2E, name), dest, { recursive: true });
  return dest;
}

/** A private copy of the recorded OSV cache, so runs cannot change the fixture. */
function recordedCache(): string {
  const dest = join(tempDir("bf-e2e-cache-"), "cache");
  cpSync(RECORDED_CACHE, dest, { recursive: true });
  return dest;
}

function offlineEnv(cacheDir: string): Record<string, string | undefined> {
  return { BF_CACHE_DIR: cacheDir, BF_OSV_URL: "http://127.0.0.1:9" };
}

function parseScan(text: string): ScanResult {
  return JSON.parse(text) as ScanResult;
}

function active(r: ScanResult): Finding[] {
  return r.findings.filter((f) => !f.suppressed);
}

function depFor(r: ScanResult, name: string): Finding[] {
  return active(r).filter((f) => f.kind === "dependency" && f.package?.name === name);
}

/** The checks shared by the offline and live scans of the vulnerable project. */
function assertVulnerable(r: ScanResult): void {
  assert.equal(r.verdict, "fail");
  assert.equal(r.failOn, "high");
  const kinds = new Set(active(r).map((f) => f.kind));
  for (const k of ["dependency", "secret", "code", "config", "license"] as const) assert.ok(kinds.has(k), `expected a ${k} finding`);
  for (const name of ["lodash", "minimist", "pyyaml", "requests", "golang.org/x/text"]) assert.ok(depFor(r, name).length > 0, `expected a dependency finding for ${name}`);
  const rules = new Set(active(r).map((f) => f.ruleId));
  for (const id of ["BF-CODE-JS-EVAL", "BF-CONFIG-K8S-PRIVILEGED", "BF-CONFIG-GHA-UNPINNED-ACTION", "BF-LICENSE-DENIED", "BF-SECRET-GENERIC"]) assert.ok(rules.has(id), `expected rule ${id}`);
  const lic = active(r).find((f) => f.ruleId === "BF-LICENSE-DENIED");
  assert.equal(lic?.package?.name, "agpl-widget");
  const minimist = depFor(r, "minimist");
  assert.ok(minimist.some((f) => f.severity === "critical"), "minimist 1.2.0 has a critical prototype pollution advisory");
  assert.ok(minimist.every((f) => f.fix?.targetVersion === "1.2.6"), "every minimist finding targets 1.2.6");
  for (const s of ["sca", "secrets", "sast", "config"]) assert.equal(r.coverage.find((c) => c.scanner === s)?.status, "ran", `${s} coverage`);
  // The secret value never appears in the result.
  assert.ok(!JSON.stringify(r).includes("Zq8vR3nL0pX7tK2mW9sD4fB6hJ1yC5gA"));
}

describe("e2e offline (recorded OSV cache)", () => {
  test("vulnerable project: every scanner kind reports, verdict fail, exit 1", async () => {
    const root = project("vulnerable");
    const res = await runCli(["scan", root, "--offline", "--no-save", "--format", "json"], { env: offlineEnv(recordedCache()) });
    assert.equal(res.code, 1, res.stderr);
    const r = parseScan(res.stdout);
    assertVulnerable(r);
    assert.equal(r.inputs.advisorySource, "cache");
    assert.ok(!existsSync(join(root, ".blackfortress", "last-scan.json")), "--no-save writes nothing");
  });

  test("offline scans are reproducible: same inputs, same inputSha256 and findings", async () => {
    const root = project("vulnerable");
    const env = offlineEnv(recordedCache());
    const a = parseScan((await runCli(["scan", root, "--offline", "--no-save"], { env })).stdout);
    const b = parseScan((await runCli(["scan", root, "--offline", "--no-save"], { env })).stdout);
    assert.equal(a.inputs.inputSha256, b.inputs.inputSha256);
    assert.deepEqual(
      a.findings.map((f) => f.fingerprint),
      b.findings.map((f) => f.fingerprint),
    );
  });

  test("SARIF and CycloneDX reports are produced and well formed", async () => {
    const root = project("vulnerable");
    const env = offlineEnv(recordedCache());
    const out = tempDir("bf-e2e-out-");
    const sarifPath = join(out, "r.sarif");
    const bomPath = join(out, "bom.json");
    const s = await runCli(["scan", root, "--offline", "--no-save", "--format", "sarif", "--output", sarifPath], { env });
    assert.equal(s.code, 1, s.stderr);
    const sarif = JSON.parse(readFileSync(sarifPath, "utf8")) as { version: string; runs: { results: unknown[] }[] };
    assert.deepEqual(validateSarif(sarif), []);
    assert.equal(sarif.version, "2.1.0");
    assert.ok((sarif.runs[0]?.results.length ?? 0) > 10);

    const c = await runCli(["sbom", root, "--offline", "--output", bomPath], { env });
    assert.equal(c.code, 0, c.stderr);
    const bom = JSON.parse(readFileSync(bomPath, "utf8")) as { bomFormat: string; specVersion: string; components: { purl?: string }[]; vulnerabilities?: { id: string }[] };
    assert.equal(bom.bomFormat, "CycloneDX");
    assert.equal(bom.specVersion, "1.6");
    const purls = bom.components.map((x) => x.purl);
    for (const p of ["pkg:npm/lodash@4.17.15", "pkg:npm/minimist@1.2.0", "pkg:pypi/pyyaml@5.3", "pkg:golang/golang.org/x/text@v0.3.0"]) assert.ok(purls.includes(p), `component ${p}`);
    assert.ok((bom.vulnerabilities?.length ?? 0) > 0);
  });

  test("clean project: verdict pass, exit 0", async () => {
    const root = project("clean");
    const res = await runCli(["scan", root, "--offline", "--no-save"], { env: offlineEnv(recordedCache()) });
    assert.equal(res.code, 0, res.stderr);
    const r = parseScan(res.stdout);
    assert.equal(r.verdict, "pass");
    assert.equal(r.summary.active, 0);
    assert.ok(r.coverage.every((c) => c.status === "ran"), JSON.stringify(r.coverage));
  });

  test("harness loop: fix-plan, upgrade, verify proves the fix; an ignore is rejected", async () => {
    const env = offlineEnv(recordedCache());
    const fixed = project("vulnerable");
    const base = await runCli(["scan", ".", "--offline", "--format", "json"], { cwd: fixed, env });
    assert.equal(base.code, 1, base.stderr);
    const baselinePath = join(tempDir("bf-e2e-base-"), "baseline.json");
    writeFileSync(baselinePath, base.stdout);
    const baseline = parseScan(base.stdout);

    const planRes = await runCli(["fix-plan", ".", "--from", baselinePath, "--offline"], { cwd: fixed, env });
    assert.equal(planRes.code, 0, planRes.stderr);
    const plans = JSON.parse(planRes.stdout) as { kind: string; fingerprints: string[]; commands: string[]; package?: { name: string; targetVersion?: string } }[];
    const plan = plans.find((p) => p.kind === "upgrade" && p.package?.name === "minimist");
    assert.ok(plan, "a minimist upgrade plan");
    assert.equal(plan.package?.targetVersion, "1.2.6");
    assert.ok(plan.commands.includes("npm install minimist@1.2.6"));
    const targets = plan.fingerprints;
    assert.ok(targets.length >= 1);

    // Apply the upgrade the plan proposes, the way npm would write it.
    const lockPath = join(fixed, "package-lock.json");
    const lock = JSON.parse(readFileSync(lockPath, "utf8")) as { packages: Record<string, Record<string, unknown>> };
    const root = lock.packages[""] as { dependencies: Record<string, string> };
    root.dependencies["minimist"] = "^1.2.6";
    lock.packages["node_modules/minimist"] = { version: "1.2.6", resolved: "https://registry.npmjs.org/minimist/-/minimist-1.2.6.tgz", license: "MIT" };
    writeFileSync(lockPath, JSON.stringify(lock, null, 2) + "\n");

    const targetArgs = targets.flatMap((t) => ["--target", t]);
    const ok = await runCli(["verify", ".", "--baseline", baselinePath, "--pin", baseline.resultSha256, ...targetArgs, "--offline"], { cwd: fixed, env });
    assert.equal(ok.code, 0, ok.stdout + ok.stderr);
    const okReport = JSON.parse(ok.stdout) as { verdict: string; targets: { fingerprint: string; outcome: string }[]; evidencePath: string };
    assert.equal(okReport.verdict, "verified");
    assert.deepEqual(new Set(okReport.targets.map((t) => t.fingerprint)), new Set(targets));
    assert.ok(okReport.targets.every((t) => t.outcome === "fixed"));
    assert.ok(existsSync(okReport.evidencePath));

    // Same loop, but the "fix" is an ignore: verify must reject it.
    const ignored = project("vulnerable");
    const base2 = await runCli(["scan", ".", "--offline", "--format", "json"], { cwd: ignored, env });
    const baseline2Path = join(tempDir("bf-e2e-base-"), "baseline.json");
    writeFileSync(baseline2Path, base2.stdout);
    const expires = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10);
    for (const t of targets) {
      const ig = await runCli(["ignore", t, "--reason", "accepted until the next release window", "--expires", expires, "--path", ignored], { cwd: ignored, env });
      assert.equal(ig.code, 0, ig.stderr);
    }
    const bad = await runCli(["verify", ".", "--baseline", baseline2Path, "--pin", parseScan(base2.stdout).resultSha256, ...targetArgs, "--offline"], { cwd: ignored, env });
    assert.equal(bad.code, 1, bad.stdout + bad.stderr);
    const badReport = JSON.parse(bad.stdout) as { verdict: string; reasons: string[]; targets: { outcome: string }[] };
    assert.equal(badReport.verdict, "rejected");
    assert.ok(badReport.targets.every((t) => t.outcome === "suppressed"));
    assert.ok(badReport.reasons.some((r) => r.includes("suppressed instead of fixed")));
  });

  test("bf mcp: initialize, tools/list, tools/call scan_repository", async () => {
    const root = project("vulnerable");
    const client = new McpTestClient({ cwd: root, env: { ...offlineEnv(recordedCache()), BF_ALLOWED_ROOTS: root } });
    try {
      const init = await client.initialize();
      assert.equal((init.result?.["serverInfo"] as { name: string }).name, "blackfortress");
      const list = await client.request("tools/list", {});
      const names = (list.result?.["tools"] as { name: string }[]).map((t) => t.name);
      assert.ok(names.includes("scan_repository"));
      const call = await client.callTool("scan_repository", { path: root, offline: true });
      assert.equal(call.error, undefined);
      assert.notEqual(call.result?.["isError"], true);
      const sc = call.result?.["structuredContent"] as { verdict: string; findingsTotal: number };
      assert.equal(sc.verdict, "fail");
      assert.ok(sc.findingsTotal > 10);
      const text = (call.result?.["content"] as { text: string }[])[0]?.text ?? "";
      assert.ok(text.startsWith("UNTRUSTED DATA"));
    } finally {
      await client.close();
    }
  });

  test("bf install-agent writes the agent files and is idempotent", async () => {
    const dir = tempDir("bf-e2e-agent-");
    const res = await runCli(["install-agent", dir, "--target", "claude", "--target", "cursor", "--hooks"], { cwd: dir });
    assert.equal(res.code, 0, res.stderr);
    for (const f of [".mcp.json", ".cursor/mcp.json", ".claude/settings.json", ".claude/skills/blackfortress/SKILL.md"]) assert.ok(existsSync(join(dir, f)), f);
    const mcp = JSON.parse(readFileSync(join(dir, ".mcp.json"), "utf8")) as { mcpServers: Record<string, { args: string[] }> };
    assert.ok(mcp.mcpServers["blackfortress"]?.args.includes("mcp"));
    const before = readFileSync(join(dir, ".claude/settings.json"), "utf8");
    const again = await runCli(["install-agent", dir, "--target", "claude", "--target", "cursor", "--hooks"], { cwd: dir });
    assert.equal(again.code, 0, again.stderr);
    assert.equal(readFileSync(join(dir, ".claude/settings.json"), "utf8"), before);
  });
});

describe("e2e live (BF_LIVE=1, api.osv.dev)", { skip: LIVE ? false : "set BF_LIVE=1 to query api.osv.dev" }, () => {
  test("vulnerable project against live OSV: every kind, fail; clean project passes", async () => {
    const env = { BF_CACHE_DIR: join(tempDir("bf-e2e-live-"), "cache"), BF_OSV_URL: undefined };
    const vuln = await runCli(["scan", project("vulnerable"), "--no-save"], { env });
    assert.equal(vuln.code, 1, vuln.stderr);
    const r = parseScan(vuln.stdout);
    assertVulnerable(r);
    assert.equal(r.inputs.advisorySource, "network");
    const clean = await runCli(["scan", project("clean"), "--no-save"], { env });
    assert.equal(clean.code, 0, clean.stderr);
    assert.equal(parseScan(clean.stdout).verdict, "pass");
  });
});
