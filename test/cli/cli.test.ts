// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// End-to-end: runs the compiled CLI as a child process against fixture repos,
// with a local OSV stub (BF_OSV_URL) and a temporary cache (BF_CACHE_DIR).

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ScanResult } from "../../src/model.js";
import type { Stub } from "../sca/osv-stub.js";
import { ADVISORY_ID, cleanupTemp, copyFixture, runCli, startOsv, tempDir } from "./helpers.js";

let osv: Stub;
let cache: string;
let env: Record<string, string>;

before(async () => {
  osv = await startOsv();
  cache = tempDir("bf-cache-");
  env = { BF_OSV_URL: osv.url, BF_CACHE_DIR: cache };
});

after(async () => {
  await osv.close();
  cleanupTemp();
});

function parse(stdout: string): ScanResult {
  return JSON.parse(stdout) as ScanResult;
}

describe("bf scan", () => {
  test("clean repository passes with exit 0 and saves last-scan.json", async () => {
    const repo = copyFixture("clean");
    const r = await runCli(["scan", repo], { env });
    assert.equal(r.code, 0, r.stderr);
    const result = parse(r.stdout);
    assert.equal(result.verdict, "pass");
    assert.equal(result.summary.active, 0);
    assert.equal(result.inputs.advisorySource, "network");
    assert.ok(existsSync(join(repo, ".blackfortress", "last-scan.json")));
    assert.match(r.stderr, /verdict pass/);
  });

  test("vulnerable repository fails with exit 1 and reports the advisory", async () => {
    const repo = copyFixture("vulnerable");
    const r = await runCli(["scan", repo], { env });
    assert.equal(r.code, 1, r.stderr);
    const result = parse(r.stdout);
    assert.equal(result.verdict, "fail");
    const f = result.findings.find((x) => x.ruleId === ADVISORY_ID);
    assert.ok(f, "advisory finding present");
    assert.equal(f.severity, "high");
    assert.equal(f.package?.name, "lodash");
    assert.equal(f.fix?.targetVersion, "4.17.21");
  });

  test("--fail-on critical lets a high finding pass", async () => {
    const repo = copyFixture("vulnerable");
    const r = await runCli(["scan", repo, "--fail-on", "critical"], { env });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(parse(r.stdout).verdict, "pass");
  });

  test("offline with an empty cache holds (exit 1) unless --allow-partial", async () => {
    const repo = copyFixture("vulnerable");
    const emptyCache = tempDir("bf-empty-cache-");
    const e = { BF_CACHE_DIR: emptyCache };
    const r = await runCli(["scan", repo, "--offline"], { env: e });
    assert.equal(r.code, 1, r.stderr);
    assert.equal(parse(r.stdout).verdict, "hold");
    assert.match(r.stderr, /incomplete coverage: sca partial/);
    const r2 = await runCli(["scan", repo, "--no-network", "--allow-partial"], { env: e });
    assert.equal(r2.code, 0, r2.stderr);
  });

  test("offline served from a warm cache still finds the advisory", async () => {
    const repo = copyFixture("vulnerable");
    const warm = tempDir("bf-warm-cache-");
    await runCli(["scan", repo, "--no-save"], { env: { ...env, BF_CACHE_DIR: warm } });
    const before = osv.requests;
    const r = await runCli(["scan", repo, "--offline"], { env: { BF_CACHE_DIR: warm } });
    assert.equal(r.code, 1, r.stderr);
    const result = parse(r.stdout);
    assert.equal(result.verdict, "fail");
    assert.equal(result.inputs.advisorySource, "cache");
    assert.equal(osv.requests, before, "no network requests when offline");
  });

  test("report formats and --output", async () => {
    const repo = copyFixture("vulnerable");
    const sarif = await runCli(["scan", repo, "--format", "sarif", "--no-save"], { env });
    assert.equal(sarif.code, 1);
    const log = JSON.parse(sarif.stdout) as { version: string; runs: { results: unknown[] }[] };
    assert.equal(log.version, "2.1.0");
    assert.ok(log.runs[0]!.results.length >= 1);

    const cdx = await runCli(["scan", repo, "-f", "cyclonedx", "--no-save"], { env });
    assert.equal((JSON.parse(cdx.stdout) as { bomFormat: string }).bomFormat, "CycloneDX");

    const md = await runCli(["scan", repo, "--format", "markdown", "--no-save"], { env });
    assert.match(md.stdout, /lodash/);

    const agent = await runCli(["scan", repo, "--format", "agent", "--no-save"], { env });
    const ar = JSON.parse(agent.stdout) as { schema: string; findings: { untrusted: unknown }[] };
    assert.equal(ar.schema, "blackfortress.agent.v1");
    assert.ok(ar.findings[0]!.untrusted);

    const outFile = join(tempDir(), "out.sarif");
    const o = await runCli(["scan", repo, "--format", "sarif", "--output", outFile, "--no-save"], { env });
    assert.equal(o.code, 1);
    assert.equal(o.stdout, "");
    assert.equal((JSON.parse(readFileSync(outFile, "utf8")) as { version: string }).version, "2.1.0");
  });

  test("--baseline marks findings existing", async () => {
    const repo = copyFixture("vulnerable");
    const first = await runCli(["scan", repo], { env });
    const base = join(tempDir(), "base.json");
    writeFileSync(base, first.stdout);
    const r = await runCli(["scan", repo, "--baseline", base, "--no-save"], { env });
    const result = parse(r.stdout);
    assert.ok(result.findings.length > 0);
    assert.ok(result.findings.every((f) => f.status === "existing"));
  });

  test("invalid input exits 2 with one line and no stack trace", async () => {
    const missing = await runCli(["scan", join(tempDir(), "does-not-exist"), "--offline"]);
    assert.equal(missing.code, 2);
    assert.equal(missing.stderr.trim().split("\n").length, 1);
    assert.doesNotMatch(missing.stderr, /\n\s+at /);

    const badSev = await runCli(["scan", ".", "--fail-on", "severe"]);
    assert.equal(badSev.code, 2);

    const repo = copyFixture("clean");
    writeFileSync(join(repo, ".blackfortress.json"), "{ not json");
    const badPolicy = await runCli(["scan", repo, "--offline"]);
    assert.equal(badPolicy.code, 2);
    assert.match(badPolicy.stderr, /not valid JSON/);
    assert.equal(badPolicy.stderr.trim().split("\n").length, 1);

    const badBaseline = await runCli(["scan", repo, "--baseline", join(repo, "package.json"), "--offline"]);
    assert.equal(badBaseline.code, 2);
  });

  test("BF_DEBUG=1 adds the stack trace", async () => {
    const r = await runCli(["scan", join(tempDir(), "nope"), "--offline"], { env: { BF_DEBUG: "1" } });
    assert.equal(r.code, 2);
    assert.match(r.stderr, /\n\s+at /);
  });
});

describe("bf check, sbom, explain", () => {
  test("check writes a Markdown summary to stderr and gates", async () => {
    const repo = copyFixture("vulnerable");
    const r = await runCli(["check", repo], { env });
    assert.equal(r.code, 1);
    assert.equal(r.stdout, "");
    assert.match(r.stderr, /lodash/);
    assert.match(r.stderr, /verdict fail/);
    const clean = await runCli(["check", copyFixture("clean")], { env });
    assert.equal(clean.code, 0, clean.stderr);
  });

  test("sbom prints CycloneDX with the locked packages", async () => {
    const repo = copyFixture("vulnerable");
    const r = await runCli(["sbom", repo], { env });
    assert.equal(r.code, 0, r.stderr);
    const bom = JSON.parse(r.stdout) as { bomFormat: string; specVersion: string; components?: { name: string; version: string }[] };
    assert.equal(bom.bomFormat, "CycloneDX");
    assert.equal(bom.specVersion, "1.6");
    assert.ok(bom.components?.some((c) => c.name === "lodash" && c.version === "4.17.15"));
    const bad = await runCli(["sbom", repo, "--format", "spdx"]);
    assert.equal(bad.code, 2);
  });

  test("explain a fingerprint and an advisory id from the last scan", async () => {
    const repo = copyFixture("vulnerable");
    const scan = await runCli(["scan", repo], { env });
    const f = parse(scan.stdout).findings.find((x) => x.ruleId === ADVISORY_ID)!;
    const byFp = await runCli(["explain", f.fingerprint, "--path", repo]);
    assert.equal(byFp.code, 0, byFp.stderr);
    assert.match(byFp.stdout, new RegExp(ADVISORY_ID));
    assert.match(byFp.stdout, /lodash@4\.17\.15/);
    const byRule = await runCli(["explain", ADVISORY_ID, "--from", join(repo, ".blackfortress", "last-scan.json"), "--format", "json"]);
    assert.equal(byRule.code, 0, byRule.stderr);
    assert.equal((JSON.parse(byRule.stdout) as { findings: unknown[] }).findings.length, 1);
    const none = await runCli(["explain", "bf1:00000000000000000000000000000000", "--path", repo]);
    assert.equal(none.code, 2);
  });

  test("explain a built-in rule id without any scan", async () => {
    const dir = tempDir();
    const r = await runCli(["explain", "BF-POLICY-IGNORE-EXPIRED"], { cwd: dir });
    assert.equal(r.code, 0, r.stderr);
    assert.match(r.stdout, /expired/);
  });
});
