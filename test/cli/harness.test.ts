// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// End-to-end checks of the CLI commands that delegate to src/harness.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { ScanResult } from "../../src/model.js";
import type { Stub } from "../sca/osv-stub.js";
import { ADVISORY_ID, cleanupTemp, copyFixture, runCli, startOsv, tempDir } from "./helpers.js";

let osv: Stub;
let env: Record<string, string>;

before(async () => {
  osv = await startOsv();
  env = { BF_OSV_URL: osv.url, BF_CACHE_DIR: tempDir("bf-cache-") };
});

after(async () => {
  await osv.close();
  cleanupTemp();
});

function isoDaysFromNow(days: number): string {
  return new Date(Date.now() + days * 86400000).toISOString().slice(0, 10);
}

describe("harness commands", () => {
  test("fix-plan proposes the upgrade for the saved scan", async () => {
    const repo = copyFixture("vulnerable");
    await runCli(["scan", repo], { env });
    const r = await runCli(["fix-plan", repo]);
    assert.equal(r.code, 0, r.stderr);
    const plans = JSON.parse(r.stdout) as { kind: string; package?: { name: string; targetVersion?: string }; fingerprints: string[] }[];
    const up = plans.find((p) => p.kind === "upgrade");
    assert.ok(up, r.stdout);
    assert.equal(up.package?.name, "lodash");
    assert.equal(up.package?.targetVersion, "4.17.21");
    assert.match(r.stderr, /exploited[\s\S]*The order of the plans depends on that list/);
    const bad = await runCli(["fix-plan", repo, "--fingerprint", "bf1:" + "0".repeat(32)]);
    assert.equal(bad.code, 2);
  });

  test("verify: rejected before the upgrade, exit 1; verified after it, exit 0", async () => {
    const repo = copyFixture("vulnerable");
    const scan = await runCli(["scan", repo], { env });
    assert.equal(scan.code, 1);
    const baseline = JSON.parse(scan.stdout) as ScanResult;

    const notYet = await runCli(["verify", repo, "--pin", baseline.resultSha256], { env });
    assert.equal(notYet.code, 1, notYet.stderr);
    assert.equal((JSON.parse(notYet.stdout) as { verdict: string }).verdict, "rejected");

    const lock = join(repo, "package-lock.json");
    writeFileSync(lock, readFileSync(lock, "utf8").replaceAll("4.17.15", "4.17.21"));
    const fixed = await runCli(["verify", repo, "--pin", baseline.resultSha256], { env });
    const report = JSON.parse(fixed.stdout) as { verdict: string; reasons: string[]; evidencePath: string; targets: { outcome: string }[] };
    assert.equal(report.verdict, "verified", report.reasons.join("; "));
    assert.equal(fixed.code, 0);
    assert.ok(report.targets.every((t) => t.outcome === "fixed"));
    assert.ok(existsSync(report.evidencePath));
    assert.match(fixed.stderr, /evidence .* sha256 [0-9a-f]{64}/);

    const missing = await runCli(["verify", repo, "--baseline", join(repo, "nope.json")]);
    assert.equal(missing.code, 2);
    const ref = await runCli(["verify", repo, "--base-ref=--output=x"], { env });
    assert.equal(ref.code, 2);
    assert.match(ref.stderr, /baseRef contains characters/);
  });

  test("ignore records a risk acceptance that the next scan honours", async () => {
    const repo = copyFixture("vulnerable");
    const r = await runCli(["ignore", ADVISORY_ID, "--reason", "not reachable from our code", "--expires", isoDaysFromNow(30), "--owner", "sec", "--path", repo]);
    assert.equal(r.code, 0, r.stderr);
    const policy = JSON.parse(readFileSync(join(repo, ".blackfortress.json"), "utf8")) as { ignores: { ruleId: string }[] };
    assert.equal(policy.ignores[0]!.ruleId, ADVISORY_ID);
    const scan = await runCli(["scan", repo], { env });
    assert.equal(scan.code, 0, scan.stderr);
    assert.equal((JSON.parse(scan.stdout) as ScanResult).summary.suppressed, 1);

    const tooLong = await runCli(["ignore", ADVISORY_ID, "--reason", "forever please", "--expires", isoDaysFromNow(400), "--path", repo]);
    assert.equal(tooLong.code, 2);
    const noReason = await runCli(["ignore", ADVISORY_ID, "--expires", isoDaysFromNow(10), "--path", repo]);
    assert.equal(noReason.code, 2);
  });

  test("hook denies a write that contains a credential and stays silent otherwise", async () => {
    const key = ["AKIA", "Z7Q3XK2M", "9TPLV4RW"].join("");
    const deny = await runCli(["hook"], { input: JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Write", tool_input: { file_path: "/w/config.js", content: `const id = "${key}";\n` } }) });
    assert.equal(deny.code, 0);
    const d = JSON.parse(deny.stdout) as { hookSpecificOutput: { permissionDecision: string; permissionDecisionReason: string } };
    assert.equal(d.hookSpecificOutput.permissionDecision, "deny");
    assert.ok(!d.hookSpecificOutput.permissionDecisionReason.includes(key), "the reason never repeats the secret");

    const fine = await runCli(["hook"], { input: JSON.stringify({ tool_name: "Write", tool_input: { file_path: "/w/a.js", content: "export const x = 1;\n" } }) });
    assert.equal(fine.code, 0);
    assert.deepEqual(JSON.parse(fine.stdout), {});
  });

  test("routine writes history; install-agent validates its targets", async () => {
    const repo = copyFixture("clean");
    const r = await runCli(["routine", repo], { env });
    assert.equal(r.code, 0, r.stderr);
    const rep = JSON.parse(r.stdout) as { verdict: string; entryPath: string };
    assert.equal(rep.verdict, "pass");
    assert.ok(existsSync(rep.entryPath));

    // The harness looks for skills/ next to the compiled package, which the
    // test build (dist-test) does not have; then the error must be a clean exit 2.
    const inst = await runCli(["install-agent", repo, "--target", "generic", "--mode", "npx"]);
    if (inst.code === 0) assert.ok((JSON.parse(inst.stdout) as { changed: string[] }).changed.length > 0);
    else {
      assert.equal(inst.code, 2);
      assert.equal(inst.stderr.trim().split("\n").length, 1);
    }
    const badTarget = await runCli(["install-agent", repo, "--target", "emacs"]);
    assert.equal(badTarget.code, 2);
  });
});
