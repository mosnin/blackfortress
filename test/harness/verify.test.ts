// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runScan } from "../../src/scan.js";
import { strictestSeverity, verifyFix, weakenedCoverage } from "../../src/harness/verify.js";
import { computeResultSha256 } from "../../src/baseline.js";
import type { ScanResult } from "../../src/model.js";
import { documentHashValid } from "../../src/harness/util.js";
import { cleanup, gitAvailable, gitInit, hooksWith, markerScanner, tempRepo, writeFiles } from "./helpers.js";

const BASELINE = ".blackfortress/baseline.json";

async function takeBaseline(root: string, scanners = [markerScanner()]): Promise<string> {
  const r = await runScan(root, {}, hooksWith(scanners));
  writeFiles(root, { [BASELINE]: JSON.stringify(r, null, 2) });
  return r.resultSha256;
}

test("verified: target gone, evidence written with a valid self hash", async () => {
  const root = tempRepo({ "src/app.js": "const a = 1;\nrun(VULN-EVAL);\n", "src/other.js": "ok();\n" });
  try {
    const pin = await takeBaseline(root);
    writeFiles(root, { "src/app.js": "const a = 1;\nrunSafely();\n" });
    const r = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r.verdict, "verified", r.reasons.join("; "));
    assert.deepEqual(r.reasons, []);
    assert.equal(r.targets.length, 1);
    assert.equal(r.targets[0]!.outcome, "fixed");
    assert.ok(existsSync(r.evidencePath));
    assert.ok(r.evidencePath.endsWith(join(".blackfortress", "evidence", "1.json")));
    const doc = JSON.parse(readFileSync(r.evidencePath, "utf8")) as Record<string, unknown>;
    assert.equal(doc["sha256"], r.evidenceSha256);
    assert.ok(documentHashValid(doc));
    assert.equal((doc["baseline"] as { resultSha256: string }).resultSha256, pin);
    assert.equal((doc["after"] as { resultSha256: string }).resultSha256, r.after.resultSha256);
    assert.ok(existsSync(join(root, ".blackfortress", "evidence", "1.md")));
    assert.ok(readFileSync(join(root, ".blackfortress", "evidence", "1.md"), "utf8").includes(r.evidenceSha256));
    doc["verdict"] = "verified-by-hand";
    assert.equal(documentHashValid(doc), false);
  } finally {
    cleanup(root);
  }
});

test("rejected: target still present; evidence numbers increase", async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n" });
  try {
    const pin = await takeBaseline(root);
    const r1 = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r1.verdict, "rejected");
    assert.ok(r1.reasons.some((x) => x.startsWith("target still present")));
    const r2 = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, scanHooks: hooksWith([markerScanner()]) });
    assert.ok(r2.evidencePath.endsWith("2.json"));
  } finally {
    cleanup(root);
  }
});

test("rejected: suppressed instead of fixed (new policy ignore)", async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n" });
  try {
    const pin = await takeBaseline(root);
    const base = JSON.parse(readFileSync(join(root, BASELINE), "utf8")) as { findings: { fingerprint: string }[] };
    writeFiles(root, { ".blackfortress.json": JSON.stringify({ ignores: [{ fingerprint: base.findings[0]!.fingerprint, reason: "make it go away", expires: "2027-01-31" }] }) });
    const r = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r.verdict, "rejected");
    assert.ok(r.reasons.some((x) => x.startsWith("suppressed instead of fixed")), r.reasons.join("; "));
    assert.equal(r.targets[0]!.outcome, "suppressed");
  } finally {
    cleanup(root);
  }
});

test("rejected: hidden by a policy exclude instead of fixed", async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n" });
  try {
    const pin = await takeBaseline(root);
    writeFiles(root, { ".blackfortress.json": JSON.stringify({ exclude: ["src/**"] }) });
    const r = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r.verdict, "rejected");
    assert.ok(r.reasons.some((x) => x.startsWith("hidden instead of fixed")), r.reasons.join("; "));
  } finally {
    cleanup(root);
  }
});

test("rejected: scanner disabled in the policy", async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n" });
  try {
    const pin = await takeBaseline(root);
    writeFiles(root, { ".blackfortress.json": JSON.stringify({ scanners: { disable: ["sast"] } }) });
    const r = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r.verdict, "rejected");
    assert.ok(r.reasons.some((x) => x.includes("was disabled")), r.reasons.join("; "));
  } finally {
    cleanup(root);
  }
});

test("rejected: a new finding at or above failOn", async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n" });
  try {
    const pin = await takeBaseline(root);
    writeFiles(root, { "src/app.js": "fine();\n", "src/new.js": "run(VULN-EXEC);\n" });
    const r = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r.verdict, "rejected");
    assert.ok(r.reasons.some((x) => x.startsWith("new finding: BF-TEST-EXEC")), r.reasons.join("; "));
    assert.equal(r.targets[0]!.outcome, "fixed");
  } finally {
    cleanup(root);
  }
});

test("a new finding below failOn does not block", async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n" });
  try {
    const pin = await takeBaseline(root);
    writeFiles(root, { "src/app.js": "fine();\n", "src/new.js": "x(VULN-LOW);\n" });
    const r = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r.verdict, "verified", r.reasons.join("; "));
  } finally {
    cleanup(root);
  }
});

test("hold: target gone but coverage got worse", async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n" });
  try {
    const pin = await takeBaseline(root);
    writeFiles(root, { "src/app.js": "fine();\n" });
    const r = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, scanHooks: hooksWith([markerScanner(() => "partial")]) });
    assert.equal(r.verdict, "hold");
    assert.ok(r.reasons.some((x) => x.startsWith("coverage got worse: sast")), r.reasons.join("; "));
    assert.equal(r.targets[0]!.outcome, "unconfirmed");
  } finally {
    cleanup(root);
  }
});

test("rejected: baseline edited after sealing, or pin mismatch", async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n" });
  try {
    const pin = await takeBaseline(root);
    const base = JSON.parse(readFileSync(join(root, BASELINE), "utf8")) as { findings: unknown[] };
    base.findings = [];
    writeFiles(root, { [BASELINE]: JSON.stringify(base) });
    const r = await verifyFix({ root, baseline: BASELINE, baselineSha256: "0".repeat(64), scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r.verdict, "rejected");
    assert.ok(r.reasons.some((x) => x.startsWith("baseline integrity")));
    assert.ok(r.reasons.some((x) => x.startsWith("baseline pin mismatch")));
  } finally {
    cleanup(root);
  }
});

test("missing baseline is an input error", async () => {
  const root = tempRepo({});
  try {
    await assert.rejects(verifyFix({ root, baseline: "nope.json", scanHooks: hooksWith([markerScanner()]) }), (e: Error & { code?: string }) => e.code === "BF_INVALID_INPUT");
  } finally {
    cleanup(root);
  }
});

test("verify commands from the policy run with sh -c and their exit codes decide", async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n", ".blackfortress.json": JSON.stringify({ verify: { commands: ["echo tests-ok", "exit 0"] } }) });
  try {
    const pin = await takeBaseline(root);
    writeFiles(root, { "src/app.js": "fine();\n" });
    const ok = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, runCommands: true, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(ok.verdict, "verified", ok.reasons.join("; "));
    assert.equal(ok.commands.length, 2);
    assert.equal(ok.commands[0]!.exitCode, 0);
    assert.ok(ok.commands[0]!.outputTail.includes("tests-ok"));

    writeFiles(root, { ".blackfortress.json": JSON.stringify({ verify: { commands: ["exit 3", "echo never"] } }) });
    const bad = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, runCommands: true, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(bad.verdict, "rejected");
    assert.equal(bad.commands.length, 1);
    assert.equal(bad.commands[0]!.exitCode, 3);
    assert.ok(bad.reasons.some((x) => x.startsWith("verify command failed (exit 3)")));

    writeFiles(root, { ".blackfortress.json": JSON.stringify({ verify: { commands: ["sleep 5"] } }) });
    const slow = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, runCommands: true, commandTimeoutMs: 300, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(slow.verdict, "hold", slow.reasons.join("; "));
    assert.equal(slow.commands[0]!.timedOut, true);
  } finally {
    cleanup(root);
  }
});

test("rejected: a protected test file was deleted (git)", { skip: !gitAvailable() }, async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n", "test/app.test.js": "assert(1);\n", "lib/util_test.go": "package lib\n" });
  try {
    gitInit(root);
    const pin = await takeBaseline(root);
    writeFiles(root, { "src/app.js": "fine();\n" });
    rmSync(join(root, "test", "app.test.js"));
    rmSync(join(root, "lib", "util_test.go"));
    const r = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r.verdict, "rejected");
    assert.ok(r.reasons.includes("protected test file deleted: test/app.test.js"), r.reasons.join("; "));
    assert.ok(r.reasons.includes("protected test file deleted: lib/util_test.go"), r.reasons.join("; "));
    const doc = JSON.parse(readFileSync(r.evidencePath, "utf8")) as { git: { head: string | null } };
    assert.match(doc.git.head ?? "", /^[0-9a-f]{40}/);
  } finally {
    cleanup(root);
  }
});

test("rejected: verify.commands changed without a commit (git)", { skip: !gitAvailable() }, async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n", ".blackfortress.json": JSON.stringify({ verify: { commands: ["exit 1"] } }) });
  try {
    gitInit(root);
    const pin = await takeBaseline(root);
    writeFiles(root, { "src/app.js": "fine();\n" });
    writeFileSync(join(root, ".blackfortress.json"), JSON.stringify({ verify: { commands: ["true"] } }));
    const r = await verifyFix({ root, baseline: BASELINE, baselineSha256: pin, runCommands: true, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r.verdict, "rejected");
    assert.ok(r.reasons.some((x) => x.startsWith("verify.commands in .blackfortress.json differ")), r.reasons.join("; "));
    assert.equal(r.commands.length, 0);
  } finally {
    cleanup(root);
  }
});

test("hold: an unpinned baseline stored inside the scanned tree", async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n" });
  try {
    await takeBaseline(root);
    writeFiles(root, { "src/app.js": "fine();\n" });
    const r = await verifyFix({ root, baseline: BASELINE, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r.verdict, "hold");
    assert.ok(r.reasons.some((x) => x.startsWith("baseline not pinned")), r.reasons.join("; "));
  } finally {
    cleanup(root);
  }
});

test("rejected: a re-sealed baseline with a weaker failOn cannot lower the threshold", async () => {
  const root = tempRepo({ "src/app.js": "run(VULN-EVAL);\n" });
  try {
    await takeBaseline(root);
    const base = JSON.parse(readFileSync(join(root, BASELINE), "utf8")) as ScanResult;
    base.failOn = "critical";
    base.verdict = "pass";
    base.resultSha256 = computeResultSha256(base);
    writeFiles(root, { [BASELINE]: JSON.stringify(base) });
    const r = await verifyFix({ root, baseline: BASELINE, baselineSha256: base.resultSha256, scanHooks: hooksWith([markerScanner()]) });
    assert.equal(r.verdict, "rejected", r.reasons.join("; "));
    assert.ok(r.reasons.some((x) => x.startsWith("target still present")), r.reasons.join("; "));
  } finally {
    cleanup(root);
  }
});

test("strictestSeverity and weakenedCoverage", () => {
  assert.equal(strictestSeverity(["critical", undefined, "high", null]), "high");
  assert.equal(strictestSeverity(["low", "critical"]), "low");
  assert.equal(strictestSeverity([]), "high");
  assert.deepEqual(weakenedCoverage(JSON.stringify({ scanners: { disable: ["sast"] } }), { scanners: { disable: ["sast"] }, exclude: [] }), []);
  const w = weakenedCoverage(null, { scanners: { disable: ["secrets"] }, exclude: ["src/**"] });
  assert.equal(w.length, 2);
});
