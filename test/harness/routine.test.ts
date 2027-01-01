// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { HISTORY_DIR, listHistory, runRoutine } from "../../src/harness/routine.js";
import { documentHashValid } from "../../src/harness/util.js";
import type { PackageRef, Scanner } from "../../src/model.js";
import { sastScanner } from "../../src/sast/index.js";
import { secretsScanner } from "../../src/secrets/index.js";
import { FIXTURES } from "../sca/helpers.js";
import { cleanup, hooksWith, markerScanner, steppingClock, stubSca, tempRepo, writeFiles } from "./helpers.js";

test("routine: added, fixed, regressed and history entries", async () => {
  const root = tempRepo({ "a.js": "x(VULN-AAA);\n", "b.js": "x(VULN-BBB);\n" });
  const clock = steppingClock();
  const run = () => runRoutine({ root, now: clock, scanHooks: hooksWith([markerScanner()], clock) });
  try {
    const r1 = await run();
    assert.equal(r1.previousEntry, null);
    assert.deepEqual(r1.added.map((f) => f.ruleId).sort(), ["BF-TEST-AAA", "BF-TEST-BBB"]);
    assert.equal(r1.verdict, "fail");
    assert.equal(r1.exitCode, 1);
    assert.ok(r1.startedAt < r1.finishedAt);
    assert.equal(r1.gitHead, null);

    writeFiles(root, { "a.js": "fine();\n", "c.js": "x(VULN-CCC);\n" });
    const r2 = await run();
    assert.ok(r2.previousEntry !== null);
    assert.deepEqual([r2.fixed, r2.noLongerReported!.map((f) => f.ruleId)], [[], ["BF-TEST-AAA"]]);
    assert.deepEqual(r2.added.map((f) => f.ruleId), ["BF-TEST-CCC"]);
    assert.equal(r2.unchanged, 1);
    assert.deepEqual(r2.regressed, []);
    const statuses = Object.fromEntries(r2.scan.findings.map((f) => [f.ruleId, f.status]));
    assert.deepEqual(statuses, { "BF-TEST-BBB": "existing", "BF-TEST-CCC": "new" });

    writeFiles(root, { "a.js": "x(VULN-AAA);\n" });
    const r3 = await run();
    assert.deepEqual(r3.regressed.map((f) => f.ruleId), ["BF-TEST-AAA"]);
    assert.deepEqual(r3.added, []);

    const names = listHistory(join(root, HISTORY_DIR));
    assert.equal(names.length, 3);
    for (const n of names) {
      assert.match(n, /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z-[0-9a-f]{8}\.json$/);
      const entry = JSON.parse(readFileSync(join(root, HISTORY_DIR, n), "utf8")) as Record<string, unknown>;
      assert.ok(documentHashValid(entry));
    }
    const md = readFileSync(r3.markdownPath, "utf8");
    assert.ok(md.includes("## Regressed (1)"));
    assert.ok(md.includes(r3.startedAt));
  } finally {
    cleanup(root);
  }
});

test("routine: a finding that vanishes from a partial scan is unconfirmed, not fixed", async () => {
  const root = tempRepo({ "a.js": "x(VULN-AAA);\n" });
  const clock = steppingClock();
  let status: "ran" | "partial" = "ran";
  try {
    await runRoutine({ root, now: clock, scanHooks: hooksWith([markerScanner(() => status)], clock) });
    writeFiles(root, { "a.js": "fine();\n" });
    status = "partial";
    const r = await runRoutine({ root, now: clock, scanHooks: hooksWith([markerScanner(() => status)], clock) });
    assert.deepEqual(r.fixed, []);
    assert.deepEqual(r.unconfirmed.map((f) => f.ruleId), ["BF-TEST-AAA"]);
    assert.equal(r.verdict, "hold");
    assert.equal(r.exitCode, 1);
  } finally {
    cleanup(root);
  }
});

test("routine: an unconfirmed finding stays open until a full run confirms or finds it", async () => {
  const root = tempRepo({ "a.js": "x(VULN-AAA);\n" });
  const clock = steppingClock();
  let status: "ran" | "partial" = "ran";
  const run = () => runRoutine({ root, now: clock, scanHooks: hooksWith([markerScanner(() => status)], clock) });
  const ids = (list: { ruleId: string }[]): string[] => list.map((f) => f.ruleId);
  try {
    await run();
    // Two outages in a row: still unconfirmed, not forgotten after the first.
    writeFiles(root, { "a.js": "fine();\n" });
    status = "partial";
    for (let i = 0; i < 2; i++) assert.deepEqual(ids((await run()).unconfirmed), ["BF-TEST-AAA"]);
    // It was there all along: known, not new, and no newly published advisory.
    writeFiles(root, { "a.js": "x(VULN-AAA);\n" });
    status = "ran";
    const back = await run();
    assert.deepEqual([back.added, back.regressed, back.newAdvisories, back.unconfirmed], [[], [], [], []]);
    assert.equal(back.unchanged, 1);
    assert.deepEqual(back.scan.findings.map((f) => f.status), ["existing"]);
    // Gone in an outage and gone from the next full run too: no longer reported.
    writeFiles(root, { "a.js": "fine();\n" });
    status = "partial";
    await run();
    status = "ran";
    const done = await run();
    assert.deepEqual([done.fixed, ids(done.noLongerReported!), done.unconfirmed], [[], ["BF-TEST-AAA"], []]);
    assert.deepEqual(ids((await run()).noLongerReported!), []);
  } finally {
    cleanup(root);
  }
});

test("routine: newly published advisories on unchanged packages", async () => {
  const root = tempRepo({ "package-lock.json": "{}\n" });
  const clock = steppingClock();
  const lodash: PackageRef = { ecosystem: "npm", name: "lodash", version: "4.17.15", manifest: "package-lock.json", direct: true };
  const left: PackageRef = { ecosystem: "npm", name: "left-pad", version: "1.0.0", manifest: "package-lock.json", direct: true };
  const state = { packages: [lodash, left], advisories: [] as { id: string; pkg: PackageRef; target?: string }[] };
  const run = () => runRoutine({ root, now: clock, scanHooks: hooksWith([stubSca(state)], clock) });
  try {
    const r1 = await run();
    assert.equal(r1.verdict, "pass");
    assert.equal(r1.exitCode, 0);
    const left2 = { ...left, version: "1.1.0" };
    state.packages = [lodash, left2];
    state.advisories = [
      { id: "GHSA-aaaa-bbbb-cccc", pkg: lodash, target: "4.17.21" },
      { id: "GHSA-dddd-eeee-ffff", pkg: left2, target: "1.2.0" },
    ];
    const r2 = await run();
    assert.deepEqual(r2.added.map((f) => f.ruleId).sort(), ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"]);
    assert.deepEqual(r2.newAdvisories.map((f) => f.ruleId), ["GHSA-aaaa-bbbb-cccc"]);
    assert.ok(readFileSync(r2.markdownPath, "utf8").includes("Newly published advisories on unchanged packages (1)"));
  } finally {
    cleanup(root);
  }
});

test("routine: a tampered history entry is skipped, not trusted", async () => {
  const root = tempRepo({ "a.js": "x(VULN-AAA);\n" });
  const clock = steppingClock();
  try {
    const r1 = await runRoutine({ root, now: clock, scanHooks: hooksWith([markerScanner()], clock) });
    const entry = JSON.parse(readFileSync(r1.entryPath, "utf8")) as { scan: { findings: unknown[] } };
    entry.scan.findings = [];
    writeFileSync(r1.entryPath, JSON.stringify(entry));
    const r2 = await runRoutine({ root, now: clock, scanHooks: hooksWith([markerScanner()], clock) });
    assert.equal(r2.previousEntry, null);
    assert.ok(r2.notes.some((n) => n.includes("self-hash")));
  } finally {
    cleanup(root);
  }
});

const twoLine = (versions: [string, string?][]): PackageRef => ({ ecosystem: "npm", name: "two-line", version: versions[0]![0], manifest: "package-lock.json", affected: versions.map(([version, targetVersion]) => ({ version, ...(targetVersion ? { targetVersion } : {}) })) });

test("routine: a known finding on other installed versions is reported", async () => {
  const root = tempRepo({ "package-lock.json": "{}\n" });
  const clock = steppingClock();
  const state = { packages: [] as PackageRef[], advisories: [{ id: "GHSA-test-test-test", pkg: twoLine([["1.0.0"], ["2.0.0"]]) }] };
  const run = () => runRoutine({ root, now: clock, scanHooks: hooksWith([stubSca(state)], clock) });
  try {
    const first = await run();
    assert.equal(first.added[0]!.package, "npm/two-line@1.0.0, 2.0.0");
    assert.deepEqual(first.versionChanges, []);
    state.advisories[0]!.pkg = twoLine([["2.0.0"], ["3.0.0"]]);
    const r = await run();
    assert.equal(r.unchanged, 1);
    assert.deepEqual(r.versionChanges.map((c) => [c.introduced, c.resolved]), [[["3.0.0"], ["1.0.0"]]]);
    assert.match(readFileSync(r.markdownPath, "utf8"), /## Known findings, other installed versions \(1\)[\s\S]*\| 3\.0\.0 \| 1\.0\.0 \|/);
  } finally {
    cleanup(root);
  }
});

test("routine: padding a line past the length limits is not a fix, on no later run either", async () => {
  const bad = "const cp = require('child_process');\ncp.exec('ls ' + req.query.x);\n";
  const value = ["q7Xk2Lp9", "Rt4Vw8Zb", "N3mC6yHd"].join("");
  const files = (pad: string): Record<string, string> => ({ "a.js": bad.replace("cp.exec", `${pad}cp.exec`), "conf.js": `${pad}const db_password = "${value}";\n` });
  const root = tempRepo(files(""));
  const clock = steppingClock();
  const run = () => runRoutine({ root, now: clock, scanHooks: hooksWith([sastScanner, secretsScanner], clock) });
  try {
    assert.deepEqual((await run()).added.map((f) => f.kind).sort(), ["code", "secret"]);
    writeFiles(root, files(";".repeat(1100)));
    for (let i = 0; i < 2; i++) {
      const r = await run();
      assert.deepEqual([r.fixed.length, r.unconfirmed.length], [0, 2], `run ${i + 2}`);
    }
    writeFiles(root, { "a.js": "fine();\n", "conf.js": "fine();\n" });
    const done = await run();
    assert.deepEqual([done.fixed.length, done.noLongerReported!.length], [0, 2]);
  } finally {
    cleanup(root);
  }
});

test("routine: a deleted lockfile ends its findings when nothing is left to scan", async () => {
  const root = tempRepo({ "package-lock.json": "{}\n" });
  const clock = steppingClock();
  const state = { packages: [] as PackageRef[], advisories: [{ id: "GHSA-test-test-test", pkg: twoLine([["1.0.0"]]) }] };
  const idle: Scanner = { id: "sca", version: "test", run: async () => ({ findings: [], packages: [], coverage: { scanner: "sca", status: "skipped", detail: "no lockfiles found" }, advisorySource: "offline" }) };
  try {
    await runRoutine({ root, now: clock, scanHooks: hooksWith([stubSca(state)], clock) });
    rmSync(join(root, "package-lock.json"));
    const r = await runRoutine({ root, now: clock, scanHooks: hooksWith([idle], clock) });
    assert.deepEqual([r.fixed.length, r.noLongerReported!.length, r.unconfirmed.length], [0, 1, 0]);
  } finally {
    cleanup(root);
  }
});

test("routine: tables follow the order of urgency, mark what is exploited and say whether the list was read", async () => {
  const root = tempRepo({ "package-lock.json": "{}\n" });
  const clock = steppingClock();
  const base = stubSca({ packages: [], advisories: ["CVE-2025-10000", "CVE-2025-55182"].map((id) => ({ id, pkg: twoLine([["1.0.0"]]) })) });
  const medium: Scanner = { ...base, run: async (ctx) => { const out = await base.run(ctx); return { ...out, findings: out.findings.map((f) => (f.ruleId === "CVE-2025-55182" ? { ...f, severity: "medium" as const } : f)) }; } };
  // The sample catalog lists CVE-2025-55182. Its release date is far in the past here, so it counts as old.
  const text = readFileSync(join(FIXTURES, "kev-sample.json"), "utf8");
  const kev = { source: { url: "https://kev.routine.test/feed.json" }, fetch: async () => ({ status: 200, text: async () => JSON.stringify({ ...(JSON.parse(text) as object), dateReleased: "2026-01-01T00:00:00Z" }) }) };
  try {
    const r = await runRoutine({ root, now: clock, scanHooks: { ...hooksWith([medium], clock), kev } });
    assert.deepEqual(r.added.map((f) => [f.ruleId, f.exploited]), [["CVE-2025-55182", true], ["CVE-2025-10000", undefined]]);
    const md = readFileSync(r.markdownPath, "utf8");
    assert.match(md, /\| medium, exploited \|/);
    assert.match(md, /CISA KEV.*days/);
  } finally {
    cleanup(root);
  }
});
