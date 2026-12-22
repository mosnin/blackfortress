// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// scripts/bench.mjs with stand-ins for osv-scanner and gitleaks on PATH.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { startStub, type Stub } from "./sca/osv-stub.js";
import { ALNUM, Fake } from "./secrets/fake.js";

function repoRoot(): string {
  for (let d = dirname(fileURLToPath(import.meta.url)); ; d = dirname(d)) if (existsSync(join(d, "scripts", "bench.mjs"))) return d;
}

const advisory = (id: string, name: string) => ({ id, aliases: [id.replace("GHSA-", "CVE-")], summary: "x", affected: [{ package: { ecosystem: "npm", name }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] }] });
const token = "ghp" + "_" + new Fake(7).chars(ALNUM, 36);

let dir: string;
let osv: Stub;
before(async () => {
  dir = mkdtempSync(join(tmpdir(), "bf-bench-test-"));
  osv = await startStub({ query: (q) => ({ vulns: q.package.name === "both" ? [{ id: "GHSA-both" }] : q.package.name === "ours" ? [{ id: "GHSA-ours" }] : [] }), vulns: { "GHSA-both": advisory("GHSA-both", "both"), "GHSA-ours": advisory("GHSA-ours", "ours") } });
  const repo = join(dir, "repo");
  mkdirSync(repo);
  const lock = Object.fromEntries(["both", "ours", "theirs"].map((n) => [`node_modules/${n}`, { version: "1.0.0" }]));
  writeFileSync(join(repo, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...lock } }));
  writeFileSync(join(repo, "a.js"), `\nconst t = "${token}";\n`);
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const tool = (name: string, body: string): void => {
    writeFileSync(join(bin, name), `#!${process.execPath}\n${body}\n`);
    chmodSync(join(bin, name), 0o755);
  };
  // osv-scanner names the shared advisory by its alias; the match must not depend on which id comes first.
  tool(
    "osv-scanner",
    `if (process.argv[2] === "--version") { console.log("osv-scanner version: 9.9.9"); process.exit(0); }
     const root = process.argv.at(-1);
     if (root.endsWith("broken")) { console.error("cannot | parse"); process.exit(127); }
     const p = (name, ids) => ({ package: { name, version: "1.0.0", ecosystem: "npm" }, groups: [{ ids, aliases: ids }] });
     console.log(JSON.stringify({ results: [{ source: { path: root + "/package-lock.json" }, packages: [p("both", ["CVE-both"]), p("theirs", ["GHSA-theirs"])] }, { source: { path: root + "/pom.xml" }, packages: [p("java", ["GHSA-java"])] }] }));
     process.exit(1);`,
  );
  tool(
    "gitleaks",
    `if (process.argv[2] === "version") { console.log("8.8.8"); process.exit(0); }
     if (!process.argv.includes("--redact=100")) process.exit(3);
     const h = (File, StartLine, RuleID) => ({ File: process.argv[3] + "/" + File, StartLine, EndLine: StartLine, RuleID, Secret: ${JSON.stringify(token)}, Match: ${JSON.stringify(token)} });
     require("node:fs").writeFileSync(process.argv[process.argv.indexOf("--report-path") + 1], JSON.stringify([h("a.js", 2, "github-pat"), h("package-lock.json", 1, "generic-api-key"), h("node_modules/x.js", 1, "generic-api-key")]));`,
  );
  mkdirSync(join(dir, "broken"));
});
after(async () => {
  await osv.close();
  rmSync(dir, { recursive: true, force: true });
});

function bench(args: string[], path = `${join(dir, "bin")}${delimiter}${process.env["PATH"] ?? ""}`): Promise<{ code: number | null; out: string; err: string }> {
  return new Promise((resolve) => {
    const c = spawn(process.execPath, [join(repoRoot(), "scripts", "bench.mjs"), ...args], { env: { ...process.env, PATH: path, BF_OSV_URL: osv.url }, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let err = "";
    c.stdout.on("data", (b: Buffer) => (out += b.toString()));
    c.stderr.on("data", (b: Buffer) => (err += b.toString()));
    c.on("close", (code) => resolve({ code, out, err }));
  });
}

test("bench counts missed and extra by alias and never prints a secret", { skip: process.platform === "win32" }, async () => {
  const r = await bench([join(dir, "repo")]);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /\| repo \| 3 \| 2 \| 1 \| 1 \| 1 \| ran \|/);
  assert.match(r.out, /missed by BlackFortress \(1\):\n {2}package-lock\.json {2}npm\/theirs@1\.0\.0 {3}GHSA-theirs/);
  assert.match(r.out, /reported by BlackFortress only \(1\):\n {2}package-lock\.json {2}npm\/ours@1\.0\.0 {3}GHSA-ours/);
  assert.match(r.out, /\| repo \| 2 \| 1 \| 1 \| 1 \| 0 \| 1 \|/);
  const j = await bench(["--json", join(dir, "repo")]);
  assert.equal(JSON.parse(j.out).results[0].dependencies.missed.length, 1);
  for (const text of [r.out, r.err, j.out, j.err]) assert.equal(text.includes(token.slice(4, 16)), false);
});

test("bench says what was not compared instead of counting it as clean", { skip: process.platform === "win32" }, async () => {
  const broken = await bench([join(dir, "broken")]);
  assert.equal(broken.code, 1);
  assert.match(broken.out, /\| broken \| not compared: osv-scanner exited with 127 \(cannot \/ parse\) \|/);
  const none = await bench([join(dir, "repo")], join(dir, "empty-path"));
  assert.match(none.out, /osv-scanner not on PATH, not compared \| gitleaks not on PATH, not compared/);
  assert.equal((await bench([])).code, 2);
  assert.equal((await bench([join(dir, "missing")])).code, 2);
});
