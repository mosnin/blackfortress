// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// End to end, through the CLI with an OSV stub: known malware always fails,
// and a lockfile that was not read never lets a scan pass. The malicious
// package is a made-up name in lockfile text; nothing is ever installed.

import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { delimiter, dirname, join } from "node:path";
import type { ScanResult } from "../../src/model.js";
import { startStub, type Stub } from "../sca/osv-stub.js";
import { ADVISORY_ID, advisory, cleanupTemp, runCli, tempDir } from "./helpers.js";

const MAL = "MAL-0000-0001";
const BAD = "bf-made-up-bad-package";

/** Answers "id is known, record is gone" for the malicious package when true. */
let recordGone = false;
let osv: Stub;

before(async () => {
  osv = await startStub({
    query: (q) => {
      if (q.package.name === BAD) return { vulns: [{ id: MAL }] };
      return q.package.name === "lodash" && q.version !== "4.17.21" ? { vulns: [{ id: ADVISORY_ID }] } : { vulns: [] };
    },
    vulns: {
      [ADVISORY_ID]: advisory(),
      // Like the real ones: no score and no severity.
      get [MAL]() {
        return recordGone ? undefined : { id: MAL, summary: `Malicious code in ${BAD}`, details: "Made up for this test.", modified: "2026-01-01T00:00:00Z", affected: [{ package: { ecosystem: "npm", name: BAD }, versions: ["1.0.0"] }] };
      },
    },
  });
});

after(async () => {
  await osv.close();
  cleanupTemp();
});

function repo(files: Record<string, string | Buffer>, git = true): string {
  const root = join(tempDir(), "repo");
  mkdirSync(root);
  put(root, { "index.js": "export const a = 1;\n", ...files });
  if (git) commit(root);
  return root;
}

function put(root: string, files: Record<string, string | Buffer>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, ...rel.split("/"));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
}

function git(root: string, ...args: string[]): void {
  execFileSync("git", ["-c", "user.name=T", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd: root, stdio: "ignore" });
}

function commit(root: string): void {
  git(root, "init", "-q");
  git(root, "add", "-A", "-f");
  git(root, "commit", "-q", "-m", "x");
}

/** package.json and package-lock.json text for one pinned dependency with a known license. */
function lock(name: string, version: string, dev = false): { "package.json": string; "package-lock.json": string } {
  const deps = { [dev ? "devDependencies" : "dependencies"]: { [name]: version } };
  return {
    "package.json": JSON.stringify({ name: "t", version: "1.0.0", license: "MIT", ...deps }),
    "package-lock.json": JSON.stringify({
      name: "t",
      version: "1.0.0",
      lockfileVersion: 3,
      packages: { "": { name: "t", version: "1.0.0", license: "MIT", ...deps }, [`node_modules/${name}`]: { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`, license: "MIT", ...(dev ? { dev: true } : {}) } },
    }),
  };
}
const CLEAN = lock("lodash", "4.17.21");
const OLD = lock("lodash", "4.17.4");
const under = (dir: string, files: Record<string, string>): Record<string, string> => Object.fromEntries(Object.entries(files).map(([k, v]) => [`${dir}/${k}`, v]));
const policy = (o: object): Record<string, string> => ({ ".blackfortress.json": JSON.stringify(o) });

async function scan(root: string, args: string[] = [], env: Record<string, string> = {}): Promise<{ code: number | null; result: ScanResult; sca: ScanResult["coverage"][number]; stderr: string }> {
  // A cache per run, so that no test is answered by an earlier one.
  const r = await runCli(["scan", root, "--no-save", ...args], { env: { BF_OSV_URL: osv.url, BF_CACHE_DIR: tempDir("bf-cache-"), ...env } });
  const result = JSON.parse(r.stdout) as ScanResult;
  return { code: r.code, result, sca: result.coverage.find((c) => c.scanner === "sca")!, stderr: r.stderr };
}

function assertMalware(r: Awaited<ReturnType<typeof scan>>): void {
  assert.equal(r.code, 1, r.stderr);
  assert.equal(r.result.verdict, "fail");
  const f = r.result.findings.find((x) => x.package?.name === BAD)!;
  assert.equal(f.severity, "critical");
  assert.equal(f.fix?.type, "remove");
  assert.equal(f.fix.targetVersion, undefined);
  assert.match(f.fix.summary, /exposed.*rotate the credentials/);
}

describe("known malware fails", () => {
  test("as a runtime dependency", async () => assertMalware(await scan(repo(lock(BAD, "1.0.0")))));

  test("as a development dependency, also with the highest threshold", async () => assertMalware(await scan(repo(lock(BAD, "1.0.0", true)), ["--fail-on", "critical"])));

  test("with its record unavailable", async () => {
    recordGone = true;
    try {
      const r = await scan(repo(lock(BAD, "1.0.0")));
      assertMalware(r);
      assert.equal(r.sca.status, "partial");
    } finally {
      recordGone = false;
    }
  });

  test("when only osv-scanner reports it", async () => {
    const bin = tempDir("bf-bin-");
    const root = repo(CLEAN);
    const out = { results: [{ source: { path: join(root, "package-lock.json"), type: "lockfile" }, packages: [{ package: { name: BAD, version: "1.0.0", ecosystem: "npm" }, vulnerabilities: [{ id: MAL, summary: "Malicious code" }], groups: [{ ids: [MAL], aliases: [MAL], max_severity: "" }] }] }] };
    writeFileSync(join(bin, "out.json"), JSON.stringify(out));
    writeFileSync(join(bin, "osv-scanner"), `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "osv-scanner version: 2.3.0"; exit 0; fi\ncat "${join(bin, "out.json")}"\nexit 1\n`);
    chmodSync(join(bin, "osv-scanner"), 0o755);
    const r = await scan(root, ["--external"], { PATH: bin + delimiter + process.env["PATH"] });
    assertMalware(r);
    assert.equal(r.result.findings.find((x) => x.package?.name === BAD)!.source, "osv-scanner");
  });
});

describe("a lockfile that was not read never passes", () => {
  test("vulnerable lockfile committed in vendor/ beside a clean one: fail", async () => {
    const r = await scan(repo({ ...CLEAN, ...under("vendor", OLD) }));
    assert.equal(r.code, 1, r.stderr);
    assert.equal(r.result.verdict, "fail");
    assert.deepEqual(r.result.findings.filter((f) => f.kind === "dependency").map((f) => f.package!.manifest), ["vendor/package-lock.json"]);
  });

  test("the same without git; installed packages are still not looked into", async () => {
    const r = await scan(repo({ ...CLEAN, ...under("vendor", OLD), ...under("node_modules/x", OLD) }, false));
    assert.deepEqual(r.result.findings.filter((f) => f.kind === "dependency").map((f) => f.package!.manifest), ["vendor/package-lock.json"]);
  });

  test("untracked build output and installed packages do not disturb a clean repository", async () => {
    const root = repo({ ...CLEAN, ".gitignore": "node_modules\ndist\nout\n", ...policy({ exclude: ["out/**"] }) });
    put(root, { ...under("node_modules/x", OLD), ...under("dist", OLD), ...under("out", OLD) });
    const r = await scan(root);
    assert.equal(r.code, 0, r.stderr + r.sca.detail);
    assert.equal(r.result.verdict, "pass");
  });

  const exclusion = (ignores: object[] = []): Record<string, string | Buffer> => ({ ...under("legacy", OLD), ...policy({ exclude: ["legacy/**"], ignores }) });
  const ignore = (expires: string, over: object = {}): object => ({ path: "legacy/**", ruleId: "BF-SCA-NOT-READ", reason: "archived, not deployed", owner: "team", expires, ...over });
  const soon = new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10);

  for (const inGit of [true, false]) {
    test(`the only lockfile is excluded (${inGit ? "git" : "no git"}): hold, and it is named`, async () => {
      const r = await scan(repo(exclusion(), inGit));
      assert.equal(r.code, 1, r.stderr);
      assert.equal(r.result.verdict, "hold");
      assert.match(r.stderr, /incomplete coverage: sca partial \(not checked: legacy\/package-lock\.json\)/);
      assert.equal(r.sca.status, "partial");
      assert.match(r.sca.detail!, /legacy\/package-lock\.json \(excluded by policy\)/);
    });
  }

  test("excluded by its own name, beside a clean lockfile: hold", async () => {
    const r = await scan(repo({ ...CLEAN, ...under("app", OLD), ...policy({ exclude: ["app/package-lock.json"] }) }));
    assert.equal(r.result.verdict, "hold");
    assert.match(r.sca.detail!, /app\/package-lock\.json/);
  });

  test("the exclusion passes with a valid ignore and holds with an expired or unrelated one", async () => {
    for (const ok of [ignore(soon), ignore(soon, { ruleId: undefined })]) {
      const r = await scan(repo(exclusion([ok])));
      assert.equal(r.code, 0, r.stderr + r.sca.detail);
      assert.equal(r.result.verdict, "pass");
      assert.match(r.sca.detail!, /accepted by an ignore: legacy\/package-lock\.json/);
    }
    for (const no of [ignore("2026-01-01"), ignore(soon, { path: "other/**" }), ignore(soon, { ruleId: "GHSA-aaaa-aaaa-aaaa" })]) {
      const r = await scan(repo(exclusion([no])));
      assert.equal(r.code, 1, JSON.stringify(no));
      assert.equal(r.result.verdict, "hold");
    }
  });

  test("symlinked, UTF-16 and unsupported lockfiles hold; a link to a lockfile that was read does not", async () => {
    const outside = tempDir();
    put(outside, OLD);
    const linked = repo({ ...CLEAN, "app/index.js": "" }, false);
    symlinkSync(join(outside, "package-lock.json"), join(linked, "app", "package-lock.json"));
    commit(linked);
    const cases: [string, RegExp][] = [
      [linked, /app\/package-lock\.json \(symlinks are not followed\)/],
      [repo({ ...CLEAN, "requirements.txt": Buffer.from("\ufeffflask==0.1\r\n", "utf16le") }), /requirements\.txt \(unreadable, or not UTF-8 text\)/],
      [repo({ ...CLEAN, "app/bun.lockb": Buffer.from([0, 1, 2]) }), /app\/bun\.lockb \(this lockfile format is not supported\)/],
      [repo({ ...CLEAN, "app/pubspec.lock": "packages: {}\n" }), /app\/pubspec\.lock/],
    ];
    for (const [root, why] of cases) {
      const r = await scan(root);
      assert.equal(r.result.verdict, "hold", String(why));
      assert.match(r.sca.detail!, why);
    }
    const inside = repo(CLEAN, false);
    mkdirSync(join(inside, "app"));
    symlinkSync("../package-lock.json", join(inside, "app", "package-lock.json"));
    commit(inside);
    const r = await scan(inside);
    assert.equal(r.result.verdict, "pass", r.sca.detail);
  });

  test("a manifest that is not scanned still holds when it declares dependencies", async () => {
    const declares = JSON.stringify({ name: "svc", version: "1.0.0", license: "MIT", dependencies: { [BAD]: "1.0.0" } });
    const project = '<Project><ItemGroup><PackageReference Include="A" Version="1" /></ItemGroup></Project>';
    const cases: [string, Record<string, string | Buffer>][] = [
      ["svc/package.json", { "svc/package.json": declares, ...policy({ exclude: ["svc/**"] }) }],
      // Committed, so .gitignore does not apply to it.
      ["svc/package.json", { "svc/package.json": declares, ".gitignore": "svc/\n" }],
      ["svc/package.json", { "svc/package.json": declares.replace("{", "{" + " ".repeat(1_100_000)) }],
      ["app.csproj", { "app.csproj": Buffer.from("\ufeff" + project, "utf16le") }],
    ];
    for (const [path, files] of cases) {
      const r = await scan(repo({ ...CLEAN, ...files }));
      assert.equal(r.result.verdict, "hold", path);
      assert.ok(r.sca.detail!.includes(`${path} (`), r.sca.detail);
    }
    const linked = repo({ ...CLEAN, "svc/manifest.txt": declares }, false);
    symlinkSync("manifest.txt", join(linked, "svc", "package.json"));
    commit(linked);
    assert.equal((await scan(linked)).result.verdict, "hold");
    const local = repo({ ...CLEAN, ".gitignore": "svc/\n" });
    put(local, { "svc/package.json": declares });
    assert.equal((await scan(local)).result.verdict, "pass");
  });

  test("a sparse checkout that leaves a lockfile out holds; deleting one does not", async () => {
    const root = repo({ ...CLEAN, ...under("app", OLD), "app/a.js": "" });
    git(root, "sparse-checkout", "set", "--no-cone", "/*", "!/app/");
    const r = await scan(root);
    assert.equal(r.result.verdict, "hold");
    assert.match(r.sca.detail!, /app\/package-lock\.json \(left out by a sparse checkout\)/);
    const deleted = repo({ ...CLEAN, ...under("app", OLD) });
    rmSync(join(deleted, "app"), { recursive: true });
    const d = await scan(deleted);
    assert.equal(d.result.verdict, "pass", d.sca.detail);
  });

  test("truncated, unsupported and missing lockfiles hold; a repository without dependencies passes", async () => {
    const cases: [Record<string, string>, RegExp][] = [
      [{ ...CLEAN, "package-lock.json": CLEAN["package-lock.json"].slice(0, -20) }, /package-lock\.json \(failed to parse/],
      [{ ...CLEAN, "package-lock.json": CLEAN["package-lock.json"].replace('"lockfileVersion":3', '"lockfileVersion":9') }, /version 9 is not supported/],
      [{ "package.json": CLEAN["package.json"] }, /package\.json \(declares 1 dependency/],
    ];
    for (const [files, why] of cases) {
      const r = await scan(repo(files));
      assert.equal(r.code, 1, String(why));
      assert.equal(r.result.verdict, "hold");
      assert.match(r.sca.detail!, why);
    }
    const none = await scan(repo({ "README.md": "hello\n" }));
    assert.equal(none.code, 0, none.stderr);
    assert.equal(none.result.verdict, "pass");
  });
});
