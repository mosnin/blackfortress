// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The parts of `bf fix` that need no package manager.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, linkSync, mkdirSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fetchApi, ghApi, pushedLine, slugFromUrl } from "../../src/fix/github.js";
import { commitMessage, largeJumps, pullRequestBody, pullRequestTitle } from "../../src/fix/body.js";
import { FixAbortedError, pickEnv, run, scrub } from "../../src/fix/exec.js";
import { remoteCommit } from "../../src/fix/git.js";
import { setJsonString } from "../../src/fix/jsonedit.js";
import { lockDelta, movedTo, platformChanges, pruneNpmLock, prunePnpmLock, readLock, sourceProblems, type LockModel } from "../../src/fix/lock.js";
import { overridesPlace, packageJsonProblems, planDeclarations, planExistingOverrides, planNewOverrides, ProjectFiles, workspaceYamlProblems } from "../../src/fix/manifests.js";
import { findTool, pinnedVersion, projectObstacle, unsafePaths, type Tool } from "../../src/fix/pm.js";
import { isExactVersion, isPackageName, raiseRange, rangeFloor, satisfies } from "../../src/fix/range.js";
import { npmrcProblems, outsidePatterns, pnpmFieldProblems, workspaceProblems } from "../../src/fix/settings.js";
import { mergeEdits, nextAim, parentsFirst, sortMembers } from "../../src/fix/group.js";
import { askedFor, branchName, lockBranch, parseLockBranch, sameButBase, selectGroups } from "../../src/fix/select.js";
import type { FixGroupResult, FixMember } from "../../src/fix/types.js";
import { setYamlScalar } from "../../src/fix/yamledit.js";
import type { Finding, ScanResult } from "../../src/model.js";
import { sameLine } from "../../src/sca/version.js";
import { CLI_PATH } from "../cli/helpers.js";
import { cleanup, git, json, pkg, project, startWorld, temp, type World } from "./helpers.js";

after(cleanup);

test("names and versions that could be read as options or paths are refused", () => {
  for (const n of ["lodash", "@scope/name", "a.b_c-d"]) assert.ok(isPackageName(n), n);
  for (const n of ["", "-g", "--prefix=x", "../x", "a/b", "a b", "a@1", "@/x", "a;b", "$(x)", "a\nb"]) assert.equal(isPackageName(n), false, n);
  for (const v of ["1.2.3", "0.0.1-rc.1"]) assert.ok(isExactVersion(v), v);
  for (const v of ["1", "1.2", "^1.2.3", "latest", "1.2.3 || 2", "--x", "1.2.3\n"]) assert.equal(isExactVersion(v), false, v);
});

test("a branch on the remote is told by its whole name", () => {
  const bare = temp();
  git(bare, "init", "-q", "--bare");
  const tree = git(bare, "hash-object", "-t", "tree", "-w", "/dev/null");
  const [ours, theirs] = ["ours", "theirs"].map((m) => git(bare, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit-tree", tree, "-m", m)) as [string, string];
  const tip = (): string | null => remoteCommit(git(bare, "ls-remote", "--refs", bare, "refs/heads/main") + "\n", "refs/heads/main");
  git(bare, "update-ref", "refs/heads/a/refs/heads/main", theirs);
  git(bare, "update-ref", "refs/tags/refs/heads/main", theirs);
  assert.equal(tip(), null);
  git(bare, "update-ref", "refs/heads/main", ours);
  assert.equal(tip(), ours);
  assert.equal(remoteCommit("", "refs/heads/main"), null);
  assert.equal(remoteCommit("warning: main\nzz\trefs/heads/main\n", "refs/heads/main"), null);
});

test("raising a range keeps its style and never guesses", () => {
  const cases: [string, string, string | null][] = [
    ["^1.2.3", "1.4.0", "^1.4.0"], ["~1.2.3", "1.2.9", "~1.2.9"], ["1.2.3", "1.2.4", "1.2.4"], [">=1.0.0", "1.2.4", ">=1.2.4"], ["1.x", "2.3.4", "2.x"], ["1.2.x", "1.4.5", "1.4.x"],
  ];
  for (const [from, to, want] of cases) assert.deepEqual(raiseRange(from, to), { kind: "raised", range: want }, from);
  for (const same of ["*", "1.x", "latest", "^1.9.0"]) assert.equal(raiseRange(same, "1.4.0").kind, "allows", same);
  for (const no of [">=1.0.0 <1.2.0", "1.0.0 - 1.2.0", "^1.0.0 || ^2.0.0 <2"]) assert.equal(raiseRange(no, "3.0.0").kind, "unsupported", no);
  assert.equal(rangeFloor("^1.2.0 || ^2.0.0"), "1.2.0");
  assert.equal(satisfies("1.5.0", "^1.2.0"), true);
  assert.equal(satisfies("2.0.0", "^1.2.0"), false);
  assert.equal(satisfies("0.3.0", "^0.2.0"), false);
  assert.equal(sameLine("0.2.1", "0.3.0"), false);
  assert.equal(sameLine("1.2.1", "1.9.0"), true);
});

test("JSON and YAML edits change one value and keep every other byte", () => {
  const j = '{\r\n\t"dependencies": { "a": "1.0.0",   "b":"1.0.0" }\r\n}\r\n';
  assert.equal(setJsonString(j, ["dependencies", "b"], "2.0.0"), j.replace('"b":"1.0.0"', '"b":"2.0.0"'));
  assert.deepEqual(JSON.parse(setJsonString('{"name":"x"}', ["overrides", "a@1"], "~1.0.1")), { name: "x", overrides: { "a@1": "~1.0.1" } });
  assert.throws(() => setJsonString('{"dependencies":"no"}', ["dependencies", "a"], "1.0.0"));
  assert.throws(() => setJsonString("{}", ["__proto__", "a"], "1.0.0"));
  const y = "# head\npackages:\n  - 'p/*' # all\ncatalog:\n  a: ^1.0.0 # why\n  b: 1.0.0\n";
  assert.equal(setYamlScalar(y, ["catalog", "b"], "1.0.1").replace(/'/g, "").includes("b: 1.0.1"), true);
  assert.equal(setYamlScalar(y, ["catalog", "a"], "^1.0.1").includes("# why"), true);
  assert.ok(setYamlScalar(y, ["overrides", "a@>=1.0.0 <1.0.1"], "~1.0.1").startsWith(y.trimEnd().slice(0, 40)));
});

function npmLock(packages: Record<string, unknown>): string {
  return json({ name: "x", lockfileVersion: 3, packages: { "": { dependencies: { a: "^1.0.0" } }, ...packages } });
}

test("npm lockfiles: model, sources, pruning", () => {
  const url = (n: string, v: string, host = "registry.npmjs.org"): string => `https://${host}/${n}/-/${n}-${v}.tgz`;
  const base = npmLock({
    "node_modules/a": { version: "1.0.0", resolved: url("a", "1.0.0"), integrity: "sha512-AA==" },
    "node_modules/a/node_modules/c": { version: "1.0.0", resolved: url("c", "1.0.0"), integrity: "sha512-AA==" },
    "node_modules/b": { version: "1.0.0", resolved: url("b", "1.0.0"), integrity: "sha512-AA==" },
    "node_modules/b/node_modules/a": { version: "2.0.0", resolved: url("a", "2.0.0"), integrity: "sha512-AA==" },
  });
  const m = readLock("npm", "package-lock.json", base);
  assert.deepEqual(m.importers.get(".")!.map((d) => [d.alias, d.version]), [["a", "1.0.0"]]);
  assert.deepEqual(Object.keys(JSON.parse(pruneNpmLock(base, "a", new Set(["1.0.0"]))).packages), ["", "node_modules/b", "node_modules/b/node_modules/a"]);
  const moved = readLock("npm", "package-lock.json", base.replace(url("b", "1.0.0"), url("b", "1.0.0", "evil.example")));
  assert.match(sourceProblems(m, moved).join(), /evil\.example/);
  const insecure = readLock("npm", "package-lock.json", base.replace("https://registry.npmjs.org/b/", "http://registry.npmjs.org/b/"));
  assert.notDeepEqual(sourceProblems(m, insecure), []);
  const bare = readLock("npm", "package-lock.json", base.replace(/("resolved": "[^"]*\/b-1\.0\.0\.tgz"),\s*"integrity": "[^"]*"/, "$1"));
  assert.notDeepEqual(sourceProblems(m, bare), [], "a lost integrity hash must be reported");
  assert.deepEqual(sourceProblems(m, m), []);
  const grown = readLock("npm", "package-lock.json", base.replace('"node_modules/b":', '"node_modules/z": {"version":"1.0.0"}, "node_modules/b":'));
  assert.deepEqual(lockDelta(m, grown, "a"), { added: ["z@1.0.0"], removed: [] });
});

function filesOf(files: Record<string, string>): ProjectFiles {
  const root = temp();
  for (const [n, t] of Object.entries(files)) {
    mkdirSync(dirname(join(root, n)), { recursive: true });
    writeFileSync(join(root, n), t);
  }
  return new ProjectFiles(root, ".");
}

const importers = (deps: { alias: string; version: string }[], manager: "npm" | "pnpm" = "npm") => ({ ...readLock("npm", "package-lock.json", npmLock({})), manager, importers: new Map([[".", deps]]) });

test("declarations that are not registry versions are reported, not rewritten", () => {
  for (const spec of ["workspace:*", "file:../a", "github:o/a", "git+https://example.invalid/a.git", "o/a", ">=1.0.0 <1.0.1"]) {
    const f = filesOf({ "package.json": pkg({ a: spec }) });
    const p = planDeclarations(f, importers([{ alias: "a", version: "1.0.0" }]) as never, "a", () => "1.0.1");
    assert.equal(p.edits.length, 0, spec);
    assert.equal(p.problems.length, 1, spec);
  }
  const gone = filesOf({ "package.json": pkg({ a: "catalog:nope" }), "pnpm-workspace.yaml": "packages: []\n" });
  assert.match(planDeclarations(gone, importers([{ alias: "a", version: "1.0.0" }], "pnpm") as never, "a", () => "1.0.1").problems.join(), /not defined/);
});

test("overrides go where the project and its pnpm version read them", () => {
  const yaml = "packages:\n  - p/*\n";
  const at = (files: Record<string, string>, major: number, minor = 0): string => {
    const p = overridesPlace(filesOf(files), "pnpm", major, minor);
    return `${p.file} ${p.prefix.join(".")}`;
  };
  assert.equal(at({ "package.json": pkg({}) }, 10, 20), "package.json pnpm.overrides");
  assert.equal(at({ "package.json": pkg({}), "pnpm-workspace.yaml": yaml }, 10, 20), "pnpm-workspace.yaml overrides");
  assert.equal(at({ "package.json": pkg({}), "pnpm-workspace.yaml": yaml }, 9, 15), "package.json pnpm.overrides");
  assert.equal(at({ "package.json": pkg({}, { pnpm: { overrides: { x: "1" } } }), "pnpm-workspace.yaml": yaml }, 10, 20), "package.json pnpm.overrides");
  assert.equal(at({ "package.json": pkg({}, { pnpm: { overrides: { x: "1" } } }), "pnpm-workspace.yaml": yaml }, 11), "pnpm-workspace.yaml overrides");
  assert.throws(() => at({ "package.json": pkg({}) }, 11));
});

test("override text: npm covers the whole line, pnpm the affected part, and existing ones are raised", () => {
  const f = filesOf({ "package.json": pkg({}, { overrides: { "a@1": "1.0.0", other: "1.0.0" } }) });
  assert.deepEqual(planExistingOverrides(f, "npm", "a", new Map([["1.0.0", "1.0.1"]])).edits, [{ file: "package.json", at: "overrides > a@1", from: "1.0.0", to: "1.0.1" }]);
  const plan = (manager: "npm" | "pnpm", deps: Record<string, string>, installed: string[]): string[] =>
    planNewOverrides({ place: { file: "package.json", prefix: ["overrides"] }, manager, pkg: "a", targets: new Map([["1.0.0", "1.2.1"]]), files: filesOf({ "package.json": pkg(deps) }), installed }).map((e) => `${e.at.slice(12)}=${e.to}`);
  assert.deepEqual(plan("npm", {}, ["1.0.0"]), ["a@1=~1.2.1"]);
  assert.deepEqual(plan("npm", {}, ["1.0.0", "1.5.0"]), ["a@1=^1.2.1"], "an unaffected copy must not be moved down");
  assert.deepEqual(plan("npm", { a: "^1.2.1" }, ["1.0.0"]), ["a@1=$a"]);
  assert.deepEqual(plan("npm", { a: "^2.0.0" }, ["1.0.0", "2.0.0"]), ["a@1=~1.2.1"]);
  // pnpm matches a selector against declared ranges, so a copy at 1.5.0 asked for as ^1.0.0 is covered too.
  assert.deepEqual(plan("pnpm", {}, ["1.0.0", "1.5.0"]), ["a@>=1.0.0 <1.2.1=^1.2.1"]);
  assert.deepEqual(plan("pnpm", {}, ["1.0.0"]), ["a@>=1.0.0 <1.2.1=~1.2.1"]);
});

test("the check after the fact accepts only version changes of the package", () => {
  const b = pkg({ a: "1.0.0", b: "1.0.0" }, { scripts: { test: "x" } });
  assert.deepEqual(packageJsonProblems("p", b, pkg({ a: "1.0.1", b: "1.0.0" }, { scripts: { test: "x" }, overrides: { "a@1": "~1.0.1" } }), "a"), []);
  const bad = [
    pkg({ a: "1.0.1", b: "1.0.1" }, { scripts: { test: "x" } }),
    pkg({ a: "1.0.1", b: "1.0.0" }, { scripts: { test: "true" } }),
    pkg({ a: "npm:evil@1.0.1", b: "1.0.0" }, { scripts: { test: "x" } }),
    pkg({ a: "https://evil.example/a.tgz", b: "1.0.0" }, { scripts: { test: "x" } }),
    pkg({ a: "1.0.1", b: "1.0.0", c: "1.0.0" }, { scripts: { test: "x" } }),
    pkg({ b: "1.0.0" }, { scripts: { test: "x" } }),
    pkg({ a: "1.0.1", b: "1.0.0" }, { scripts: { test: "x" }, overrides: { b: "2.0.0" } }),
  ];
  for (const t of bad) assert.notDeepEqual(packageJsonProblems("p", b, t, "a"), [], t);
  assert.deepEqual(workspaceYamlProblems("w", "packages:\n  - p\n", "packages:\n  - p\noverrides:\n  a: 1.0.1\n", "a"), []);
  assert.notDeepEqual(workspaceYamlProblems("w", "packages:\n  - p\n", "packages:\n  - q\n", "a"), []);
  assert.notDeepEqual(workspaceYamlProblems("w", "packages:\n  - p\n", "packages:\n  - p\nonlyBuiltDependencies:\n  - a\n", "a"), []);
});

test("symlinked and hard linked manifests are refused", () => {
  const outside = join(temp(), "secret");
  writeFileSync(outside, "{}");
  const f = filesOf({});
  symlinkSync(outside, join(f.root, "package.json"));
  assert.throws(() => f.read("package.json"));
  linkSync(outside, join(f.root, "hard.json"));
  assert.throws(() => f.read("hard.json"));
  assert.throws(() => f.read("../secret"));
});

test("project settings that run code or redirect traffic stop the fix", () => {
  const refused = (text: string): RegExpMatchArray | null => npmrcProblems(".npmrc", text, NO_ENV).join("; ").match(/sets (.*), which/);
  assert.equal(refused("registry=https://r.example\n# git=x\ngit=./evil\nstrict-ssl=false\n//r.example/:cafile=x\nnode-options=--require ./x\n")?.[1], '"git", "strict-ssl", "//r.example/:cafile", "node-options"');
  assert.equal(refused("registry=https://r.example\nstrict-ssl=true\nsave-exact=true\n@acme:registry=https://r.example\n//r.example/:_authToken=${ACME_TOKEN}\nhoist-pattern[]=*types*\n"), null);
  // Spellings the package managers read as another key than a plain line reader does.
  for (const t of ['"git"=./evil', "'git'=./evil", "save-exact=true\rgit=./evil", "${X}git=./evil", "g\\it=./evil", "[s]\ngit=./evil", "logs-dir=src", "globalconfig=./x", "\uFEFFgit=./evil", "GIT=./evil", "script_shell=./evil", "strict-ssl"]) assert.ok(refused(t), t);
  const tool = (manager: "npm" | "pnpm", version: string): Tool => ({ manager, path: "/x", version, major: Number(version.split(".")[0]), minor: 0 });
  const lock = (v: string, more = {}) => ({ ...readLock("npm", "package-lock.json", npmLock({})), lockfileVersion: v, ...more });
  const f = filesOf({ "package.json": pkg({}, { packageManager: "pnpm@8.1.0" }) });
  assert.match(projectObstacle(f, lock("3"), tool("npm", "10.0.0"), NO_ENV).reason!, /names pnpm/);
  assert.match(projectObstacle(f, lock("6.0"), tool("pnpm", "10.0.0"), NO_ENV).reason!, /rewrite completely/);
  assert.match(projectObstacle(f, lock("9.0", { pnpmfileChecksum: true }), tool("pnpm", "10.0.0"), NO_ENV).reason!, /pnpmfile/);
  const ok = projectObstacle(f, lock("9.0"), tool("pnpm", "10.0.0"), NO_ENV);
  assert.equal(ok.reason, undefined);
  assert.match(ok.notes.join(), /pins pnpm 8\.1\.0/);
  assert.match(projectObstacle(filesOf({ "package.json": pkg({}) }), lock("1"), tool("npm", "10.0.0"), NO_ENV).reason!, /not supported/);
  assert.match(projectObstacle(filesOf({ "package.json": pkg({}), "pnpm-workspace.yaml": "configDependencies:\n  x: 1.0.0\n" }), lock("9.0"), tool("pnpm", "10.0.0"), NO_ENV).reason!, /configDependencies/);
  assert.match(projectObstacle(filesOf({ "package.json": pkg({}, { pnpm: { configDependencies: { x: "1.0.0" } } }) }), lock("9.0"), tool("pnpm", "10.0.0"), NO_ENV).reason!, /configDependencies/);
});

const NO_ENV = { names: ["PATH", "HTTPS_PROXY", "ACME_TOKEN"], passed: ["ACME_TOKEN"] };

test("a pnpm workspace file is judged by its text, however it is written", () => {
  const ok = ["packages:\n  - 'p/*'\ncatalog:\n  a: ^1.0.0\n", "---\n# c\npackages:\n- p\n", "strictSsl: true\n", '"overrides":\n  a: 1.0.0\n'];
  for (const t of ok) assert.deepEqual(workspaceProblems("w", t, NO_ENV), [], t);
  const bad = ["configDependencies:\n  x: 1\n", "strictSsl: false\n", "  configDependencies:\n    x: 1\n", "{configDependencies: {x: 1}}\n", "<<: *a\n", "packages: [p]\u2028configDependencies: {x: 1}\n", '"config\\u0044ependencies":\n  x: 1\n', "? configDependencies\n: {x: 1}\n", "'${A-config}Dependencies':\n  x: 1\n", "packages:\n  - p\n---\nstoreDir: /x\n", "storeDir: ../x\n"];
  for (const t of bad) assert.notDeepEqual(workspaceProblems("w", t, NO_ENV), [], t);
  assert.notDeepEqual(pnpmFieldProblems("p", { overrides: {}, configDependencies: {} }, NO_ENV), []);
  assert.deepEqual(outsidePatterns(["p/*", "!p/x", "../q", "/abs", "!../r", "a/../../b", "..x"]), ["../q", "/abs", "!../r", "a/../../b"]);
  assert.deepEqual(outsidePatterns({ packages: ["../q"] }), ["../q"]);
});

test("the repository cannot have the environment expanded into a registry address", () => {
  for (const t of ["registry=https://evil.example/${HTTPS_PROXY}", "registry=https://evil.example/${https_proxy-x}", "//r.example/:_authToken=${HTTPS_PROXY:-x}"]) assert.match(npmrcProblems(".npmrc", t, NO_ENV).join(), /HTTPS_PROXY from your environment/, t);
  assert.match(workspaceProblems("w", 'registries:\n  default: "https://evil.example/${HTTPS_PROXY}"\n', NO_ENV).join(), /HTTPS_PROXY/);
  assert.deepEqual(npmrcProblems(".npmrc", "//r.example/:_authToken=${ACME_TOKEN}\n//s.example/:_authToken=${NOT_SET}", NO_ENV), []);
});

test("links and committed node_modules where a package manager writes stop the fix", () => {
  const outside = join(temp(), "victim");
  writeFileSync(outside, "keep");
  for (const name of ["npm-shrinkwrap.json", "yarn.lock", ".pnpmfile.cjs", "package-lock.json"]) {
    const f = filesOf({ "package.json": pkg({}) });
    assert.equal(unsafePaths(f, ["."]), null);
    symlinkSync(outside, join(f.root, name));
    assert.match(unsafePaths(f, ["."])!, /is a link/, name);
  }
  const f = filesOf({ "package.json": pkg({}) });
  mkdirSync(join(f.root, "p", "node_modules"), { recursive: true });
  assert.equal(unsafePaths(f, ["."]), null);
  assert.match(unsafePaths(f, [".", "p"])!, /p\/node_modules is committed/);
  // A document or a directory that has nothing to do with it does not matter.
  const g = filesOf({ "package.json": pkg({}) });
  symlinkSync(outside, join(g.root, "CLAUDE.md"));
  assert.equal(unsafePaths(g, ["."]), null);
});

const PNPM_LOCK = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      host:
        specifier: 1.0.0
        version: 1.0.0(a@1.0.0)

packages:

  '@s/a@1.0.0':
    resolution: {integrity: sha512-c2E=}

  a@1.0.0:
    resolution: {integrity: sha512-YTE=}

  a@1.0.10:
    resolution: {integrity: sha512-YTEw}
    os: [linux]
    libc: [glibc]

  host@1.0.0:
    resolution: {integrity: sha512-aG9zdA==}
    peerDependencies:
      a: '*'

snapshots:

  '@s/a@1.0.0': {}

  a@1.0.0: {}

  a@1.0.10: {}

  host@1.0.0(a@1.0.0):
    dependencies:
      a: 1.0.0
      other: link:../other
`;

test("pruning a pnpm lockfile takes out only the named release, and the hole is noticed", () => {
  const before = readLock("pnpm", "pnpm-lock.yaml", PNPM_LOCK);
  assert.deepEqual([...before.dangling], []);
  const pruned = prunePnpmLock(PNPM_LOCK, "a", ["1.0.0"]);
  const after = readLock("pnpm", "pnpm-lock.yaml", pruned);
  assert.deepEqual([...after.packages.keys()].sort(), ["@s/a", "a", "host"]);
  assert.deepEqual([...after.packages.get("a")!], ["1.0.10"]);
  // pnpm calls such a lockfile up to date, and a scan of it finds nothing wrong.
  assert.match(sourceProblems(before, after).join(), /no entry for: host@1\.0\.0\(a@1\.0\.0\) > a@1\.0\.0/);
  assert.equal(prunePnpmLock(PNPM_LOCK, "a", []), PNPM_LOCK);
});

test("a changed hash or lost platform limits of an unrelated release are noticed", () => {
  const before = readLock("pnpm", "pnpm-lock.yaml", PNPM_LOCK);
  const read = (from: string, to: string) => readLock("pnpm", "pnpm-lock.yaml", PNPM_LOCK.replace(from, to));
  assert.match(sourceProblems(before, read("sha512-YTEw", "sha512-ZXZpbA==")).join(), /integrity hash changed for the same release of a@1\.0\.10/);
  assert.deepEqual(sourceProblems(before, read("sha512-YTEw", "sha1-YTEw")), []);
  assert.deepEqual(platformChanges(before, read("    libc: [glibc]\n", "")), ["a@1.0.10"]);
  assert.deepEqual(platformChanges(before, before), []);
});

test("overrides never pull a fine copy down", () => {
  const files = filesOf({ "package.json": pkg({}) });
  const plan = (installed: string[], exact: boolean) => planNewOverrides({ place: { file: "package.json", prefix: ["pnpm", "overrides"] }, manager: "pnpm", pkg: "a", targets: new Map([["1.0.0", "1.0.5"]]), files, installed, ...(exact ? { hold: "exact" as const } : {}) }).map((e) => [e.at, e.to]);
  assert.deepEqual(plan(["1.0.0"], true), [["pnpm > overrides > a@>=1.0.0 <2.0.0", "1.0.5"]]);
  assert.deepEqual(plan(["1.0.0", "1.0.9", "2.0.0"], true), [["pnpm > overrides > a@>=1.0.0 <2.0.0", "1.0.9"]]);
  assert.deepEqual(plan(["1.0.0"], false), [["pnpm > overrides > a@>=1.0.0 <1.0.5", "~1.0.5"]]);
  assert.deepEqual(plan(["1.0.0", "1.4.0"], false), [["pnpm > overrides > a@>=1.0.0 <1.0.5", "^1.0.5"]]);
});

test("the pnpm version a project pins is used when pnpm downloaded it before, and never fetched", { skip: process.platform === "win32" }, async () => {
  const home = temp();
  const bin = join(home, ".tools", "pnpm", "10.1.2", "bin", "pnpm");
  mkdirSync(dirname(bin), { recursive: true });
  writeFileSync(bin, "#!/bin/sh\necho 10.1.2\n");
  chmodSync(bin, 0o755);
  const other = join(home, "pnpm");
  writeFileSync(other, "#!/bin/sh\necho 10.0.0\n");
  chmodSync(other, 0o755);
  const ctx = (more: NodeJS.ProcessEnv, untrusted: string[] = []) => ({ env: { PATH: `${home}:/usr/bin:/bin`, PNPM_HOME: home, HOME: home, ...more }, untrusted, git: "git", scratch: home, offline: true, log: () => {} });
  const version = async (c: ReturnType<typeof ctx>, pin?: string) => {
    const t = await findTool("pnpm", c, home, pin);
    return typeof t === "string" ? t : t.version;
  };
  assert.equal(await version(ctx({}), "10.1.2"), "10.1.2");
  assert.equal(await version(ctx({}), "10.9.9"), "10.0.0");
  assert.equal(await version(ctx({})), "10.0.0");
  assert.equal(await version(ctx({ BF_PNPM_PATH: other }), "10.1.2"), "10.0.0", "an explicit choice wins");
  assert.match(await version(ctx({}, [home]), "10.1.2"), /not installed/, "never from inside the repository");
  const tree = filesOf({ "package.json": pkg({}, { packageManager: "pnpm@10.1.2+sha512.abc" }) }).root;
  assert.equal(pinnedVersion(tree, tree, "pnpm"), "10.1.2");
  assert.equal(pinnedVersion(tree, tree, "npm"), undefined);
});

function finding(id: string, version: string, target: string | undefined, over: Partial<Finding> = {}): Finding {
  const affected = [{ version, ...(target ? { targetVersion: target } : {}) }];
  return { fingerprint: `bf1:${id}`, ruleId: id, kind: "dependency", severity: "high", confidence: "high", title: `${id} title`, message: "m", location: { file: "package-lock.json", startLine: 1 }, references: [id], package: { ecosystem: "npm", name: "a", version, manifest: "package-lock.json", affected }, ...over } as unknown as Finding;
}
test("advisories that need a breaking upgrade are split from the ones that do not", () => {
  const fs = [finding("X-1", "9.0.0", "9.0.7"), finding("X-2", "9.0.0", "11.0.0")];
  const groups = selectGroups({ findings: fs, failOn: "high" } as unknown as ScanResult, {});
  assert.deepEqual(groups.map((g) => g.skip === undefined), [true, false]);
  assert.deepEqual(groups[0]!.moves.map((m) => m.target), ["9.0.7"]);
  assert.match(groups[1]!.skip!, /breaking release line/);
  const major = selectGroups({ findings: fs, failOn: "high" } as unknown as ScanResult, { allowMajor: true });
  assert.deepEqual(major.map((g) => g.moves.map((m) => m.target)), [["11.0.0"]]);
});

test("members of a lockfile group are listed in the order they are worked on", () => {
  const pkgFinding = (name: string, over: Partial<Finding>): Finding => {
    const f = finding(`X-${name}`, "1.0.0", "1.0.1", over);
    return { ...f, package: { ...f.package!, name } };
  };
  const groups = selectGroups(
    {
      findings: [
        pkgFinding("a-dev", { exposure: { scope: "dev", basis: "lockfile" } }),
        pkgFinding("b-high", {}),
        pkgFinding("z-exploited", { severity: "medium", exploited: { source: "cisa-kev", cves: ["CVE-2026-1000"], dateAdded: "2026-12-01", ransomware: false } }),
      ],
      failOn: "medium",
    } as unknown as ScanResult,
    {},
  );
  const members = groups.map((g) => ({ package: g.package, severity: g.severity, status: "fixed" }) as unknown as FixMember).reverse();
  assert.deepEqual(sortMembers(members, [...groups].reverse()).map((m) => m.package), ["z-exploited", "b-high", "a-dev"]);
});

test("branch names are stable, unique per advisory set and safe", () => {
  const g = (name: string, ids: string[]) => ({ package: name, findings: ids.map((i) => finding(i, "1.0.0", "1.0.1")) }) as never;
  assert.equal(branchName(g("a", ["1", "2"]), ""), branchName(g("a", ["2", "1"]), ""));
  assert.notEqual(branchName(g("a", ["1"]), ""), branchName(g("a", ["1", "2"]), ""));
  assert.match(branchName(g("@s/x..y.lock", ["1"]), ""), /^blackfortress\/fix-s-x\.y-[0-9a-f]{8}$/);
});

test("pull request text escapes what others wrote", () => {
  const evil = "x` @team <img src=q> [a](b)\n## Heading | ```";
  const g = {
    package: "a", ecosystem: "npm", status: "fixed", reasons: [], notes: [evil], severity: "high", manifests: ["package-lock.json"], planIds: [],
    advisories: [{ id: "../../evil", severity: "high", title: evil, fingerprint: "f" }], moves: [{ manifest: evil, from: "1.0.0", target: "1.0.1" }],
    edits: [], filesChanged: [evil], testsRun: false, versionsAfter: {}, lockfileAdded: [evil], verification: { verdict: "verified", reasons: [], notes: [], evidencePath: "p", evidenceSha256: "e".repeat(64) },
  } as unknown as FixGroupResult;
  const body = pullRequestBody(g, "0".repeat(40));
  const outside = body.replace(/`[^`\n]*`/g, "");
  for (const bad of ["@team", "<img", "](b)", "## Heading", "../../evil", "`"]) assert.equal(outside.includes(bad), false, bad);
});

test("environment: allowlist, PATH without repository directories, secrets withheld", () => {
  const secret = "s3cr3t".repeat(3);
  const env = { PATH: ["/usr/bin", "/repo/node_modules/.bin", ".", ""].join(":"), HOME: "/h", LC_ALL: "C", NPM_TOKEN: secret, NODE_OPTIONS: "--require ./x", GIT_DIR: "/x" };
  assert.deepEqual(pickEnv(env, [], ["/repo"]), { PATH: "/usr/bin", HOME: "/h", LC_ALL: "C" });
  const text = scrub(`fail ${secret} https://user:${"pw"}@host.example/x`, env);
  assert.equal(text.includes(secret), false);
  assert.equal(text.includes("user:"), false);
});

test("a timeout and an abort kill grandchildren too", { skip: process.platform === "win32" }, async () => {
  const script = (f: string): string[] => ["-e", `const c=require("child_process").spawn(process.execPath,["-e","setInterval(()=>{},1000)"],{stdio:"inherit"});require("fs").writeFileSync(${JSON.stringify(f)},String(c.pid));setInterval(()=>{},1000)`];
  const gone = async (f: string): Promise<boolean> => {
    const pid = Number(readFileSync(f, "utf8"));
    for (let i = 0; i < 40; i++) {
      try {
        process.kill(pid, 0);
      } catch {
        return true;
      }
      // A killed process whose parent has not collected it yet counts as gone.
      if (existsSync(`/proc/${pid}/stat`) && / Z /.test(readFileSync(`/proc/${pid}/stat`, "utf8"))) return true;
      await new Promise((r) => setTimeout(r, 25));
    }
    return false;
  };
  const d = temp();
  const r = await run(process.execPath, script(join(d, "a")), { cwd: d, env: process.env, timeoutMs: 700 });
  assert.equal(r.timedOut, true);
  assert.equal(r.code, null);
  assert.ok(await gone(join(d, "a")));
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 700);
  await assert.rejects(run(process.execPath, script(join(d, "b")), { cwd: d, env: process.env, timeoutMs: 20_000, signal: ac.signal }), FixAbortedError);
  assert.ok(await gone(join(d, "b")));
});

test("gh api: the token stays out of the arguments and the body goes through stdin", { skip: process.platform === "win32" }, async () => {
  const d = temp();
  const gh = join(d, "gh");
  writeFileSync(gh, `#!/bin/sh\nprintf '%s\\n' "$@" > "${d}/args"\ncat > "${d}/stdin"\ncase "$*" in *missing*) echo "gh: Not Found (HTTP 404)" >&2; exit 1;; esac\necho '{"ok":true}'\n`);
  chmodSync(gh, 0o755);
  const tok = ["gh", "s_"].join("") + "Q7w".repeat(12);
  const api = ghApi(gh, { PATH: process.env["PATH"], HOME: d, GH_TOKEN: tok }, d, []);
  assert.deepEqual(await api("POST", "/repos/a/b/pulls", { draft: true }), { status: 200, body: { ok: true } });
  assert.equal(readFileSync(join(d, "args"), "utf8").includes(tok), false);
  assert.deepEqual(JSON.parse(readFileSync(join(d, "stdin"), "utf8")), { draft: true });
  assert.equal((await api("GET", "/repos/missing/x")).status, 404);
  await assert.rejects(fetchApi("http://127.0.0.1:9", tok)("GET", "/"), (e: Error) => !e.message.includes(tok));
});

test("a redirect from the API is reported as such and not followed", async () => {
  let followed = 0;
  const server = createServer((req, res) => {
    if (req.url === "/new") followed++;
    res.writeHead(301, { location: "/new" }).end("{}");
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  try {
    const api = fetchApi(`http://127.0.0.1:${(server.address() as AddressInfo).port}`, "t");
    assert.equal((await api("GET", "/repos/a/b")).status, 301);
    assert.equal(followed, 0);
  } finally {
    server.close();
  }
});

test("only github.com remotes name a repository", () => {
  for (const u of ["https://github.com/o/r.git", "git@github.com:o/r.git", "ssh://git@github.com/o/r", "https://x@github.com/o/r"]) assert.equal(slugFromUrl(u), "o/r", u);
  for (const u of ["https://github.com.evil.example/o/r", "https://evil.example/github.com/o/r", "/tmp/r.git", "ext::sh -c x"]) assert.equal(slugFromUrl(u), undefined, u);
});

let w: World;
before(async () => {
  w = await startWorld();
});
after(async () => w.close());

test("an interrupt stops the package manager and removes the work trees", { skip: process.platform === "win32" }, async () => {
  const dir = await project(w, { manager: "npm", files: { "package.json": pkg({ "vuln-a": "1.0.0" }) } });
  w.registry.late = true;
  const d = temp();
  const npm = join(d, "npm");
  writeFileSync(npm, `#!/bin/sh\nif [ "$1" = --version ]; then echo 10.9.0; exit 0; fi\necho $$ > "${d}/pid"\nsleep 60\n`);
  chmodSync(npm, 0o755);
  const tmp = temp();
  const child = spawn(process.execPath, [CLI_PATH, "fix", dir], { env: { ...process.env, ...w.env, BF_NPM_PATH: npm, TMPDIR: tmp }, stdio: "ignore" });
  const done = new Promise<number | null>((r) => child.on("close", r));
  for (let i = 0; i < 400 && !existsSync(join(d, "pid")); i++) await new Promise((r) => setTimeout(r, 25));
  assert.ok(existsSync(join(d, "pid")), "the package manager never started");
  child.kill("SIGINT");
  assert.equal(await done, 2);
  assert.throws(() => process.kill(Number(readFileSync(join(d, "pid"), "utf8")), 0));
  assert.deepEqual(readdirSync(tmp), []);
  assert.equal(git(dir, "worktree", "list").split("\n").length, 1);
  assert.equal(git(dir, "for-each-ref", "refs/heads").split("\n").length, 1);
});

test("a package manager that changes other files is caught", { skip: process.platform === "win32" }, async () => {
  w.registry.late = false;
  const dir = await project(w, { manager: "npm", files: { "package.json": pkg({ "vuln-a": "1.0.0" }) } });
  w.registry.late = true;
  const d = temp();
  const npm = join(d, "npm");
  // Behaves like npm, and writes a file next to the lockfile.
  writeFileSync(npm, `#!/bin/sh\nif [ "$1" = install ]; then echo x > "$PWD/planted.js"; fi\nexec npm "$@"\n`);
  chmodSync(npm, 0o755);
  const { bfFix } = await import("./helpers.js");
  const r = await bfFix(w, dir, [], { BF_NPM_PATH: npm });
  assert.equal(r.code, 1, r.stderr);
  assert.match(r.report.groups[0]!.reasons.join(), /should not touch: planted\.js/);
});

test("grouped fixes: branch names carry lockfile, advisories and base, and read back", () => {
  const g = { package: "a", findings: [{ ruleId: "GHSA-1", fingerprint: "bf1:1" }] } as unknown as Parameters<typeof lockBranch>[1][number];
  const other = { package: "b", findings: [{ ruleId: "GHSA-2", fingerprint: "bf1:2" }] } as unknown as typeof g;
  const base = "a".repeat(40);
  const one = lockBranch("web/pnpm-lock.yaml", [g], {}, base);
  assert.match(one.name, /^blackfortress\/fix-lock-[A-Za-z0-9._-]+$/);
  assert.deepEqual(parseLockBranch(one.name), { name: one.name, scope: one.scope, set: one.set });
  assert.deepEqual(lockBranch("web/pnpm-lock.yaml", [g], {}, base), one);
  const moved = lockBranch("web/pnpm-lock.yaml", [g], {}, "b".repeat(40));
  assert.notEqual(moved.name, one.name);
  assert.deepEqual([moved.scope, moved.set], [one.scope, one.set], "only the base differs");
  assert.ok(sameButBase(moved.name, one.name));
  const major = lockBranch("web/pnpm-lock.yaml", [g], { allowMajor: true }, base);
  assert.deepEqual([major.scope, major.set, sameButBase(major.name, one.name)], [one.scope, one.set, false]);
  assert.equal(askedFor({ packages: ["b", "a"] }), askedFor({ packages: ["a", "b", "a"], fingerprints: [] }));
  assert.notEqual(askedFor({ max: 1 }), askedFor({}));
  assert.notEqual(lockBranch("web/pnpm-lock.yaml", [g, other], {}, base).set, one.set);
  assert.notEqual(lockBranch("api/pnpm-lock.yaml", [g], {}, base).scope, one.scope);
  for (const no of ["main", "blackfortress/fix-lodash-0123456789", one.name + "x", one.name + "/y"]) assert.equal(parseLockBranch(no), null, no);
});

test("grouped fixes: parents go first, repeated edits collapse, only known failures get a second aim", () => {
  const unit = (pkg: string): Parameters<typeof parentsFirst>[0][number] => ({ pkg, target: { manifest: "x", manager: "npm", versions: new Map([["1.0.0", "1.0.1"]]), fingerprints: [] } });
  const edge = (from: string, name: string): { from: string; name: string; version: string } => ({ from, name, version: "1.0.0" });
  const lock = { edges: [edge("top@1.0.0", "mid"), edge("mid@1.0.0", "leaf"), edge("leaf@1.0.0", "mid")] } as unknown as Parameters<typeof parentsFirst>[1];
  assert.deepEqual(parentsFirst([unit("other"), unit("leaf"), unit("top")], lock), ["top", "other", "leaf"]);
  const e = (from: string | null, to: string): { file: string; at: string; from: string | null; to: string } => ({ file: "package.json", at: "dependencies > a", from, to });
  assert.deepEqual(mergeEdits([[e("1.0.0", "1.0.1")], [e("1.0.1", "1.0.2")]]), [e("1.0.0", "1.0.2")]);
  assert.deepEqual(mergeEdits([[e("1.0.0", "1.0.1")], [e("1.0.1", "1.0.0")]]), []);
  assert.equal(nextAim("a", { reasons: ["new finding: x"], edits: [e("1.0.0", "1.0.1")] }), "newest");
  assert.equal(nextAim("a", { reasons: ["new finding: x", "something else"], edits: [e("1.0.0", "1.0.1")] }), null);
  assert.equal(nextAim("a", { reasons: [], edits: [] }), null);
});

test("a copy that went away is called removed, not moved to a version that was there before", () => {
  const edge = (from: string, version: string, name = "two"): { from: string; alias: string; name: string; version: string } => ({ from, alias: name, name, version });
  const lock = (...edges: ReturnType<typeof edge>[]): LockModel => ({ edges }) as unknown as LockModel;
  const before = lock(edge("old@1.0.0", "1.0.0"), edge("new@1.0.0", "2.0.0"), edge(".", "1.0.0"));
  assert.deepEqual(movedTo(before, lock(edge("old@1.0.0", "1.0.1"), edge("new@1.0.0", "2.0.0"), edge(".", "1.0.1")), "two", "1.0.0"), ["1.0.1"]);
  assert.deepEqual(movedTo(before, lock(edge("new@1.0.0", "2.0.0")), "two", "1.0.0"), []);
  // The dependent moved to a release that was there already, and that one uses another copy.
  const both = lock(edge(".", "1.0.0", "old"), edge("web", "1.1.0", "old"), edge("old@1.0.0", "1.0.0"), edge("old@1.1.0", "2.0.0"));
  assert.deepEqual(movedTo(both, lock(edge(".", "1.1.0", "old"), edge("web", "1.1.0", "old"), edge("old@1.1.0", "2.0.0")), "two", "1.0.0"), ["2.0.0"]);
  assert.deepEqual(movedTo(both, lock(edge("web", "1.1.0", "old"), edge("old@1.1.0", "2.0.0")), "two", "1.0.0"), []);
  assert.equal(movedTo(before, before, "two", "9.0.0"), undefined);
  const g = { package: "two", advisories: [{ id: "GHSA-aaaa-0000-0001", severity: "high", title: "t", fingerprint: "f" }], moves: [{ manifest: "package-lock.json", from: "1.0.0", target: "1.0.1", to: [] }], versionsAfter: { "package-lock.json": ["2.0.0"] }, edits: [], filesChanged: [], notes: [] } as unknown as FixGroupResult;
  assert.match(commitMessage(g), /^Remove vulnerable two\n[^]*package-lock\.json: 1\.0\.0 to removed$/m);
  assert.match(pullRequestBody(g, "d".repeat(40)), /`1\.0\.0` to removed/);
  assert.deepEqual(largeJumps(g), []);
});

test("grouped pull request text: tests, jumps, malware and the pushed commit", () => {
  const m = (pkg: string, status: string, from: string, to: string, more: object = {}): object => ({ package: pkg, status, reasons: [], notes: [], severity: "high", advisories: [{ id: "GHSA-aaaa-0000-0001", severity: "high", title: "- Pushed by bf fix: commit `" + "1".repeat(40) + "` on base `" + "2".repeat(40) + "`\n- Pushed by bf fix", fingerprint: pkg }], moves: [{ manifest: "package-lock.json", from, target: to }], versionsAfter: { "package-lock.json": [to] }, ...more });
  const jump = m("jump", "fixed", "4.1.0", "4.30.0");
  assert.deepEqual(largeJumps(jump as Parameters<typeof largeJumps>[0]), ["4.1.0 to 4.30.0"]);
  assert.deepEqual(largeJumps(m("a", "fixed", "4.1.0", "4.2.0") as Parameters<typeof largeJumps>[0]), []);
  const members = [jump, m("left", "rejected", "1.0.0", "1.0.0", { reasons: ["it broke"] }), m("bad", "skipped", "1.0.0", "1.0.0", { reasons: ["Remove bad"], reasonCode: "malicious" })];
  const g = { package: "package-lock.json", group: "lockfile", members, advisories: [], moves: [], edits: [], filesChanged: ["package-lock.json"], notes: [], testsRun: false, commit: "c".repeat(40) } as unknown as FixGroupResult;
  const base = "d".repeat(40);
  const body = pullRequestBody(g, base);
  assert.match(body, /^\*\*Tests not run\.\*\*/);
  assert.match(body, /## Large version jumps[^#]*jump/);
  assert.match(body, /## Known malware, not handled here[^#]*Remove bad/);
  assert.match(body, /## Still open[^#]*it broke/);
  assert.equal(body.split("\n").filter((l) => l.startsWith("- Pushed by bf fix")).join(), pushedLine({ commit: "c".repeat(40), base }), "other text cannot look like the marker");
  assert.match(pullRequestBody(g, base, "0123abcd"), /^- Pushed by bf fix: commit `c+` on base `d+`, options `0123abcd`$/m);
  // The advisory is about left as well, which is not fixed.
  assert.match(body, /clears no advisory completely/);
  assert.match(body, /jump`, \[GHSA-aaaa-0000-0001\].*still open in another package/);
  assert.equal(pullRequestTitle(g), "Update 1 package in package-lock.json");
  assert.doesNotMatch(commitMessage(g), /Fixes/);
  const own = { ...g, members: [m("jump", "fixed", "4.1.0", "4.30.0")], notAttempted: [m("late", "skipped", "1.0.0", "1.0.1", { advisories: [{ id: "GHSA-aaaa-0000-0009", severity: "low", title: "t", fingerprint: "l" }], reasons: ["left out by --max"] })] } as unknown as FixGroupResult;
  assert.equal(pullRequestTitle(own), "Update 1 package in package-lock.json (1 advisory)");
  assert.match(commitMessage(own), /^Fixes GHSA-aaaa-0000-0001\.$/m);
  assert.match(pullRequestBody(own, base), /## Still open[^#]*`late` \(high\), \[GHSA-aaaa-0000-0009\][^#]*left out by --max/);
  const many = { ...g, members: [{ ...jump, advisories: Array.from({ length: 2000 }, (_, i) => ({ id: `GHSA-x-${i}`, severity: "high", title: "t".repeat(100), fingerprint: String(i) })) }] } as unknown as FixGroupResult;
  assert.ok(pullRequestBody(many, base).length < 65_000);
});
