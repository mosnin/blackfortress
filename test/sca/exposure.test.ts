// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { AffectedVersion, Finding } from "../../src/model.js";
import { lockfileExposure, markExposure } from "../../src/sca/exposure.js";
import { FIXTURES, memFile } from "./helpers.js";

type Entry = Record<string, unknown>;
/** Written by npm 10 for a project with a workspace member, a linked dev directory, an alias and an optional dependency. */
const SCOPES = readFileSync(join(FIXTURES, "npm-scopes", "package-lock.json.fixture"), "utf8");

const npm = (packages: Record<string, Entry>, lockfileVersion = 3): string => JSON.stringify({ lockfileVersion, packages });
const scopes = (kind: "npm" | "pnpm", text: string): Record<string, string> => Object.fromEntries([...lockfileExposure(kind, text)!].map(([id, e]) => [id, e.scope]));

test("npm: the scope matches the dev flag npm wrote on every entry", () => {
  const got = lockfileExposure("npm", SCOPES)!;
  const packages = (JSON.parse(SCOPES) as { packages: Record<string, Entry> }).packages;
  let dev = 0;
  let runtime = 0;
  for (const [key, e] of Object.entries(packages)) {
    if (!key.includes("node_modules/") || e["link"] === true) continue;
    const name = (e["name"] as string | undefined) ?? key.slice(key.lastIndexOf("node_modules/") + 13);
    const want = e["dev"] === true ? "dev" : "runtime";
    assert.equal(got.get(`${name}@${String(e["version"])}`)?.scope, want, key);
    if (want === "dev") dev++;
    else runtime++;
  }
  assert.deepEqual({ dev, runtime }, { dev: 24, runtime: 10 });
  assert.deepEqual(got.get("wrappy@1.0.2")!.path, ["inflight", "wrappy"]);
  assert.deepEqual(got.get("ms@2.1.2"), { scope: "runtime", basis: "lockfile", path: ["debug", "ms"] });
  assert.equal(got.get("ms@2.0.0")!.scope, "dev", "the alias ms-old");
});

test("npm: what npm does not mark as dev is never called dev, whatever the workspace globs look like", () => {
  // Written by npm 10 for `workspaces: ["packages/{app,lib}"]`, where the root has the member app in devDependencies.
  const text = readFileSync(join(FIXTURES, "npm-scopes", "brace-workspaces.json.fixture"), "utf8");
  const got = lockfileExposure("npm", text)!;
  for (const id of ["lodash@4.17.4", "minimist@0.0.8"]) assert.notEqual(got.get(id)?.scope, "dev", id);
  assert.equal(got.get("lodash@4.17.4")!.scope, "unknown");
  // One copy that npm does not mark is enough.
  const copies = { "": { devDependencies: { d: "1", e: "1" } }, "node_modules/d": { version: "1.0.0", dev: true }, "node_modules/e": { version: "1.0.0", dev: true }, "node_modules/e/node_modules/d": { version: "1.0.0" } };
  assert.deepEqual(scopes("npm", npm(copies)), { "d@1.0.0": "unknown", "e@1.0.0": "dev" });
});

test("npm: a dependency the lockfile does not list turns dev claims into unknown", () => {
  const base = {
    "": { dependencies: { a: "1" }, devDependencies: { d: "1" } },
    "node_modules/a": { version: "1.0.0", dependencies: { gone: "1" } },
    "node_modules/d": { version: "1.0.0", dev: true },
    "node_modules/stray": { version: "1.0.0" },
  };
  assert.deepEqual(scopes("npm", npm(base)), { "a@1.0.0": "runtime", "d@1.0.0": "unknown", "stray@1.0.0": "unknown" });
  const whole = { ...base, "node_modules/a": { version: "1.0.0", optionalDependencies: { gone: "1" }, peerDependencies: { too: "1" } } };
  assert.deepEqual(scopes("npm", npm(whole)), { "a@1.0.0": "runtime", "d@1.0.0": "dev", "stray@1.0.0": "unknown" }, "optional and peer dependencies may be absent");
});

test("npm: a key nested deeper than is read gives no answer, and takes no time", () => {
  const before = process.cpuUsage().user;
  for (const n of [65, 200_000]) assert.equal(lockfileExposure("npm", npm({ "": {}, [Array.from({ length: n }, () => "node_modules/a").join("/")]: { version: "1.0.0", dependencies: { x: "1" } } })), null);
  assert.ok(process.cpuUsage().user - before < 4_000_000);
});

test("npm: a package used both ways is runtime, and other formats give no answer", () => {
  const p = { "": { dependencies: { a: "1" }, devDependencies: { d: "1" } }, "node_modules/a": { version: "1.0.0", peerDependencies: { x: "1" } }, "node_modules/d": { version: "1.0.0", dependencies: { x: "1" } }, "node_modules/x": { version: "1.0.0" } };
  assert.equal(scopes("npm", npm(p, 2))["x@1.0.0"], "runtime");
  assert.equal(lockfileExposure("npm", npm(p, 1)), null);
  assert.equal(lockfileExposure("npm", npm(p, 4)), null);
  assert.equal(lockfileExposure("pnpm", "lockfileVersion: '6.0'\npackages: {}\n"), null);
});

const PNPM = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      a:
        specifier: ^1.0.0
        version: 1.0.0(peer@2.0.0)
      peer:
        specifier: ^2.0.0
        version: 2.0.0
    devDependencies:
      d:
        specifier: ^1.0.0
        version: 1.0.0
      alias:
        specifier: npm:real@^3.0.0
        version: real@3.0.0
      lib:
        specifier: workspace:*
        version: link:packages/lib

  packages/lib:
    dependencies:
      shared:
        specifier: ^1.0.0
        version: 1.0.0

packages:

  a@1.0.0:
    resolution: {integrity: sha512-a}

  d@1.0.0:
    resolution: {integrity: sha512-d}

  deep@1.0.0:
    resolution: {integrity: sha512-e}

  peer@2.0.0:
    resolution: {integrity: sha512-p}

  real@3.0.0:
    resolution: {integrity: sha512-r}

  shared@1.0.0:
    resolution: {integrity: sha512-s}

snapshots:

  a@1.0.0(peer@2.0.0):
    dependencies:
      peer: 2.0.0

  d@1.0.0:
    dependencies:
      deep: 1.0.0
      shared: 1.0.0

  deep@1.0.0: {}

  peer@2.0.0: {}

  real@3.0.0: {}

  shared@1.0.0: {}
`;

test("pnpm 9: aliases, peer suffixes and workspace members", () => {
  assert.deepEqual(scopes("pnpm", PNPM), { "a@1.0.0": "runtime", "d@1.0.0": "dev", "deep@1.0.0": "dev", "peer@2.0.0": "runtime", "real@3.0.0": "dev", "shared@1.0.0": "runtime" });
  assert.deepEqual(lockfileExposure("pnpm", PNPM)!.get("deep@1.0.0")!.path, ["d", "deep"]);
});

test("pnpm 9: a dangling edge gives unknown, and so does a package pnpm itself needs", () => {
  const dangling = PNPM.replace("      peer: 2.0.0\n\n  d@", "      peer: 2.0.0\n      gone: 1.0.0\n\n  d@");
  assert.notEqual(dangling, PNPM);
  const got = scopes("pnpm", dangling);
  assert.equal(got["a@1.0.0"], "runtime");
  assert.equal(got["d@1.0.0"], "unknown");
  assert.equal(got["deep@1.0.0"], "unknown");
  const env = `---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n\npackages:\n\n  deep@1.0.0:\n    resolution: {integrity: sha512-e}\n\nsnapshots:\n\n  deep@1.0.0: {}\n---\n${PNPM}`;
  assert.equal(scopes("pnpm", env)["deep@1.0.0"], "unknown");
  assert.equal(scopes("pnpm", env)["d@1.0.0"], "dev");
});

test("a finding on several versions takes the most exposed one, and gaps in the lockfile give unknown", () => {
  const lock = npm({ "": { dependencies: { a: "1" }, devDependencies: { d: "1", x: "2" } }, "node_modules/a": { version: "1.0.0", dependencies: { x: "1" } }, "node_modules/a/node_modules/x": { version: "1.0.0" }, "node_modules/d": { version: "1.0.0", dev: true }, "node_modules/x": { version: "2.0.0", dev: true } });
  const f = (name: string, versions: string[], manifest = "package-lock.json"): Finding => ({
    fingerprint: name, kind: "dependency", ruleId: "GHSA-a", title: "", description: "", severity: "high", confidence: 1, source: "bf-sca",
    package: { ecosystem: "npm", name, version: versions[0]!, manifest, affected: versions.map((version): AffectedVersion => ({ version })) },
  });
  const files = [memFile("package-lock.json", lock), memFile("yarn.lock", "")];
  const scope = (x: Finding, fs = files): string | undefined => markExposure([x], fs)[0]!.exposure?.scope;
  assert.equal(scope(f("x", ["1.0.0", "2.0.0"])), "runtime");
  assert.equal(scope(f("x", ["2.0.0"])), "dev");
  assert.equal(scope(f("x", ["2.0.0", "9.9.9"])), "unknown", "a version the lockfile does not have");
  assert.equal(scope(f("x", ["2.0.0"], "yarn.lock")), undefined);
  assert.equal(scope(f("x", ["2.0.0"], "gone/package-lock.json")), undefined);
  // An entry without a readable version is a gap for the parser.
  const holed = memFile("package-lock.json", lock.replace('"node_modules/d":{"version":"1.0.0","dev":true}', '"node_modules/d":{}'));
  assert.equal(scope(f("x", ["2.0.0"]), [holed]), "unknown");
  assert.equal(scope(f("x", ["2.0.0"]), [memFile("package-lock.json", "{")]), undefined);
});
