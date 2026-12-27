// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Whatever the sca scanner did not check has to show: partial coverage that
// names the file. And ordinary, complete projects must not be held for it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ScanContext, ScannerCoverage, UnreadFile } from "../../src/model.js";
import { DEFAULT_POLICY, type IgnoreRule } from "../../src/policy.js";
import { sha256 } from "../../src/hash.js";
import { createScaScanner, parseLockfiles } from "../../src/sca/index.js";
import { memFile } from "./helpers.js";
import { startStub } from "./osv-stub.js";

const entry = (v = "1.0.0"): object => ({ version: v, resolved: `https://registry.npmjs.org/a/-/a-${v}.tgz` });
const npm = (over: object = {}): string => JSON.stringify({ name: "t", lockfileVersion: 3, packages: { "": { dependencies: { a: "^1" } }, "node_modules/a": entry() }, ...over });
const PNPM = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: ^1\n        version: 1.0.0\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n\nsnapshots:\n\n  a@1.0.0: {}\n";
const YARN = '# yarn lockfile v1\n\n\na@^1:\n  version "1.0.0"\n  dependencies:\n    b "^1"\n\nb@^1:\n  version "1.0.0"\n';
const BERRY = '__metadata:\n  version: 8\n\n"a@npm:^1":\n  version: 1.0.0\n  resolution: "a@npm:1.0.0"\n\n"t@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "t@workspace:."\n  dependencies:\n    a: "npm:^1"\n';
const BUN = '{\n  "lockfileVersion": 1,\n  "workspaces": {\n    "": {\n      "dependencies": { "a": "^1" },\n    },\n  },\n  "packages": {\n    "a": ["a@1.0.0", "", {}, "sha512-x"],\n  }\n}\n';
const POETRY = '[[package]]\nname = "a"\nversion = "1.0.0"\n\n[metadata]\nlock-version = "2.1"\n';
const UV = 'version = 1\n\n[[package]]\nname = "a"\nversion = "1.0.0"\nsource = { registry = "https://pypi.org/simple" }\n\n[[package]]\nname = "t"\nversion = "0.1.0"\nsource = { editable = "." }\ndependencies = [\n    { name = "a" },\n]\n';
const CARGO = 'version = 4\n\n[[package]]\nname = "a"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n[[package]]\nname = "t"\nversion = "0.1.0"\ndependencies = [\n "a",\n]\n';
const GEM = "GEM\n  remote: https://rubygems.org/\n  specs:\n    a (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  a\n";
const GOMOD = "module example.com/t\n\ngo 1.22\n\nrequire (\n\texample.com/a v1.0.0\n)\n";
const PIPFILE = JSON.stringify({ _meta: { "pipfile-spec": 6 }, default: { a: { version: "==1.0.0" } }, develop: {} });
const COMPOSER = JSON.stringify({ packages: [{ name: "v/a", version: "1.0.0" }], "packages-dev": [] });

const gapsOf = (path: string, text: string, ...more: [string, string][]): UnreadFile[] => parseLockfiles([memFile(path, text), ...more.map(([p, t]) => memFile(p, t))]).gaps;

const COMPLETE: [string, string][] = [
  ["package-lock.json", npm()],
  ["package-lock.json", JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: "1.0.0" } } })],
  ["package-lock.json", JSON.stringify({ name: "t", lockfileVersion: 1 })],
  ["package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "t" } } })],
  // npm leaves the version out of optional peers it did not install.
  ["package-lock.json", npm({ packages: { "": {}, "node_modules/p": { dev: true, optional: true, peer: true } } })],
  ["pnpm-lock.yaml", PNPM],
  ["pnpm-lock.yaml", "---\n" + PNPM.replace(/\ba\b/g, "env-tool") + "\n---\n" + PNPM],
  ["yarn.lock", YARN],
  ["yarn.lock", BERRY],
  ["bun.lock", BUN],
  ["poetry.lock", POETRY],
  ["uv.lock", UV],
  ["Cargo.lock", CARGO],
  ["Gemfile.lock", GEM],
  ["go.mod", GOMOD],
  ["Pipfile.lock", PIPFILE],
  ["composer.lock", COMPOSER],
  // What only an optional package needs, npm may leave out. A mirror and a repeated scope name the same release.
  ["package-lock.json", npm({ packages: { "": {}, "node_modules/o": { version: "1.0.0", optional: true, dependencies: { gone: "1" } } } })],
  ["package-lock.json", npm({ packages: { "": {}, "node_modules/@s/a": { version: "1.0.0+build", resolved: "https://npm.example.invalid/@s/a/-/@s/a-1.0.0.tgz?x=1" }, "node_modules/b": { version: "1.0.0", resolved: "https://npm.example.invalid/tarballs/42" } } })],
  ["Gemfile.lock", GEM.replace("a (1.0.0)", "a (1.0.0)\n      bundler (>= 1)\n      b\n    b (2.0.0-java)")],
  ["requirements.txt", "--index-url https://pypi.example.invalid/simple\n--require-hashes\na==1.0 --hash=sha256:aa \\\n  --hash=sha256:bb\n-c limits.txt\n"],
  ["requirements.txt", "# nothing yet\n"],
  ["requirements.txt", "a==1.0\n./local\n-e .\nb @ https://example.invalid/b.whl\ngit+https://example.invalid/c.git\n"],
];

test("complete lockfiles have no gap", () => {
  for (const [path, text] of COMPLETE) assert.deepEqual(gapsOf(path, text), [], `${path}: ${text.slice(0, 80)}`);
});

const cut = (text: string, at: string): string => {
  assert.ok(text.includes(at));
  return text.slice(0, text.indexOf(at));
};

const BROKEN: [string, string, string, RegExp][] = [
  ["npm, future format", "package-lock.json", npm({ lockfileVersion: 4 }), /version 4 is not supported/],
  ["npm, no packages section", "package-lock.json", JSON.stringify({ lockfileVersion: 3 }), /no packages section/],
  ["npm, emptied", "package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: {} }), /no entry for the project/],
  ["npm, declared but not listed", "package-lock.json", npm({ packages: { "": { dependencies: { a: "^1", gone: "^1" } }, "node_modules/a": entry() } }), /1 package it does not list \(gone\)/],
  ["npm, needed by a package but not listed", "package-lock.json", npm({ packages: { "": {}, "node_modules/a": { version: "1.0.0", dependencies: { gone: "1" } } } }), /1 package it does not list \(gone\)/],
  ["npm, a public registry URL without a release", "package-lock.json", npm({ packages: { "": {}, "node_modules/a": { version: "1.0.0", resolved: "https://registry.npmjs.org/other.tgz" } } }), /does not download the release it states/],
  ["npm, unreadable version", "package-lock.json", npm({ packages: { "": {}, "node_modules/a": entry("one") } }), /1 entry without a readable version/],
  ["npm, truncated", "package-lock.json", npm().slice(0, -9), /failed to parse/],
  ["npm, empty file", "package-lock.json", "", /failed to parse/],
  ["pnpm, future format", "pnpm-lock.yaml", PNPM.replace("9.0", "13.0"), /version 13 is not supported/],
  ["pnpm, old format", "pnpm-lock.yaml", PNPM.replace("9.0", "4.0"), /version 4 is not supported/],
  ["pnpm, no format", "pnpm-lock.yaml", "packages: {}\n", /no lockfileVersion/],
  ["pnpm, empty file", "pnpm-lock.yaml", "\n", /empty/],
  ["pnpm, cut before packages", "pnpm-lock.yaml", cut(PNPM, "packages:"), /does not list \(a@1\.0\.0\)/],
  ["pnpm, cut before snapshots", "pnpm-lock.yaml", cut(PNPM, "snapshots:"), /snapshots section is missing/],
  ["pnpm, repeated key", "pnpm-lock.yaml", PNPM + "packages: {}\n", /duplicate key/],
  ["pnpm 5, private registry key", "pnpm-lock.yaml", "lockfileVersion: 5.4\npackages:\n  registry.example.invalid/a/1.0.0:\n    resolution: {integrity: sha512-x}\n", /without a readable version/],
  ["yarn 1, truncated", "yarn.lock", cut(YARN, "\nb@^1"), /does not list \(b\)/],
  ["yarn 1, not a lockfile", "yarn.lock", "404: Not Found\n", /not a yarn lockfile/],
  ["yarn 1, entry cut off", "yarn.lock", "# yarn lockfile v1\n\na@^1:\n", /without a readable version/],
  ["berry, future format", "yarn.lock", BERRY.replace("version: 8", "version: 11"), /version 11 is not supported/],
  ["berry, truncated", "yarn.lock", cut(BERRY, '"t@workspace'), /no entry for the project/],
  ["bun, future format", "bun.lock", BUN.replace("1,", "4,"), /version 4 is not supported/],
  ["bun, needed by a package but not listed", "bun.lock", BUN.replace("{}", '{ "dependencies": { "gone": "1" } }'), /does not list \(gone\)/],
  ["bun, emptied", "bun.lock", BUN.replace(/"a": \[.*\],/, ""), /does not list \(a\)/],
  ["poetry, truncated", "poetry.lock", cut(POETRY, "[metadata]"), /metadata section/],
  ["poetry, future format", "poetry.lock", POETRY.replace("2.1", "3.0"), /version 3 is not supported/],
  ["uv, future format", "uv.lock", UV.replace("version = 1", "version = 2"), /version 2 is not supported/],
  ["uv, incomplete", "uv.lock", UV.replace('name = "a"\nversion', 'name = "z"\nversion'), /does not list \(a\)/],
  ["cargo, future format", "Cargo.lock", CARGO.replace("version = 4", "version = 5"), /version 5 is not supported/],
  ["cargo, emptied", "Cargo.lock", "version = 4\n", /lists no packages/],
  ["bundler, truncated", "Gemfile.lock", cut(GEM, "PLATFORMS"), /DEPENDENCIES section is missing/],
  ["bundler, gem not listed", "Gemfile.lock", GEM.replace("a (1.0.0)", "a (1.0.0)\n      gone (~> 1)"), /does not list \(gone\)/],
  ["bundler, dependency not listed", "gems.locked", GEM + "  gone!\n", /does not list \(gone\)/],
  ["bundler, unreadable line", "Gemfile.lock", GEM.replace("a (1.0.0)", "a (1.0.0)\n    b 2.0.0"), /without a readable version/],
  ["go.mod, truncated", "go.mod", cut(GOMOD, ")"), /block is not closed/],
  ["go.mod, not one", "go.mod", "<html>\n", /no module line/],
  ["go.mod, old without go.sum", "go.mod", GOMOD.replace("1.22", "1.16"), /no go\.sum/],
  ["pipenv, future format", "Pipfile.lock", PIPFILE.replace(":6", ":7"), /version 7 is not supported/],
  ["pipenv, not one", "Pipfile.lock", "{}", /not a Pipfile\.lock/],
  ["composer, emptied", "composer.lock", "{}", /no packages section/],
  ["requirements, unknown option", "requirements.txt", "a==1.0\n--nonsense x\n", /option line that was not understood/],
  ["requirements, ambiguous option", "requirements.txt", "a==1.0\n--requ more.list\n", /option line that was not understood/],
  ["requirements, open quote", "requirements.txt", "a==1.0\n-r 'more.list\n", /option line that was not understood/],
  ["requirements, not one", "requirements.txt", "404: Not Found\n", /without a readable version/],
  ["requirements, merge conflict", "requirements.txt", "<<<<<<< HEAD\na==1.0\n=======\na==2.0\n>>>>>>> other\n", /merge conflict/],
];

for (const [name, path, text, why] of BROKEN) {
  test(`gap: ${name}`, () => {
    const gaps = gapsOf(path, text);
    assert.ok(gaps.length > 0, "has a gap");
    assert.ok(gaps.every((g) => g.path === path));
    assert.match(gaps.map((g) => g.reason).join("; "), why);
  });
}

test("a newer format still yields the packages that can be read", () => {
  assert.deepEqual(parseLockfiles([memFile("package-lock.json", npm({ lockfileVersion: 4 }))]).packages.map((p) => p.name), ["a"]);
});

test("both documents of a pnpm lockfile are read", () => {
  const r = parseLockfiles([memFile("pnpm-lock.yaml", "---\n" + PNPM.replace(/\ba\b/g, "env-tool") + "\n---\n" + PNPM)]);
  assert.deepEqual(r.packages.map((p) => p.name), ["a", "env-tool"]);
});

test("a yarn 1 entry that needs a package of its own workspace is not a gap; a truncated file with a manifest is", () => {
  const YARN_WS = '# yarn lockfile v1\n\nb@^1:\n  version "1.0.0"\n  dependencies:\n    a-local "^1"\n';
  assert.deepEqual(gapsOf("yarn.lock", YARN_WS), []);
  assert.deepEqual(gapsOf("yarn.lock", YARN, ["package.json", JSON.stringify({ dependencies: { a: "^1" }, peerDependencies: { zeta: "^1" } })]), []);
  assert.match(gapsOf("yarn.lock", YARN, ["package.json", JSON.stringify({ dependencies: { a: "^1", zeta: "^1" } })])[0]!.reason, /zeta/);
});

test("a yarn 1 dependency that is not listed is a gap, unless it is a package of the same repository", () => {
  const lock = '# yarn lockfile v1\n\nz@^1:\n  version "1.0.0"\n  dependencies:\n    gone "^1"\n';
  const root = JSON.stringify({ dependencies: { z: "^1" } });
  assert.match(gapsOf("yarn.lock", lock, ["package.json", root])[0]!.reason, /does not list \(gone\)/);
  assert.deepEqual(gapsOf("yarn.lock", lock, ["package.json", root], ["packages/g/package.json", JSON.stringify({ name: "gone" })]), []);
});

test("the package a download URL names is checked too, and a difference is a gap", () => {
  const url = "https://registry.npmjs.org/bad/-/bad-6.6.6.tgz";
  const cases: [string, string, string][] = [
    ["npm 3", "package-lock.json", npm({ packages: { "": { dependencies: { a: "^1" } }, "node_modules/a": { version: "1.0.0", resolved: url } } })],
    ["npm 1", "package-lock.json", JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: "1.0.0", resolved: url } } })],
    ["pnpm", "pnpm-lock.yaml", PNPM.replace("{integrity: sha512-x}", `{integrity: sha512-x, tarball: ${url}}`)],
    ["yarn 1", "yarn.lock", YARN.replace('version "1.0.0"', `version "1.0.0"\n  resolved "${url}#abc"`)],
    ["berry", "yarn.lock", BERRY.replace('resolution: "a@npm:1.0.0"', 'resolution: "bad@npm:6.6.6"')],
    ["berry, archive URL", "yarn.lock", BERRY.replace("a@npm:1.0.0", `a@npm:1.0.0::__archiveUrl=${encodeURIComponent(url)}`)],
    ["bun", "bun.lock", BUN.replace('"a@1.0.0", ""', `"a@1.0.0", "${url}"`)],
  ];
  for (const [what, path, text] of cases) {
    const r = parseLockfiles([memFile(path, text)]);
    assert.ok(r.packages.some((p) => p.name === "bad" && p.version === "6.6.6"), `${what}: ${JSON.stringify(r.packages)}`);
    assert.match(r.gaps.map((g) => g.reason).join("; "), /does not download the release it states/, what);
  }
});

test("registry packages that are written in an unusual way are checked", () => {
  const names = (path: string, text: string): string[] => parseLockfiles([memFile(path, text)]).packages.map((p) => `${p.name}@${p.version}`);
  const tarball = "https://registry.npmjs.org/a/-/a-1.0.0.tgz";
  assert.deepEqual(names("package-lock.json", npm({ packages: { "": {}, "node_modules/a": { name: "", version: "1.0.0" } } })), ["a@1.0.0"]);
  assert.deepEqual(names("pnpm-lock.yaml", PNPM.replace("{integrity: sha512-x}", `{tarball: ${tarball}}`)), ["a@1.0.0"]);
  assert.deepEqual(names("pnpm-lock.yaml", "lockfileVersion: 5.4\npackages:\n  registry.example.invalid/a/1.0.0:\n    resolution: {integrity: sha512-x, registry: 'https://registry.example.invalid/', tarball: 'https://registry.example.invalid/a/-/a-1.0.0.tgz'}\n    name: a\n    version: 1.0.0\n"), ["a@1.0.0"]);
  assert.deepEqual(names("yarn.lock", `# yarn lockfile v1\n\n"a@${tarball}", a@^1:\n  version "1.0.0"\n  resolved "${tarball}"\n`), ["a@1.0.0"]);
  assert.deepEqual(names("bun.lock", BUN.replace('"a@1.0.0", ""', `"a@${tarball}"`)), ["a@1.0.0"]);
  assert.deepEqual(names("Pipfile.lock", JSON.stringify({ _meta: { "pipfile-spec": 6 }, default: {}, docs: { a: { version: "==1.0.0" } } })), ["a@1.0.0"]);
  assert.deepEqual(names("gems.locked", GEM), ["a@1.0.0"]);
});

test("requirements files are split into lines and options the way pip does it", () => {
  const more: [string, string] = ["more.list", "bad==6.6.6\n"];
  const names = (text: string): string[] => parseLockfiles([memFile("requirements.txt", text), memFile(...more)]).packages.map((p) => p.name).sort();
  const both = ["a", "bad"];
  for (const sep of ["\r", "\f", "\v", "\x1c", "\x85", "\u2028"]) assert.deepEqual(names(`a==1.0${sep}bad==6.6.6\n`), both, JSON.stringify(sep));
  assert.deepEqual(names("a==1.0\n# a comment \\\nbad==6.6.6\n"), both);
  assert.deepEqual(names("\uFEFFa==1.0\nbad=\\\n=6.6.6\n"), both);
  for (const include of ["-r more.list", "-rmore.list", "--requirement=more.list", "--requirem more.list", "-r 'more.list'", '-r "more.list" # why', "--no-index -r more.list", "-r more.list -r more.list"]) {
    assert.deepEqual(names(`a==1.0\n${include}\n`), both, include);
  }
  // Limits install nothing.
  assert.deepEqual(names("a==1.0\n-c more.list\n"), ["a"]);
});

test("prose in a directory named requirements is no requirements file, unless one includes it", () => {
  const prose = memFile("docs/requirements/overview.txt", "The service must answer quickly.\nIt should never lose data.\n");
  const alone = parseLockfiles([prose]);
  assert.deepEqual([alone.lockfiles, alone.gaps], [[], []]);
  assert.equal(parseLockfiles([prose, memFile("requirements.txt", "-r docs/requirements/overview.txt\n")]).gaps.length, 1);
  assert.equal(parseLockfiles([memFile("docs/requirements/base.txt", "flask>=2\n???\n")]).gaps.length, 1);
});

test("a linked npm directory outside the project is covered by its own manifest", () => {
  const lock = npm({ packages: { "": { dependencies: { lib: "file:../lib" } }, "../lib": { version: "1.0.0", dependencies: { gone: "^1" } }, "node_modules/lib": { resolved: "../lib", link: true } } });
  assert.deepEqual(gapsOf("app/package-lock.json", lock, ["lib/package.json", "{}"]), []);
  assert.match(gapsOf("app/package-lock.json", lock)[0]!.reason, /does not list \(gone\)/);
});

test("gems a Gemfile wants on some platforms only may be missing from the lockfile", () => {
  const lock = GEM + "  tz\n  wdm\n";
  const gemfile = 'gem "a"\ngem "tz", platforms: [:mswin]\ninstall_if -> { true } do\n  gem "wdm"\nend\n';
  assert.deepEqual(gapsOf("Gemfile.lock", lock, ["Gemfile", gemfile]), []);
  assert.match(gapsOf("Gemfile.lock", lock, ["Gemfile", 'gem "a"\ngem "tz"\ngem "wdm"\n'])[0]!.reason, /tz, wdm/);
});

test("Cargo.lock that does not list the crate beside it", () => {
  assert.deepEqual(gapsOf("Cargo.lock", CARGO, ["Cargo.toml", '[package]\nname = "t"\n']), []);
  assert.match(gapsOf("Cargo.lock", CARGO, ["Cargo.toml", '[package]\nname = "other"\n'])[0]!.reason, /does not list other/);
});

test("requirements includes that were not read are named by their own path", () => {
  const g = gapsOf("a/requirements.txt", "-r base.txt\n-r ../../outside.txt\n-r requirements-dev.txt\n");
  assert.deepEqual(g.map((x) => x.path).sort(), ["a/base.txt", "a/requirements-dev.txt", "a/requirements.txt"]);
});

// ---------- through the scanner ----------

async function coverage(files: Record<string, string>, over: { ignores?: IgnoreRule[]; unread?: UnreadFile[]; skipDir?: string } = {}): Promise<ScannerCoverage> {
  const dir = mkdtempSync(join(tmpdir(), "bf-gaps-"));
  const stub = await startStub({ query: () => ({ vulns: [] }), vulns: {} });
  try {
    const ctx: ScanContext = {
      root: dir,
      files: Object.entries(files).map(([p, t]) => ({ ...memFile(p, t), ...(over.skipDir && p.startsWith(over.skipDir) ? { inSkipDir: true } : {}) })),
      policy: { ...structuredClone(DEFAULT_POLICY), ignores: over.ignores ?? [] },
      options: { offline: false, cacheDir: join(dir, "cache"), useExternal: false, failOn: "high" },
      unreadLockfiles: over.unread ?? [],
      now: () => new Date("2026-06-01T00:00:00Z"),
      log: () => {},
    };
    return (await createScaScanner({ baseUrl: stub.url }).run(ctx)).coverage;
  } finally {
    await stub.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

const PJ = JSON.stringify({ name: "t", dependencies: { a: "^1" } });

test("complete projects run in full", async () => {
  const cases: Record<string, string>[] = [
    { "package.json": PJ, "package-lock.json": npm() },
    { "package.json": JSON.stringify({ name: "no-deps", peerDependencies: { react: "*" } }) },
    { "package.json": JSON.stringify({ dependencies: { "packages-a": "workspace:*", b: "file:./b" } }) },
    { "Cargo.toml": '[package]\nname = "t"\n[dependencies]\na = "1"\n', "Cargo.lock": CARGO },
    { "pyproject.toml": '[project]\nname = "t"\ndependencies = ["A>=1"]\n', "uv.lock": UV },
    { "pyproject.toml": '[project]\nname = "t"\ndependencies = ["A>=1"]\n[project.optional-dependencies]\ndev = ["pytest"]\n', "requirements.txt": "a==1.0\n" },
    { "requirements.txt": "a==1.0\n", "requirements-dev.txt": "a\nb==2.0\n" },
    { "requirements.txt": "a>=1.0\n", "uv.lock": UV },
    { "go.mod": GOMOD },
    { "composer.json": JSON.stringify({ require: { php: ">=8", "ext-json": "*" } }) },
    { "build.gradle": "// implementation 'g:a:1'\ndependencies {\n  implementation project(':b')\n  /* api 'g:a:1' */\n  runtimeOnly files('x.jar')\n}\n" },
    { "gems.rb": 'gem "a"\n', "gems.locked": GEM },
    { "pom.xml": "<project><!-- <dependency> --></project>" },
    // Workspace members are covered by the lockfile above them.
    { "package-lock.json": npm({ packages: { "": {}, "apps/web": { dependencies: { a: "^1" } }, "node_modules/a": entry() } }), "apps/web/package.json": PJ },
    { "pnpm-lock.yaml": PNPM.replace("  .:", "  'apps/web':"), "apps/web/package.json": PJ },
    { "yarn.lock": YARN, "package.json": JSON.stringify({ workspaces: ["apps/*"] }), "apps/web/package.json": PJ },
    { "yarn.lock": BERRY.replace('resolution: "t@workspace:."', 'resolution: "t@workspace:."\n\n"w@workspace:apps/web":\n  version: 0.0.0-use.local\n  resolution: "w@workspace:apps/web"'), "apps/web/package.json": PJ },
    { "bun.lock": BUN.replace('    "": {', '    "apps/web": {\n      "name": "w",\n    },\n    "": {'), "apps/web/package.json": PJ },
  ];
  for (const files of cases) {
    const c = await coverage(files);
    assert.notEqual(c.status, "partial", `${Object.keys(files).join(", ")}: ${c.detail}`);
  }
});

test("dependencies without a lockfile are partial and named", async () => {
  const cases: [string, Record<string, string>, RegExp][] = [
    ["package.json", { "package.json": PJ }, /declares 1 dependency, and there is no lockfile/],
    ["package-lock.json", { "package.json": PJ, "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {} } }) }, /no packages in it, but package\.json declares 1/],
    ["services/api/package.json", { "package-lock.json": npm(), "services/api/package.json": PJ }, /package-lock\.json does not cover it/],
    ["services/api/package.json", { "yarn.lock": YARN, "package.json": JSON.stringify({ workspaces: ["services/*", "!services/api"] }), "services/api/package.json": PJ }, /yarn\.lock does not cover it/],
    ["pyproject.toml", { "pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.12"\nflask = "^3"\n' }, /declares 1 dependency/],
    ["Pipfile", { Pipfile: '[packages]\nflask = "*"\n' }, /declares 1/],
    ["Cargo.toml", { "Cargo.toml": '[package]\nname = "t"\n[target."cfg(unix)".dependencies]\nlibc = "0.2"\n' }, /declares 1/],
    ["Gemfile", { Gemfile: 'gem "rails"\n' }, /declares 1/],
    ["composer.json", { "composer.json": JSON.stringify({ require: { "v/a": "^1" } }) }, /declares 1/],
    ["pom.xml", { "pom.xml": "<project><dependencies><dependency></dependency></dependencies></project>" }, /declares 1/],
    ["build.gradle.kts", { "build.gradle.kts": 'dependencies {\n  implementation("g:a:1.0")\n}\n' }, /declares 1/],
    ["app/App.csproj", { "app/App.csproj": '<Project><PackageReference Include="A" Version="1" /></Project>' }, /declares 1/],
    ["packages.config", { "packages.config": '<packages><package id="A" version="1" /></packages>' }, /declares 1/],
    ["Directory.Build.props", { "Directory.Build.props": "<Project><GlobalPackageReference Version='1' Include='A' /></Project>" }, /declares 1/],
    ["app.csproj", { "app.csproj": "<Project><PackageReference Include = 'A' /></Project>" }, /declares 1/],
    ["gems.rb", { "gems.rb": 'group(:x) { gem "rails" }\n' }, /declares 1/],
    ["pom.xml", { "pom.xml": '<m:project xmlns:m="x"><m:dependency></m:dependency></m:project>' }, /declares 1/],
    ["build.gradle", { "build.gradle": "dependencies {\n  implementation group: 'g', name: 'a', version: '1'\n}\n" }, /declares 1/],
    ["build.gradle", { "build.gradle": "dependencies { implementation 'g:a:1.0' }\n" }, /declares 1/],
    ["build.gradle.kts", { "build.gradle.kts": 'dependencies {\n  "implementation"("g:a:1.0")\n  add("custom", "g:b:1.0")\n}\n' }, /declares/],
    ["build.gradle", { "build.gradle": "dependencies {\n  special deps.a\n}\n" }, /declares 1/],
    ["Pipfile", { Pipfile: '[[source]]\nurl = "x"\n[docs]\nsphinx = "*"\n' }, /declares 1/],
    ["requirements.txt", { "requirements.txt": "flask>=2\nb==1.0\nrequests[socks]\nc (>=1) ; python_version > '3'\n" }, /3 requirements without an exact version/],
    // Where the marker does not hold, pip takes any version.
    ["requirements.txt", { "requirements.txt": 'a\na==1.0 ; python_version < "3"\n' }, /1 requirement without an exact version/],
  ];
  for (const [path, files, why] of cases) {
    const c = await coverage(files);
    assert.equal(c.status, "partial", path);
    assert.ok(c.detail!.includes(`dependencies not checked: ${path} (`), c.detail);
    assert.match(c.detail!, why);
  }
});

test("an accepted lockfile that cannot be read covers only the workspace its project describes", async () => {
  const run = (files: Record<string, string>): Promise<ScannerCoverage> => coverage({ "package.json": PJ, "apps/web/package.json": PJ, ...files }, { unread: [{ path: "bun.lockb", reason: "this lockfile format is not supported" }], ignores: [{ path: "bun.lockb", reason: "x", expires: "2026-12-31" }] });
  const c = await run({});
  assert.equal(c.status, "partial");
  assert.match(c.detail!, /apps\/web\/package\.json \(declares 1 dependency, and bun\.lockb does not cover it\)/);
  for (const files of <Record<string, string>[]>[{ "package.json": JSON.stringify({ workspaces: ["apps/*"], dependencies: { a: "1" } }) }, { "pnpm-workspace.yaml": "packages:\n  - 'apps/*'\n" }]) {
    const ok = await run(files);
    assert.notEqual(ok.status, "partial", ok.detail);
  }
});

test("test and example projects without a lockfile are named, but do not hold; vendored manifests are not projects", async () => {
  const c = await coverage({ "package.json": PJ, "package-lock.json": npm(), "examples/x/package.json": PJ, "test/fixtures/y/requirements.txt": "flask\n", "template-z/package.json": PJ });
  assert.equal(c.status, "ran", c.detail);
  for (const p of ["examples/x/package.json", "test/fixtures/y/requirements.txt", "template-z/package.json"]) assert.ok(c.detail!.includes(p), p);
  const v = await coverage({ "package-lock.json": npm(), "vendor/lib/package.json": PJ }, { skipDir: "vendor/" });
  assert.equal(v.status, "ran", v.detail);
});

test("extras of a project whose runtime dependencies are pinned elsewhere do not hold", async () => {
  const py = (dynamic: string): string => `[project]\nname = "t"\ndynamic = [${dynamic}]\n[project.optional-dependencies]\ndev = ["ruff"]\n`;
  const pins = { "requirements.txt": "a==1.0.0\n" };
  const ok = await coverage({ "pyproject.toml": py('"version", "dependencies"'), ...pins });
  assert.equal(ok.status, "ran", ok.detail);
  for (const files of <Record<string, string>[]>[{ "pyproject.toml": py('"version", "dependencies"') }, { "pyproject.toml": py('"version"'), ...pins }]) {
    const c = await coverage(files);
    assert.equal(c.status, "partial", JSON.stringify(files));
    assert.match(c.detail!, /pyproject\.toml \(declares 1 dependency/);
  }
});

test("a broken lockfile among test input holds only where something could install from it", async () => {
  const broken = "foo@1.0.0:\n";
  const fixture = await coverage({ "package-lock.json": npm(), "src/__tests__/fixtures/x/yarn.lock": broken });
  assert.equal(fixture.status, "ran", fixture.detail);
  assert.match(fixture.detail!, /not checked, in test or example directories: src\/__tests__\/fixtures\/x\/yarn\.lock/);
  for (const files of <Record<string, string>[]>[{ "tests/x/yarn.lock": broken, "tests/x/package.json": PJ }, { "src/yarn.lock": broken }, { "tests/x/poetry.lock": "[[package]]\nname = 'a'\n" }]) {
    const c = await coverage(files);
    assert.equal(c.status, "partial", `${JSON.stringify(files)}: ${c.detail}`);
  }
});

test("files that were not checked are listed, with a hash of what could be read, only when nothing else is missing", async () => {
  const c = await coverage({ "package-lock.json": npm(), "api/package.json": PJ }, { unread: [{ path: "old/yarn.lock", reason: "excluded by policy" }] });
  assert.deepEqual(c.notRead!.map((g) => [g.path, g.sha256]), [["old/yarn.lock", undefined], ["api/package.json", sha256(PJ)]]);
  assert.equal((await coverage({ "package-lock.json": npm() })).notRead, undefined);
});

test("a gap is accepted only by an unexpired ignore for its path", async () => {
  const unread = [{ path: "old/package-lock.json", reason: "excluded by policy" }];
  const rule = (over: Partial<IgnoreRule>): IgnoreRule => ({ path: "old/**", reason: "archived", expires: "2026-12-31", ...over });
  const run = async (...ignores: IgnoreRule[]): Promise<ScannerCoverage> => coverage({ "package-lock.json": npm() }, { unread, ignores });
  for (const ok of [rule({}), rule({ ruleId: "BF-SCA-NOT-READ" }), rule({ expires: "2026-06-01" })]) {
    const c = await run(ok);
    assert.equal(c.status, "ran", c.detail);
    assert.match(c.detail!, /accepted by an ignore: old\/package-lock\.json/);
  }
  for (const no of [rule({ expires: "2026-05-31" }), rule({ path: "other/**" }), rule({ ruleId: "GHSA-aaaa-aaaa-aaaa" }), rule({ fingerprint: "bf1:x" }), { ruleId: "BF-SCA-NOT-READ", reason: "no path", expires: "2026-12-31" }]) {
    const c = await run(no);
    assert.equal(c.status, "partial", JSON.stringify(no));
    assert.match(c.detail!, /old\/package-lock\.json \(excluded by policy\)/);
  }
});

test("a long list of gaps is capped", async () => {
  const c = await coverage({}, { unread: Array.from({ length: 9 }, (_, i) => ({ path: `p${i}/yarn.lock`, reason: "excluded by policy" })) });
  assert.equal(c.status, "partial");
  assert.match(c.detail!, /p4\/yarn\.lock \(excluded by policy\) and 4 more/);
});

test("an unanswered package or record names the lockfile", async () => {
  const dir = mkdtempSync(join(tmpdir(), "bf-gaps-"));
  const stub = await startStub({ query: (q) => ({ vulns: q.package.name === "a" ? [{ id: "GHSA-gone-gone-gone" }] : [] }), vulns: {} });
  try {
    const ctx: ScanContext = { root: dir, files: [memFile("x/package-lock.json", npm())], policy: DEFAULT_POLICY, options: { offline: false, cacheDir: join(dir, "c"), useExternal: false, failOn: "high" }, log: () => {} };
    const missing = await createScaScanner({ baseUrl: stub.url }).run({ ...ctx, unreadLockfiles: [{ path: "old/yarn.lock", reason: "excluded by policy" }] });
    assert.equal(missing.coverage.notRead, undefined, "the unread file is not the only gap");
    assert.equal(missing.coverage.status, "partial");
    assert.match(missing.coverage.detail!, /1 advisory records unavailable: GHSA-gone-gone-gone for x\/package-lock\.json/);
    const down = await createScaScanner({ baseUrl: "http://127.0.0.1:1", retries: 0, cacheDir: join(dir, "c2") }).run(ctx);
    assert.match(down.coverage.detail!, /1 of 1 packages not matched against advisories in x\/package-lock\.json/);
  } finally {
    await stub.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
