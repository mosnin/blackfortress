// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// An entry that states one release and downloads something else. Addresses of
// real registries must not be taken for one.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { composerDownload, npmDownload, pypiDownload, WRONG_DOWNLOAD_RULE_ID } from "../../src/sca/download.js";
import { newlyPublishedAdvisories } from "../../src/harness/routine.js";
import { planFixes } from "../../src/harness/plan.js";
import { selectGroups } from "../../src/fix/select.js";
import { DEFAULT_POLICY } from "../../src/policy.js";
import { toCycloneDx } from "../../src/report/cyclonedx.js";
import { toSarif } from "../../src/report/sarif.js";
import { runScan } from "../../src/scan.js";
import type { Finding, ScanResult } from "../../src/model.js";
import { createScaScanner, parseLockfiles } from "../../src/sca/index.js";
import type { WrongDownload } from "../../src/sca/lockfiles.js";
import { memFile } from "./helpers.js";
import { startStub } from "./osv-stub.js";
import { hooksWith, tempRepo } from "../harness/helpers.js";

const HASH = "0123456789abcdef0123456789abcdef01234567";

/** Address, package, version. NAME and VERSION are put in, so that each form is also tried with others. */
const NPM_FORMS: [string, string, string?][] = [
  ["npm", "https://registry.npmjs.org/NAME/-/BASE-VERSION.tgz"],
  ["yarn, with a hash", "https://registry.yarnpkg.com/NAME/-/BASE-VERSION.tgz#abc"],
  ["an older form", "https://registry.npmmirror.com/NAME/download/BASE-VERSION.tgz?cache=0"],
  ["Artifactory", "https://example.jfrog.io/artifactory/api/npm/npm-virtual/NAME/-/BASE-VERSION.tgz"],
  ["Nexus", "https://nexus.example.invalid/repository/npm-group/NAME/-/BASE-VERSION.tgz"],
  ["Verdaccio with a port", "http://localhost:4873/NAME/-/BASE-VERSION.tgz"],
  ["an escaped slash", "https://npm.example.invalid/ESCAPED/-/BASE-VERSION.tgz"],
  ["Azure Artifacts", "https://pkgs.dev.azure.com/org/project/_packaging/feed/npm/registry/NAME/-/BASE-VERSION.tgz"],
  ["CodeArtifact", "https://d-111122223333.d.codeartifact.us-east-1.amazonaws.com:443/npm/repo/NAME/-/BASE-VERSION.tgz"],
  ["GitLab", "https://gitlab.example.invalid/api/v4/projects/1/packages/npm/NAME/-/NAME-VERSION.tgz"],
  ["Gitea", "https://gitea.example.invalid/api/packages/owner/npm/ESCAPED/-/VERSION/BASE-VERSION.tgz"],
  ["GitHub Packages", `https://npm.pkg.github.com/download/NAME/VERSION/${HASH}`, "@s/a"],
  ["JSR", "https://npm.jsr.io/~/11/NAME/VERSION.tgz", "@jsr/s__a"],
];
const fill = (form: string, name: string, version: string): string =>
  form.replaceAll("ESCAPED", name.replace("/", "%2f")).replaceAll("NAME", name).replaceAll("BASE", name.split("/").at(-1)!).replaceAll("VERSION", version);

test("npm: the address forms of registries belong to their release and to no other", () => {
  for (const [what, form, only] of NPM_FORMS) {
    for (const name of only ? [only] : ["a", "@s/a"]) {
      const url = fill(form, name, "1.2.3-rc.1");
      assert.ok(npmDownload(url, { name, version: "1.2.3-rc.1" }), `${what}: ${url}`);
      assert.ok(npmDownload(url, { name, version: "1.2.3-rc.1+build.5" }), `${what}: build metadata is left out`);
      for (const version of ["1.2.3", "1.2.3-rc.10", "11.2.3-rc.1"]) assert.ok(!npmDownload(url, { name, version }), `${what}: ${url} is not ${version}`);
      for (const other of ["b", "@s/b", "@t/a", "a-1.2.3"]) assert.ok(!npmDownload(url, { name: other, version: "1.2.3-rc.1" }), `${what}: ${url} is not ${other}`);
    }
  }
  assert.ok(npmDownload("https://registry.npmjs.org/esprima-fb/-/esprima-fb-3001.0001.0000-dev.tgz", { name: "esprima-fb", version: "3001.1.0-dev" }), "zeros in front of a number");
  assert.ok(npmDownload("a-1.0.0.tgz#abc".split("#")[0]!, { name: "a", version: "1.0.0" }) && npmDownload("@s-a-1.0.0.tgz", { name: "@s/a", version: "1.0.0" }), "the offline mirror of yarn 1");
});

test("npm: what only looks like the release does not belong to it", () => {
  const a = { name: "a", version: "1.0.0" };
  for (const url of [
    "https://files.example.invalid/old.tgz",
    "https://files.example.invalid/a-1.0.0.tgz",
    "https://files.example.invalid/x.tgz?/a/-/a-1.0.0.tgz",
    "https://files.example.invalid/x.tgz#/a/-/a-1.0.0.tgz",
    "https://files.example.invalid/a/-/a-1.0.0.tgz/x.tgz",
    "https://files.example.invalid/a/-/a-1.0.0.tgz%2f..%2f..%2f..%2fx.tgz",
    "https://files.example.invalid/@evil/a/-/a-1.0.0.tgz",
    "https://registry.npmjs.org/evil/a/-/a-1.0.0.tgz",
    "https://registry.npmjs.org/A/-/A-1.0.0.tgz",
    "https://npm.example.invalid/a/-/a-1.0.0.4.tgz",
    "git+https://github.com/evil/a.git",
    "evil/a",
    "old.tgz",
    "../a-1.0.0.tgz",
    "a/-/a-1.0.0.tgz",
    "https://%zz/a/-/a-1.0.0.tgz",
  ]) assert.ok(!npmDownload(url, a), url);
});

test("Python: the file name names the project and the version, on any host", () => {
  const host = "https://files.pythonhosted.org/packages/aa/bb/cc/";
  const yes: [string, string, string][] = [
    ["zope_interface-5.4.0-cp39-cp39-manylinux1_x86_64.whl", "zope-interface", "5.4"],
    ["zope.interface-5.4.0.tar.gz", "Zope-Interface", "5.4.0"],
    ["a-1.0-1-py3-none-any.whl", "a", "1.0"],
    ["py-moneyed-0.8.0.zip", "py-moneyed", "0.8"],
    ["torch-2.4.0%2Bcu118-cp311-cp311-linux_x86_64.whl", "torch", "2.4.0+cu118"],
    ["a-1.0rc1.tar.bz2", "a", "1.0-rc.1"],
    ["a-1.0-py3.8.egg", "a", "1.0"],
  ];
  for (const [file, name, version] of yes) {
    assert.ok(pypiDownload(host + file, { name, version }), file);
    assert.ok(!pypiDownload(host + file, { name, version: "9.9" }) && !pypiDownload(host + file, { name: `${name}x`, version }), file);
  }
  for (const file of ["", "old.zip", "a-1.0.exe", "a.whl", "b-1.0-a-1.0.tar.gz", `a-${"-".repeat(600)}1.0.zip`]) assert.ok(!pypiDownload(host + file, { name: "a", version: "1.0" }), file);
});

const composer = (url: string, over: object = {}): boolean => composerDownload({ name: "acme/tool", version: "v2.4.0", url, reference: HASH, source: "github.com/acme-org/php-tool.git", sourceReference: HASH, ...over });

test("composer: the archive is the commit of the source, or its address names package and version", () => {
  assert.ok(composer(`https://api.github.com/repos/acme-org/php-tool/zipball/${HASH}`));
  assert.ok(composer(`https://codeload.github.com/Acme-Org/php-tool/legacy.zip/${HASH}`));
  assert.ok(composer("https://github.com/acme-org/php-tool/archive/refs/tags/v2.4.0.zip"));
  assert.ok(composer(`https://api.github.com/repos/acme/tool/zipball/${HASH}`, { source: undefined, sourceReference: undefined }), "the repository has the name of the package");
  assert.ok(composer(`https://gitlab.com/api/v4/projects/acme%2Fsub%2Ftool/repository/archive.zip?sha=${HASH}`, { source: "gitlab.com/acme/sub/tool.git" }));
  assert.ok(composer(`https://bitbucket.org/acme/tool/get/${HASH}.zip`, { source: "bitbucket.org/acme/tool.git" }));
  assert.ok(composer("https://codeberg.org/api/v1/repos/x/y/archive/%prettyVersion%.zip", { source: "codeberg.org/x/y" }));
  // The rest names the package. GitLab gives the commit instead of the version.
  assert.ok(composer(`https://gitlab.example.invalid/api/v4/projects/1/packages/composer/archives/acme/tool.zip?sha=${HASH}`));
  assert.ok(composer("https://repo.example.invalid/archives/acme/tool/acme-tool-2.4.0.0.zip"));
  assert.ok(composer("https://repo.example.invalid/_packages/acme_tool-2.4.zip"));
  assert.ok(composer("https://ftp.drupal.org/files/projects/tool-8.x-2.4.zip", { name: "drupal/tool" }));
  assert.ok(composer("https://downloads.wordpress.org/plugin/tool.2.4.zip?timestamp=1", { name: "wpackagist-plugin/tool" }));
});

test("composer: another repository, commit, package or version does not belong", () => {
  const other = HASH.replace("0", "f");
  for (const [url, over] of <[string, object?][]>[
    [`https://api.github.com/repos/evil/php-tool/zipball/${HASH}`],
    [`https://api.github.com/repos/acme-org/php-tool/zipball/${other}`],
    [`https://api.github.com/repos/acme-org/php-tool/zipball/${other}`, { reference: other }],
    [`https://github.com/evil/x/raw/main/acme/tool-2.4.0.zip`],
    [`https://gitlab.com/evil/x/-/raw/main/acme/tool-2.4.0.zip`],
    ["https://repo.example.invalid/acme/tool-2.4.1.zip"],
    ["https://repo.example.invalid/acme/tool-12.4.0.zip"],
    ["https://repo.example.invalid/acme/tool-2.4.0-beta1.zip"],
    ["https://repo.example.invalid/acme/toolbox-2.4.0.zip"],
    ["https://files.example.invalid/old.zip"],
    ["https://files.example.invalid/old.zip", { name: "acme/" }],
  ]) assert.ok(!composer(url, over), `${url} ${JSON.stringify(over)}`);
});

const X = "https://user:hunter2@files.example.test/old.tgz?token=hunter2";
const npm3 = (entry: object, root: object = {}): string => JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { a: "^1" }, ...root }, "node_modules/a": { version: "1.0.0", ...entry } } }, null, 2);
const pnpm = (resolution: string): string => `lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {${resolution}}\n\nsnapshots:\n\n  a@1.0.0: {}\n`;
const yarn1 = (resolved: string, key = "a@^1"): string => `# yarn lockfile v1\n\n\n${key}:\n  version "1.0.0"\n  resolved "${resolved}"\n`;
const berry = (resolution: string, key = "a@npm:^1", version = "1.0.0"): string => `__metadata:\n  version: 8\n\n"${key}":\n  version: ${version}\n  resolution: "${resolution}"\n\n"t@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "t@workspace:."\n`;
const bun = (address: string): string => `{\n  "lockfileVersion": 1,\n  "workspaces": { "": {} },\n  "packages": {\n    "a": ["a@1.0.0", "${address}", {}, "sha512-x"],\n  }\n}\n`;
const uv = (url: string): string => `version = 1\n\n[[package]]\nname = "a"\nversion = "1.0.0"\nsource = { registry = "https://pypi.org/simple" }\nwheels = [\n    { url = "https://files.pythonhosted.org/packages/a-1.0.0-py3-none-any.whl", hash = "sha256:x" },\n    { url = "${url}", hash = "sha256:x" },\n]\n`;
const poetry = (more: string): string => `[[package]]\nname = "a"\nversion = "1.0.0"\n${more}\n\n[metadata]\nlock-version = "2.1"\n`;
const composerLock = (over: object): string => JSON.stringify({ packages: [{ name: "o/a", version: "1.0.0", source: { type: "git", url: "https://github.com/o/a.git", reference: HASH }, ...over }], "packages-dev": [] }, null, 2);

const read = (path: string, text: string, ...more: [string, string][]) => parseLockfiles([memFile(path, text)], more.map(([p, t]) => memFile(p, t)));
const brief = (w: WrongDownload): string => `${w.path}:${w.line} ${w.name} ${w.version}${w.names ? ` is ${w.names.name} ${w.names.version}` : ""}`;

test("an entry with a good version and another download is found in every kind of lockfile", () => {
  const evil = "https://registry.npmjs.org/evil/-/evil-6.6.6.tgz";
  const cases: [string, string, string][] = [
    ["package-lock.json", npm3({ resolved: X }), "package-lock.json:11 a 1.0.0"],
    ["package-lock.json", npm3({ resolved: evil }), "package-lock.json:11 a 1.0.0 is evil 6.6.6"],
    ["package-lock.json", npm3({ resolved: "https://registry.npmjs.org/a/-/a-0.9.0.tgz" }), "package-lock.json:11 a 1.0.0 is a 0.9.0"],
    ["package-lock.json", npm3({ resolved: X }).replace("/old", "\\u002fold"), "package-lock.json:11 a 1.0.0"],
    ["npm-shrinkwrap.json", JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: "1.0.0", resolved: X } } }, null, 1), "npm-shrinkwrap.json:6 a 1.0.0"],
    ["pnpm-lock.yaml", pnpm(`integrity: sha512-x, tarball: ${X}`), "pnpm-lock.yaml:6 a 1.0.0"],
    ["pnpm-lock.yaml", pnpm("commit: abc, repo: https://github.com/evil/a.git, type: git"), "pnpm-lock.yaml:6 a 1.0.0"],
    ["pnpm-lock.yaml", pnpm("directory: vendor/a, type: directory"), "pnpm-lock.yaml:6 a 1.0.0"],
    ["yarn.lock", yarn1(`${X}#abc`), "yarn.lock:6 a 1.0.0"],
    ["yarn.lock", yarn1(`https://codeload.github.com/evil/a/tar.gz/${HASH}`), "yarn.lock:6 a 1.0.0"],
    ["yarn.lock", berry(`a@npm:1.0.0::__archiveUrl=${encodeURIComponent(X)}`), "yarn.lock:6 a 1.0.0"],
    ["yarn.lock", berry("evil@npm:6.6.6"), "yarn.lock:6 a 1.0.0 is evil 6.6.6"],
    ["bun.lock", bun(X), "bun.lock:5 a 1.0.0"],
    ["bun.lock", bun("https://files.example.test/old"), "bun.lock:5 a 1.0.0"],
    ["uv.lock", uv(X), "uv.lock:9 a 1.0.0"],
    ["uv.lock", uv("https://files.pythonhosted.org/packages/a-0.9.0-py3-none-any.whl"), "uv.lock:9 a 1.0.0"],
    ["poetry.lock", poetry(`files = [\n    {file = "a-1.0.0.tar.gz", url = "${X}", hash = "sha256:x"},\n]`), "poetry.lock:5 a 1.0.0"],
    ["poetry.lock", poetry('\n[package.source]\ntype = "legacy"\nurl = "https://files.example.test/evil-1.0.0.tar.gz"'), "poetry.lock:7 a 1.0.0"],
    ["composer.lock", composerLock({ dist: { type: "zip", url: X } }), "composer.lock:13 o/a 1.0.0"],
    ["composer.lock", composerLock({ dist: { type: "zip", url: `https://api.github.com/repos/o/a/zipball/${HASH}`, reference: HASH, mirrors: [{ url: "https://files.example.test/%reference%.zip", preferred: true }] } }), "composer.lock:17 o/a 1.0.0"],
  ];
  for (const [path, text, want] of cases) {
    const r = read(path, text);
    assert.deepEqual(r.wrongDownloads.map(brief), [want], text);
    assert.equal(r.notCompared.length, 1, `${want} does not count as compared`);
    assert.ok(!JSON.stringify(r.notCompared).includes("hunter2"));
    assert.ok(r.packages.some((p) => `${p.name} ${p.version}` === want.split(" ").slice(1, 3).join(" ")), "a problem of the stated version is still reported");
  }
});

test("an entry that says itself where it comes from, or names its release, is not one", () => {
  const url = "https://files.example.test/a.tgz";
  const git = `https://codeload.github.com/o/a/tar.gz/${HASH}`;
  const cases: [string, string, number, ...[string, string][]][] = [
    ["package-lock.json", npm3({}), 0],
    ["package-lock.json", npm3({ resolved: "git+ssh://git@github.com/o/a.git#abc" }), 1],
    ["package-lock.json", npm3({ resolved: "file:a.tgz" }), 0],
    ["package-lock.json", npm3({ version: "3001.1.0-dev", resolved: "https://registry.npmjs.org/a/-/a-3001.0001.0000-dev.tgz" }), 0],
    ["package-lock.json", npm3({ resolved: url }, { dependencies: { a: url } }), 1],
    ["package-lock.json", npm3({ name: "real", resolved: "https://registry.npmjs.org/real/-/real-1.0.0.tgz" }), 0],
    ["package-lock.json", JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: "npm:real@1.0.0", resolved: "https://registry.npmjs.org/real/-/real-1.0.0.tgz" }, b: { version: url } } }), 1],
    ["pnpm-lock.yaml", pnpm("integrity: sha512-x"), 0],
    ["pnpm-lock.yaml", pnpm(`tarball: ${url}`).replaceAll("a@1.0.0", `a@${url}`), 1],
    ["yarn.lock", yarn1("https://registry.yarnpkg.com/real/-/real-1.0.0.tgz#abc", '"a@npm:real@^1"'), 0],
    ["yarn.lock", yarn1("https://registry.yarnpkg.com/@s/none/-/none-1.0.0.tgz#abc", 'a@^3, "a@npm:@s/none@1.0.0"'), 0],
    ["yarn.lock", yarn1(`${url}#abc`, `"a@${url}"`), 1],
    ["yarn.lock", yarn1(git, '"a@o/a#main"'), 1],
    ["yarn.lock", yarn1(git, 'a@^1, "a@o/a#main"'), 1],
    ["yarn.lock", yarn1("a-1.0.0.tgz#abc"), 0],
    ["yarn.lock", berry("a@npm:1.0.0"), 0],
    ["yarn.lock", berry("real@npm:1.0.0", "a@npm:real@^1"), 0],
    ["yarn.lock", berry("a@patch:a@npm%3A1.0.0#~/.yarn/patches/a.patch::version=1.0.0&hash=abc", "a@patch:a@npm%3A1.0.0#~/.yarn/patches/a.patch"), 0],
    ["yarn.lock", berry(`a@npm:1.0.0::__archiveUrl=${encodeURIComponent("https://npm.pkg.example.invalid/a/-/a-1.0.0.tgz")}`), 0],
    ["yarn.lock", berry(`a@${url}`, `a@${url}`), 1],
    ["bun.lock", bun(""), 0],
    ["bun.lock", bun("https://npm.example.invalid/a/-/a-1.0.0.tgz"), 0],
    ["uv.lock", uv("https://download.example.invalid/whl/cpu/a-1.0.0-py3-none-any.whl"), 0],
    ["uv.lock", uv("x").replace('registry = "https://pypi.org/simple"', 'url = "https://files.example.test/a.whl"'), 1],
    ["poetry.lock", poetry('\n[package.source]\ntype = "legacy"\nurl = "https://pypi.example.invalid/simple"\nreference = "own"'), 0],
    ["poetry.lock", poetry('\n[package.source]\ntype = "url"\nurl = "https://files.example.test/a-1.0.0.tar.gz"'), 1],
    ["composer.lock", composerLock({}), 0],
    ["composer.lock", composerLock({ dist: { type: "zip", url } }), 1, ["composer.json", JSON.stringify({ repositories: [{ type: "package", package: { name: "o/a", version: "1.0.0", dist: { url, type: "zip" } } }] })]],
  ];
  for (const [path, text, notCompared, ...more] of cases) {
    const r = read(path, text, ...more);
    assert.deepEqual(r.wrongDownloads.map(brief), [], text);
    assert.ok(!r.gaps.some((g) => g.reason.includes("not download the release")), text);
    assert.equal(r.notCompared.length, notCompared, text);
  }
});

const scanOf = async (files: Record<string, string>): Promise<ScanResult> => {
  const stub = await startStub({ query: () => ({ vulns: [] }), vulns: {} });
  const root = tempRepo(files);
  const cacheDir = mkdtempSync(join(tmpdir(), "bf-sca-"));
  try {
    return await runScan(root, { cacheDir }, hooksWith([createScaScanner({ baseUrl: stub.url })]));
  } finally {
    await stub.close();
    rmSync(root, { recursive: true, force: true });
    rmSync(cacheDir, { recursive: true, force: true });
  }
};
const wrongOnes = (r: ScanResult): Finding[] => r.findings.filter((f) => f.ruleId === WRONG_DOWNLOAD_RULE_ID);

test("the finding fails the scan, names lockfile, line and host, and holds no credential", async () => {
  const r = await scanOf({ "package-lock.json": npm3({ resolved: X }) });
  assert.equal(r.verdict, "fail");
  const [f, ...rest] = wrongOnes(r);
  assert.deepEqual([rest.length, f!.kind, f!.severity, f!.source], [0, "dependency", "high", "bf-sca"]);
  assert.deepEqual(f!.location, { path: "package-lock.json", startLine: 11 });
  assert.match(f!.title, /^a@1\.0\.0: .*\(files\.example\.test\)$/);
  assert.match(f!.description, /files\.example\.test\/old\.tgz/);
  assert.ok(!JSON.stringify(r).includes("hunter2"));
  assert.deepEqual(r.coverage.find((c) => c.scanner === "sca")!.notCompared, [{ path: "package-lock.json", name: "a", from: "files.example.test/old.tgz" }]);
});

test("an accepted address accepts no later one, and one address used twice is one finding", async () => {
  const ignored = { ".blackfortress.json": JSON.stringify({ ignores: [{ fingerprint: wrongOnes(await scanOf({ "package-lock.json": npm3({ resolved: X }) }))[0]!.fingerprint, reason: "our file server", expires: "2027-06-01" }] }) };
  assert.ok(DEFAULT_POLICY.ignores.length === 0);
  const again = await scanOf({ ...ignored, "package-lock.json": npm3({ resolved: X.replace("hunter2@", "changed@") }) });
  assert.ok(wrongOnes(again)[0]!.suppressed, "another credential is the same address");
  const later = await scanOf({ ...ignored, "package-lock.json": npm3({ resolved: X.replace("old", "new") }) });
  assert.equal(wrongOnes(later)[0]!.suppressed, undefined);
  const lock = JSON.parse(npm3({ resolved: X })) as { packages: Record<string, object> };
  lock.packages["node_modules/b"] = { version: "1.0.0" };
  lock.packages["node_modules/b/node_modules/a"] = lock.packages["node_modules/a"]!;
  const twice = wrongOnes(await scanOf({ "package-lock.json": JSON.stringify(lock, null, 2) }));
  assert.equal(twice.length, 1);
  assert.deepEqual([twice[0]!.location!.startLine, twice[0]!.otherLocations!.map((l) => l.startLine)], [11, [18]]);
});

test("nothing takes the finding for a published advisory", async () => {
  const before = await scanOf({ "package-lock.json": npm3({}) });
  const after = await scanOf({ "package-lock.json": npm3({ resolved: X }) });
  const own = wrongOnes(after);
  assert.equal(own.length, 1);
  assert.deepEqual(newlyPublishedAdvisories(own, before), [], "the package was there, the address was not");
  assert.deepEqual(toCycloneDx(after).vulnerabilities, []);
  assert.equal(toSarif(after).runs[0]!.tool.driver.rules.find((x) => x.id === WRONG_DOWNLOAD_RULE_ID)!.helpUri, undefined);
  assert.equal(after.inputs.prioritization?.exploited.findingsWithoutCve, undefined);
  const [plan] = planFixes(after, "/nonexistent");
  assert.equal(plan!.kind, "edit");
  assert.match(plan!.steps.join("\n"), /let the package manager write it again/);
  assert.match(selectGroups(after, {})[0]!.skip!, /downloads something else/);
});

test("reading addresses takes time linear in the lockfile", () => {
  const many = (n: number): string => JSON.stringify({ lockfileVersion: 3, packages: Object.fromEntries([["", {}], ...Array.from({ length: n }, (_, i) => [`node_modules/p${i}`, { version: "1.0.0", resolved: X }])]) }, null, 1);
  const long = [`https://e.test/${"a/-/".repeat(50_000)}a-1.0.0.tgz`, `https://e.test/a/-/a-${"0".repeat(200_000)}1.0.0.tgz`, `https://e.test/${"a-".repeat(100_000)}1.0.0.zip`, `https://e.test/${"o/a-".repeat(50_000)}`];
  const before = process.cpuUsage().user;
  assert.equal(read("package-lock.json", many(20_000)).wrongDownloads.length, 20_000);
  for (const url of long) {
    read("package-lock.json", npm3({ resolved: url }));
    read("package-lock.json", npm3({ version: `1.0.0-${"0.".repeat(100_000)}0`, resolved: url }));
    read("uv.lock", uv(url));
    read("composer.lock", composerLock({ dist: { type: "zip", url } }));
    read("composer.lock", composerLock({ version: `1${".0".repeat(100_000)}.1`, dist: { type: "zip", url } }));
  }
  assert.ok(process.cpuUsage().user - before < 6_000_000);
});
