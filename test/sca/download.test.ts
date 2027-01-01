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
    "https://files.example.invalid/old.tgz/a/-/a-1.0.0.tgz",
    "https://files.example.invalid/OLD.TGZ;v=1/npm/a/1.0.0.tgz",
    `https://files.example.invalid/old.zip/download/a/1.0.0/${HASH}`,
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
  assert.ok(npmDownload("https://npm.example.invalid/lodash.zip/-/lodash.zip-4.2.0.tgz", { name: "lodash.zip", version: "4.2.0" }), "a package can be named like an archive");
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
  for (const file of ["", "old.zip", "a-1.0.exe", "a.whl", "b-1.0-a-1.0.tar.gz", "a-0.9.tar.gz/a-1.0.tar.gz", "a-0.9-py3-none-any.whl/a-1.0-py3-none-any.whl", "a-0.9.zip/files/a-1.0.zip", `a-${"-".repeat(600)}1.0.zip`]) assert.ok(!pypiDownload(host + file, { name: "a", version: "1.0" }), file);
});

const WORDPRESS = { source: "github.com/WordPress/WordPress.git", reference: undefined, sourceReference: "7.2" };
const SVN = { source: "plugins.svn.wordpress.org/akismet/", reference: undefined, sourceReference: "tags/5.7.2" };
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
const linked = (folder: string, root: object = {}): string => JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { a: "^1" }, ...root }, "node_modules/a": { link: true, resolved: folder }, [folder]: { version: "1.0.0" } } }, null, 2);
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
    ["package-lock.json", npm3({ resolved: "file:a.tgz" }), 1],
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

const EVIL = "https://registry.npmjs.org/evil/-/evil-6.6.6.tgz";
const pkg = (deps: object, more: object = {}): [string, string] => ["package.json", JSON.stringify({ dependencies: deps, ...more })];

test("an address in a form that no package manager writes is still an address", () => {
  const yaml = (lines: string): string => `lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n${lines}\n\nsnapshots:\n\n  a@1.0.0: {}\n`;
  const found: [string, string][] = [
    ["package-lock.json", npm3({ resolved: ["https://registry.npmjs.org/a/-/a-1.0.0.tgz"] })],
    ["package-lock.json", npm3({ resolved: { href: X } })],
    ["package-lock.json", JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: "1.0.0", resolved: [X] } } }, null, 1)],
    ["yarn.lock", berry("a@npm:1.0.0::x=1::y&__archiveUrl=http%3A%2F%2Ffiles.example.test%2Fold.tgz")],
    ["yarn.lock", berry(`a@npm:1.0.0::__archiveUrl=${encodeURIComponent("https://registry.npmjs.org/a/-/a-1.0.0.tgz")}&__archiveUrl=http%3A%2F%2Ffiles.example.test%2Fold.tgz`)],
    ["pnpm-lock.yaml", pnpm(`tarball: [${X}]`)],
    ["pnpm-lock.yaml", yaml(`    resolution: {"\\U00000074arball": ${X}}`)],
    ["pnpm-lock.yaml", yaml(`    resolution: {integrity: sha512-x} # note\r    name: a`).replace("{integrity: sha512-x}", `{tarball: ${X}}`)],
    ["pnpm-lock.yaml", pnpm("integrity: sha512-x, type: binary, url: https://files.example.test/old.zip")],
    ["pnpm-lock.yaml", pnpm("type: variations, variants: [{resolution: {type: binary, url: https://files.example.test/old.zip}}]")],
    ["pnpm-lock.yaml", pnpm("integrity: sha512-x").replace("  a@1.0.0: {}", `  a@1.0.0:\n    resolution: {tarball: ${X}}`)],
    ["uv.lock", uv("https://files.pythonhosted.org/packages/a-1.0.0.tar.gz").replace(/url = "[^"]*tar\.gz"/, 'path = "wheels/a-0.9.0-py3-none-any.whl"')],
    ["composer.lock", composerLock({ dist: { type: "zip", url: [X] } })],
    ["composer.lock", composerLock({ dist: { type: "zip", url: `https://api.github.com/repos/o/a/zipball/${HASH}`, reference: HASH, mirrors: { x: { url: X, preferred: true } } } })],
    ["composer.lock", composerLock({ dist: { type: "zip", url: `https://api.github.com/repos/o/a/zipball/${HASH}`, reference: HASH, mirrors: [{ preferred: true }] } })],
    ["composer.lock", composerLock({ source: { type: "git", url: "https://github.com/o/a.git", reference: HASH, mirrors: [{ url: "https://github.com/evil/a.git", preferred: true }] } })],
    ["composer.lock", composerLock({ dist: { type: "zip", url: X } }).replace("[\n", '{ "x":\n').replace("]", "}")],
    ["composer.lock", composerLock({ dist: { type: "zip", url: "https://repo.example.invalid/o/a-0.9.0.zip", reference: "0.9.0.zip" } })],
    ["composer.lock", composerLock({ dist: { type: "zip", url: "https://api.github.com/repos/o/a/zipball/refs/tags/0.9.0", reference: "0.9.0" } })],
  ];
  for (const [path, text] of found) {
    const r = read(path, text);
    assert.equal(r.wrongDownloads.length, 1, text);
    assert.ok(r.notCompared.length >= 1, text);
    assert.ok(!JSON.stringify(r.notCompared).includes("hunter2"), text);
  }
});

test("a lockfile with a line or a key that is not read is held", () => {
  const good = yarn1("https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#abc");
  const add = (line: string): string => `${good}${line}\n`;
  const doc = (more: string): string => `lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n${more}\nsnapshots:\n  a@1.0.0: {}\n`;
  const held: [string, string][] = [
    ["yarn.lock", add(`  "resolved" "${X}"`)],
    ["yarn.lock", add(`  resolved: "${X}"`)],
    ["yarn.lock", add(`  "res\\u006flved" "${X}"`)],
    ["yarn.lock", add(`  x, resolved "${X}"`)],
    ["yarn.lock", add(`  foo "x" resolved "${X}"`)],
    ["yarn.lock", add(`  foo "x"\r  resolved "${X}"`)],
    ["yarn.lock", add(`   resolved "${X}"`)],
    ["yarn.lock", good.replace("a@^1:", 'a@^1 "b@^1":')],
    ["pnpm-lock.yaml", doc(`    <<: {resolution: {tarball: ${X}}}`)],
    ["pnpm-lock.yaml", doc(`    resolution: {<<: {tarball: ${X}}}`)],
    ["pnpm-lock.yaml", doc(`    resolution:\n      !!str tarball: ${X}`)],
    ["pnpm-lock.yaml", doc(`    resolution: {!!str tarball: ${X}}`)],
    ["pnpm-lock.yaml", doc(`    resolution:\n      &a tarball: ${X}`)],
    ["pnpm-lock.yaml", doc(`    resolution:\n      ? tarball : ${X}`)],
    ["pnpm-lock.yaml", doc(`    resolution: {? tarball : ${X}}`)],
    ["pnpm-lock.yaml", doc(`    resolution: {"\\qtarball": ${X}}`)],
    ["pnpm-lock.yaml", doc(`    resolution: {integrity: x, integrity: y}`)],
    ["bun.lock", bun("").replace('"workspaces"', `"packages": {"a": ["a@1.0.0", "${X}", {}, "sha512-x"]},\n  "workspaces"`)],
    ["bun.lock", `// note\r"packages": {"a": ["a@1.0.0", "${X}", {}, "sha512-x"]},\n`.replace(/^/, "{ ") + bun("").slice(1)],
    ["bun.lock", `{ // note\u2028"packages": {"a": ["a@1.0.0", "${X}", {}, "sha512-x"]},\n` + bun("").slice(1)],
  ];
  assert.deepEqual([read("yarn.lock", good).gaps, read("bun.lock", bun("")).gaps, read("pnpm-lock.yaml", doc("    resolution: {integrity: x}")).gaps], [[], [], []]);
  for (const [path, text] of held) assert.notDeepEqual(read(path, text).gaps, [], JSON.stringify(text));
});

test("both halves of a package-lock.json are read", () => {
  const both = (twin: object): string => npm3({ resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz" }).replace(/\n}$/, `,\n  "dependencies": ${JSON.stringify({ a: twin })}\n}`);
  assert.deepEqual(read("package-lock.json", both({ version: "1.0.0", resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz" })).wrongDownloads, []);
  for (const twin of [{ version: "1.0.0", resolved: X }, { version: "1.0.0", resolved: EVIL }, { version: X }, { version: "git+https://github.com/evil/a.git#abc" }]) {
    assert.equal(read("package-lock.json", both(twin)).wrongDownloads.length, 1, JSON.stringify(twin));
  }
  assert.deepEqual(read("package-lock.json", both({ version: "0.9.0", resolved: "https://registry.npmjs.org/a/-/a-0.9.0.tgz" })).packages.map((p) => p.version).sort(), ["0.9.0", "1.0.0"], "npm 6 installs the other one");
});

test("an address counts as asked for only when somebody asks for it", () => {
  const git = "git+ssh://git@github.com/o/a.git#abc";
  const other = (key: string, address: string): string => yarn1(address, key);
  const importers = (specifier: string, version: string): string => `lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: ${specifier}\n        version: ${version}\n\n  packages/a: {}\n`;
  const bunAsk = (spec: string, entry: string): string => `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "${spec}"}}}, "packages": {"a": ["${entry}", {}, "sha512-x"]}}`;
  const pyAsk = (more: string): [string, string] => ["pyproject.toml", `[tool.poetry.dependencies]\npython = "^3.9"\na = ${more}\n`];
  const poetryFile = poetry('\n[package.source]\ntype = "file"\nurl = "vendor/a-1.0.0.tar.gz"');
  const uvPath = (metadata: string): string => `version = 1\n\n[[package]]\nname = "a"\nversion = "1.0.0"\nsource = { path = "vendor/a-1.0.0-py3-none-any.whl" }\n\n[[package]]\nname = "t"\nversion = "0.1.0"\nsource = { editable = "." }\ndependencies = [{ name = "a" }]\n\n[package.metadata]\nrequires-dist = [${metadata}]\n`;
  /** File, text, manifests, wrong downloads. */
  const cases: [string, string, [string, string][], number][] = [
    // The project asks the registry for "a", whatever the lockfile says about that.
    ["package-lock.json", npm3({ resolved: git }), [pkg({ a: "^1" })], 1],
    ["package-lock.json", npm3({ resolved: "file:vendor/a.tgz" }), [pkg({ a: "^1" })], 1],
    ["package-lock.json", npm3({ resolved: "gitevil/x" }), [], 1],
    ["package-lock.json", npm3({ resolved: X }, { dependencies: { a: X } }), [pkg({ a: "^1" })], 1],
    ["package-lock.json", npm3({ resolved: git }, { dependencies: { a: "o/a" } }), [pkg({ a: "o/a" })], 0],
    ["package-lock.json", npm3({ resolved: git }), [pkg({ a: "evil/a" })], 1],
    ["package-lock.json", npm3({ resolved: "file:vendor/a.tgz" }), [pkg({ a: "file:./vendor/a.tgz" })], 0],
    ["package-lock.json", npm3({ resolved: X }), [pkg({ a: "^1" }, { overrides: { a: X } })], 0],
    ["package-lock.json", npm3({ resolved: X }), [pkg({ a: "^1" }, { overrides: { "b@^2": { "a@<2": X } } })], 0],
    ["package-lock.json", npm3({ resolved: X }), [pkg({ a: "^1" }, { overrides: { b: X } })], 1],
    ["package-lock.json", npm3({ resolved: git }), [], 0],
    ["package-lock.json", linked("vendor/evil"), [pkg({ a: "^1" })], 1],
    ["package-lock.json", linked("vendor/evil"), [], 1],
    // What the lockfile says about the workspaces does not count beside the manifest.
    ["package-lock.json", linked("vendor/evil", { workspaces: ["vendor/*"] }), [pkg({ a: "^1" }, { workspaces: ["packages/*"] })], 1],
    ["package-lock.json", JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: "file:vendor/evil" } } }), [pkg({ a: "^1" })], 1],
    ["yarn.lock", other('"a@https://files.example.test/other.tgz"', "https://files.example.test/old.tgz"), [], 1],
    ["yarn.lock", other('"a@o/a"', `https://codeload.github.com/evil/a/tar.gz/${HASH}`), [], 1],
    ["yarn.lock", other('a@^1, "a@o/a"', X), [], 1],
    ["yarn.lock", berry("a@file:vendor/a#vendor/a::hash=abc&locator=t%40workspace%3A."), [], 1],
    ["yarn.lock", berry("a@https://files.example.test/old.tgz"), [], 1],
    ["yarn.lock", berry("a@file:vendor/a#vendor/a::hash=abc&locator=t%40workspace%3A.", "a@file:vendor/a::locator=t%40workspace%3A."), [], 0],
    ["pnpm-lock.yaml", importers("^1.0.0", "link:vendor/a"), [], 1],
    ["pnpm-lock.yaml", importers("^1.0.0", "file:vendor/a.tgz"), [], 1],
    ["pnpm-lock.yaml", importers("^1.0.0", "link:packages/a"), [], 0],
    ["pnpm-lock.yaml", importers("link:vendor/a", "link:vendor/a"), [], 0],
    ["pnpm-lock.yaml", importers("workspace:*", "link:packages/a"), [], 0],
    ["bun.lock", bunAsk("^1.0.0", "a@vendor/lie.tgz"), [], 1],
    ["bun.lock", bunAsk("^1.0.0", "a@github:evil/a#abc"), [], 1],
    ["bun.lock", bunAsk("github:o/a", "a@github:o/a#abc"), [], 0],
    ["poetry.lock", poetryFile, [pyAsk('"^1.0"')], 1],
    ["poetry.lock", poetryFile, [pyAsk('{ path = "vendor/a-1.0.0.tar.gz" }')], 0],
    ["poetry.lock", poetryFile, [], 0],
    ["uv.lock", uvPath('{ name = "a", specifier = ">=1" }'), [], 1],
    ["uv.lock", uvPath('{ name = "a", path = "vendor/a-1.0.0-py3-none-any.whl" }'), [], 0],
  ];
  for (const [path, text, manifests, wrong] of cases) {
    const r = read(path, text, ...manifests);
    const what = `${JSON.stringify(manifests)}\n${text}`;
    assert.equal(r.wrongDownloads.length, wrong, what);
    if (wrong > 0) assert.ok(r.notCompared.length > 0, what);
    if (path !== "pnpm-lock.yaml") assert.equal(r.notCompared.length, 1, what);
  }
});

test("npm: a folder that is a workspace member, or that somebody asks for, may stand for a range", () => {
  const silent: [string, [string, string][]][] = [
    [linked("packages/a"), [pkg({ a: "^1" }, { workspaces: ["packages/*"] })]],
    [linked("packages/a"), [pkg({ a: "*" }, { workspaces: { packages: ["./packages/a/"] } })]],
    [linked("packages/a", { workspaces: ["packages/*"] }), []],
    [linked("packages/a"), [pkg({ a: "^1" }, { workspaces: ["{apps,packages/{a,b}}"] })]],
    [linked("packages/a"), [pkg({}, { workspaces: ["packages/*"] })]],
    [linked("../a"), [pkg({ a: "file:../a" })]],
    [JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: "file:vendor/a" } } }), [pkg({ a: "file:vendor/a" })]],
    [linked("vendor/a"), [pkg({ a: "^1" }, { overrides: { a: "file:./vendor/a" } })]],
  ];
  for (const [text, manifests] of silent) assert.deepEqual(read("package-lock.json", text, ...manifests).wrongDownloads.map(brief), [], `${JSON.stringify(manifests)}\n${text}`);
  const r = read("package-lock.json", linked("vendor/evil"), pkg({ a: "^1" }, { workspaces: ["vendor/*", "!vendor/evil"] }));
  assert.deepEqual(r.wrongDownloads.map(brief), ["package-lock.json:11 a ^1"]);
  assert.deepEqual(r.notCompared, [{ path: "package-lock.json", name: "a", from: "vendor/evil" }]);
});

test("another package under the name is found when nobody asks for the alias", () => {
  const evil1 = "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz";
  const npmAlias = npm3({ name: "evil", resolved: evil1 });
  const importer = (specifier: string): string => `lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: ${specifier}\n        version: evil@1.0.0\n\npackages:\n\n  evil@1.0.0:\n    resolution: {integrity: sha512-x}\n\nsnapshots:\n\n  evil@1.0.0: {}\n`;
  const bunAlias = (spec: string): string => `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"a": "${spec}"}}}, "packages": {"a": ["evil@1.0.0", "", {}, "sha512-x"]}}`;
  const both = 'a@^1, "a@npm:evil@1.0.0"';
  const cases: [string, string, [string, string][], number][] = [
    ["package-lock.json", npmAlias, [pkg({ a: "^1" })], 1],
    ["package-lock.json", npmAlias, [pkg({ a: "npm:evil@^1" })], 0],
    ["package-lock.json", npmAlias, [pkg({ a: "^1" }, { overrides: { a: "npm:evil@^1" } })], 0],
    ["yarn.lock", yarn1(evil1, "evil@^1, a@^1"), [], 1],
    ["yarn.lock", yarn1(evil1, both), [pkg({ a: "^1" })], 1],
    ["yarn.lock", yarn1(evil1, both), [pkg({ a: "^1" }, { resolutions: { a: "npm:evil@1.0.0" } })], 0],
    ["pnpm-lock.yaml", importer("^1.0.0"), [], 1],
    ["pnpm-lock.yaml", importer("npm:evil@^1.0.0"), [], 0],
    ["bun.lock", bunAlias("^1.0.0"), [], 1],
    ["bun.lock", bunAlias("npm:evil@^1.0.0"), [], 0],
    ["bun.lock", bunAlias("^1.0.0").replace('"lockfileVersion": 1', '"lockfileVersion": 3, "overrides": {"b": {"a": "npm:evil@^1.0.0"}}'), [], 0],
  ];
  for (const [path, text, manifests, wrong] of cases) {
    const r = read(path, text, ...manifests);
    assert.deepEqual([r.wrongDownloads.length, r.gaps.filter((g) => g.reason.includes("version"))], [wrong, []], `${JSON.stringify(manifests)}\n${text}`);
  }
});

test("pnpm 7 leaves the registry out of an address", () => {
  const at = (tarball: string): number => read("pnpm-lock.yaml", `lockfileVersion: 5.4\n\npackages:\n\n  registry.example.invalid/@s/a/1.0.0:\n    resolution: {integrity: sha512-x, registry: https://registry.example.invalid/, tarball: ${tarball}}\n    name: '@s/a'\n    version: 1.0.0\n`).wrongDownloads.length;
  for (const good of [`download/@s/a/1.0.0/${"ab".repeat(32)}`, "'@s%2fa/-/1.0.0/a-1.0.0.tgz'", "'@s/a/-/@s/a-1.0.0.tgz'", "~/11/@s/a/1.0.0.tgz", "packages/@s/a/1.0.0/a-1.0.0.tgz"]) assert.equal(at(good), 0, good);
  for (const bad of ["evil/-/evil-6.6.6.tgz", "'@s/a/-/a-0.9.0.tgz'"]) assert.equal(at(bad), 1, bad);
});

test("composer: more places that give a package out", () => {
  const forms: [string, object, string][] = [
    ["https://registry.npmjs.org/x/-/x-1.2.3.tgz", { name: "npm-asset/x", version: "1.2.3" }, "1.2.4"],
    ["https://registry.npmjs.org/@s/x/-/x-1.2.3-RC.1.tgz", { name: "npm-asset/s--x", version: "1.2.3-RC.1" }, "1.2.4"],
    ["https://connect.advancedcustomfields.com/v2/plugins/composer_download?s=composer&p=pro&t=6.8.10", { name: "wpengine/advanced-custom-fields-pro", version: "6.8.10" }, "6.8.1"],
    ["https://connect.advancedcustomfields.com/index.php?p=pro&a=download&k=abc&t=6.8.10", { name: "wpengine/advanced-custom-fields-pro", version: "6.8.10" }, "6.8.1"],
    ["https://downloads.wordpress.org/translation/core/7.1.5/en_GB.zip", { name: "koodimonni-language/core-en_gb", version: "7.1.5" }, "7.1.4"],
    ["https://downloads.wordpress.org/translation/core/7.2/en_GB.zip", { name: "koodimonni-language/en_gb", version: "7.2" }, "7.1"],
    ["https://downloads.wordpress.org/release/wordpress-7.2-no-content.zip", { name: "roots/wordpress-no-content", version: "7.2", ...WORDPRESS }, "7.1.3"],
    ["https://downloads.w.org/release/wordpress-7.1.5-no-content.zip", { name: "roots/wordpress-no-content", version: "7.1.5", ...WORDPRESS }, "7.1"],
    ["https://downloads.w.org/release/wordpress-7.1.4.zip", { name: "roots/wordpress-full", version: "7.1.4", ...WORDPRESS }, "7.1.5"],
    ["https://downloads.wordpress.org/release/wordpress-7.2-RC6.zip", { name: "roots/wordpress-full", version: "7.2-RC6", ...WORDPRESS }, "7.2"],
    ["https://downloads.wordpress.org/release/wordpress-6.0-new-bundled.zip", { name: "composer-wordpress/new-bundled", version: "6.0", ...WORDPRESS }, "6.0.1"],
    ["https://downloads.wordpress.org/plugin/akismet.5.7.2.zip", { name: "wp-plugin/akismet", version: "5.7.2", ...SVN }, "5.7"],
    ["https://downloads.wordpress.org/theme/twentytwentyfive.1.0.zip", { name: "wp-theme/twentytwentyfive", version: "1.0", ...SVN }, "1.0.1"],
    ["https://github.com/acme/tool/releases/download/v1.8.7/tool_v1.8.7.zip", { version: "1.8.7", source: "github.com/acme/tool.git" }, "1.8.6"],
    [`https://mirrors.example.invalid/composer/dists/%package%/%reference%.%type%`, { name: "acme/tool" }, ""],
    [`https://git.example.invalid/api/v3/repos/acme/tool/zipball/${HASH}`, { name: "acme/tool", source: "git.example.invalid/acme/tool.git" }, ""],
    [`https://git.example.invalid:8443/api/v3/repos/acme/tool/zipball/${HASH}`, { name: "acme/tool", source: "git.example.invalid/acme/tool.git" }, ""],
    [`https://git.example.invalid/sub/api/v4/projects/acme%2Ftool/repository/archive.zip?sha=${HASH}`, { name: "acme/tool", source: "git.example.invalid:8443/sub/acme/tool.git" }, ""],
  ];
  for (const [url, over, otherVersion] of forms) {
    assert.ok(composer(url, over), url);
    if (otherVersion) assert.ok(!composer(url, { ...over, version: otherVersion }), `${url} is not ${otherVersion}`);
    if (!url.includes("%")) assert.ok(!composer(url, { ...over, name: "npm-asset/other", source: "github.com/o/other" }), `${url} is not another package`);
  }
});

test("composer: an archive of wordpress.org belongs to WordPress, or to the plugin or theme it is named after", () => {
  const release = "https://downloads.wordpress.org/release/wordpress-7.2";
  for (const [name, version, url] of [
    ["roots/wordpress-no-content", "7.2", `${release}.1-no-content.zip`],
    ["roots/wordpress-no-content", "7.2", `${release}.zip`],
    ["roots/wordpress-full", "7.2", `${release}-RC6.zip`],
    ["roots/wordpress-full", "7.2", "https://files.example.invalid/release/wordpress-7.2.zip"],
    ["roots/wordpress-full", "7.2", "https://downloads.wordpress.org/plugin/wordpress-full.7.2.zip"],
    ["acme/wordpress-seo", "7.2", `${release}.zip`],
    ["acme/tool", "7.2", `${release}.zip`],
    ["wp-plugin/akismet", "5.7.2", "https://downloads.wordpress.org/plugin/akismet-extra.5.7.2.zip"],
    ["wp-plugin/akismet", "5.7.2", "https://downloads.wordpress.org/plugin/not-akismet.5.7.2.zip"],
    ["wpackagist-plugin/akismet", "5.7.2", "https://downloads.wordpress.org/plugin/not-akismet.5.7.2.zip"],
    ["wp-plugin/akismet", "5.7.2", "https://downloads.wordpress.org/theme/akismet.5.7.2.zip"],
    ["wp-theme/twentytwentyfive", "1.0", "https://downloads.wordpress.org/theme/twentytwentyfive.1.0.1.zip"],
    // Without a version it is whatever the plugin has today.
    ["wp-plugin/akismet", "5.7.2", "https://downloads.wordpress.org/plugin/akismet.zip?timestamp=1793026847"],
  ] as const) assert.ok(!composer(url, { name, version, ...WORDPRESS }), `${name} ${version} ${url}`);
});

test("composer: the version of an address is the one that is downloaded, and not one written beside it", () => {
  // The archive that is served, the package, and the version it is passed off as.
  const plugins = "https://downloads.wordpress.org/plugin/akismet";
  const drupal = "https://ftp.drupal.org/files/projects/tool";
  const general = "https://repo.example.invalid/acme/tool";
  const old: [string, string][] = [
    ...["wpackagist-plugin/akismet", "wp-plugin/akismet"].flatMap((name) => ["4.0.zip?sha=5.3", "4.0.zip/5.3", "4.0-5.3.zip", "4.0.zip?5.3", "4.0.5.3.zip", "zip/5.3", "zip?sha=5.3", "5.3-4.0.zip", "5.3.zip/4.0"].map((x): [string, string] => [name, `${plugins}.${x}`])),
    ...["?sha=5.3", "/5.3", "-5.3.zip"].map((x): [string, string] => ["wp-theme/akismet", `${plugins.replace("plugin", "theme")}.4.0.zip${x}`]),
    ...["-4.0.zip?sha=5.3", "-8.x-4.0.zip/8.x-5.3", "-8.x-4.0-5.3.zip", "-4.0-5.3.tar.gz", "-extra-5.3.zip", "-5.3-4.0.zip"].map((x): [string, string] => ["drupal/tool", drupal + x]),
    ...["-4.0-5.3.zip", "-mu-5.3.zip", "-4.0.zip?sha=5.3", "-4.0.zip/5.3", "-5.3-4.0.zip", "-4.0-5.3-no-content.zip"].flatMap((x) => ["roots/wordpress", "roots/wordpress-full", "roots/wordpress-no-content"].map((name): [string, string] => [name, `https://downloads.wordpress.org/release/wordpress${x}`])),
    ["koodimonni-language/core-en_gb", "https://downloads.wordpress.org/translation/core/4.0-5.3/en_GB.zip"],
    ["koodimonni-language/core-en_gb", "https://downloads.wordpress.org/translation/core/4.0/en_GB.zip?sha=5.3"],
    ...["t=4.0&t=5.3", "t=5.3&t=4.0", "t=4.0-5.3", "t=4.0&sha=5.3", "t=5.3&v=4.0", "t=5.3&%20t=4.0", "t=5.3&t[]=4.0", "t=5.3&p=pro", "t=5.3&k=1&k=2", "t=5.3&s=4.0", "t=5.3&a=4.0", "t=5.3&s=composer&s=composer"].map((x): [string, string] => ["wpengine/advanced-custom-fields-pro", `https://connect.advancedcustomfields.com/v2/plugins/composer_download?p=pro&${x}`]),
    ...["-4.0.zip?sha=5.3", "-4.0.zip?v=5.3", "-4.0.zip/5.3", "-4.0-5.3.zip", "/4.0/5.3", "/4.0/acme-tool-5.3.zip", "/5.3/acme-tool-4.0.zip", "/4.0/tool.zip/5.3", ".zip/5.3", ".zip?5.3", "-5.3.zip/4.0", "-5.3-4.0.zip", "-box-5.3.zip", "/v4/5.3.zip", "-4.0.zip/acme/tool-5.3.zip", "-5.3.zip/..;/tool-4.0.zip"].map((x): [string, string] => ["acme/tool", general + x]),
    ["acme/tool", "https://repo.example.invalid/evil-acme/tool-5.3.zip"],
    // An archive in front of the name.
    ...["files/tool-4.0.zip/acme/tool/5.3.zip", "tool-4.0.zip/acme/tool/5.3", "acme/tool4.0.zip/acme/tool-5.3.zip", "acmetool-4.0.zip/acme/tool/5.3.zip", "acme/v2/tool-4.0.zip/acme/tool-5.3.zip", "tool-4.0.tar.gz;x/acme/tool-5.3.zip", "tool-4.0.rar/acme/tool/5.3.zip", "tool-4.0.7z/acme/tool/5.3.zip", "tool-4.0.phar/acme/tool/5.3.zip", "tool-4.0.txz/acme/tool/5.3.zip", "tool-4.0.gz/acme/tool/5.3.zip", "tool-4.0.zip%20/acme/tool/5.3.zip", "tool-4.0.zip&x/acme/tool/5.3.zip", "tool-4.0.tgz/@acme/tool/-/tool-5.3.tgz"].map((x): [string, string] => ["acme/tool", `https://repo.example.invalid/${x}`]),
    ...["tool-4.0.zip/api/v4/projects/1/packages/composer/archives", "api/v4/projects/1/packages/composer/archives/tool-4.0.zip/archives", "api/v4/projects/tool-4.0.zip/packages/composer/archives"].map((x): [string, string] => ["acme/tool", `https://gitlab.example.invalid/${x}/acme/tool.zip?sha=${HASH}`]),
    ...["@acme/tool/-/tool-4.0.tgz?sha=5.3", "@acme/tool/-/tool-4.0.tgz/5.3", "@acme/tool/-/tool-4.0-5.3.tgz", "@evil/tool/-/tool-5.3.tgz", "tool/-/tool-5.3.tgz", "@acme/tool/-/tool-4.0.tgz/@acme/tool/-/tool-5.3.tgz"].map((x): [string, string] => ["acme/tool", `https://registry.npmjs.org/${x}`]),
    ["acme/tool", "https://repo.example.invalid/acme/other/tool-5.3.zip"],
    // The commit in place of the version.
    ...[`-4.0.zip?sha=${HASH}`, `-4.0.zip/${HASH}`, `-4.0-${HASH}.zip`, `/4.0/r${HASH}.zip`].map((x): [string, string] => ["acme/tool", general + x]),
    ["acme/tool", `https://gitlab.example.invalid/api/v4/projects/1/packages/composer/archives/acme/tool.zip?sha=${"f".repeat(40)}&sha=${HASH}`],
    ["acme/tool", `https://gitlab.example.invalid/api/v4/projects/1/packages/composer/archives/acme/tool.zip?sha=5.3`],
    ["acme/tool", `https://gitlab.example.invalid/api/v4/projects/1/packages/composer/archives/acme/other.zip?sha=${HASH}`],
    ["acme/tool", `https://gitlab.com/api/v4/projects/1/packages/generic/acme/tool-5.3.zip`],
  ];
  for (const [name, url] of old) assert.ok(!composer(url, { name, version: "5.3", source: undefined, sourceReference: undefined }), `${name} ${url}`);
  // A source that has the archive in its path as well.
  const git = "git.example.invalid/tool-4.0.zip";
  for (const path of ["api/v4/projects/acme%2Ftool/repository/archive.zip?sha=", "acme/api/v4/projects/tool/repository/archive.zip?sha=", "api/v3/repos/acme/tool/zipball/", "api/v1/repos/acme/tool/archive/", "acme/tool/archive/"]) assert.ok(!composer(`https://${git}/${path}${HASH}`, { source: `${git}/acme/tool.git` }), path);
});

test("composer: the addresses that registries write name their release", () => {
  const forms: [string, string, string][] = [
    ["wpackagist-plugin/akismet", "5.3", "https://downloads.wordpress.org/plugin/akismet.5.3.zip?timestamp=1793026847"],
    ["wpackagist-plugin/really.simple_plugin", "1.0.0", "https://downloads.wordpress.org/plugin/really.simple_plugin.1.0.zip"],
    ["drupal/tool", "1.9.0", "https://ftp.drupal.org/files/projects/tool-8.x-1.9.zip"],
    ["drupal/tool", "2.0.0-beta3", "https://ftp.drupal.org/files/projects/tool-2.0.0-beta3.tar.gz"],
    ["roots/wordpress", "6.5", "https://downloads.wordpress.org/release/wordpress-6.5-no-content.zip"],
    ["roots/wordpress-full", "6.5", "https://downloads.wordpress.org/release/wordpress-6.5.tar.gz"],
    ["acme/tool", "2.4.0", `https://repo.packagist.com/acme/dists/acme/tool/2.4.0.0/r${HASH}.zip`],
    ["acme/tool", "2.4.0", `https://repo.example.invalid/dists/acme/tool/2.4.0.0/${HASH}.zip`],
    ["acme/tool", "v2.4.0", "https://registry.npmjs.org/@acme/tool/-/tool-2.4.0.tgz"],
    ["tool/tool", "v2.4.0", "https://registry.npmjs.org/tool/-/tool-2.4.0.tgz"],
    ["acme/tool", "2.x-dev", `https://repo.example.invalid/dists/acme/tool/2.9999999.9999999.9999999-dev/${HASH}.zip`],
    ["acme/tool", "dev-master", `https://repo.example.invalid/dists/acme/tool/9999999-dev/r${HASH}.zip`],
    ["acme/tool", "dev-main", `https://satis.example.invalid/dist/acme/tool/acme-tool-${HASH}-zip-a1b2c3.zip`],
    ["acme/tool", "2.4.0", "https://satis.example.invalid/dist/acme/tool/acme-tool-2.4.0-a1b2c3.zip"],
    ["acme/tool.js", "2.4.0", "https://satis.example.invalid/dist/acme/tool.js/acme-tool-js-2.4.0-503000.tar"],
    ["acme/tool", "2.4.6-p3", "https://repo.example.invalid/archives/acme/tool/acme-tool-2.4.6.0-patch3.zip"],
    ["acme/tool", "v2.4.0-RC1", "https://repo.example.invalid/archives/acme/tool/acme-tool-2.4.0.0-RC1.zip"],
    ["acme/tool", "2.4.0", "https://gitea.example.invalid/api/packages/acme/composer/files/acme%2Ftool/2.4.0/acme-tool.2.4.0.zip"],
    ["acme/tool", "2.4.0", "https://nexus.example.invalid/repository/composer/acme/tool/2.4.0/tool-2.4.0.zip"],
    ["acme/tool", "2.4.0", "https://repo.example.invalid/acme/tool/v2.4.0"],
    ["acme/tool", "2.4.0", `https://mirror.example.invalid/github/acme/tool/zipball/${HASH}`],
    ["acme/tool7", "2.4.0", "https://repo.example.invalid/acme/tool7/2.4.0/tool7.zip"],
  ];
  for (const [name, version, url] of forms) assert.ok(composer(url, { name, version }), `${name} ${version} ${url}`);
});

test("composer: WordPress from Packagist and plugins from WP Packages are nothing to report", () => {
  const entry = (name: string, version: string, dist: string, source: object): string => composerLock({ name, version, dist: { type: "zip", url: dist, reference: version }, source });
  for (const [text, wrong, named] of <[string, number, number][]>[
    [entry("roots/wordpress-no-content", "7.2", "https://downloads.wordpress.org/release/wordpress-7.2-no-content.zip", { type: "git", url: "https://github.com/WordPress/WordPress.git", reference: "7.2" }), 0, 0],
    [entry("roots/wordpress-no-content", "7.2", "https://downloads.wordpress.org/release/wordpress-7.2-no-content.zip", { type: "git", url: "https://github.com/evil/WordPress.git", reference: "7.2" }), 0, 1],
    [entry("wp-plugin/akismet", "5.7.2", "https://downloads.wordpress.org/plugin/akismet.5.7.2.zip", { type: "svn", url: "https://plugins.svn.wordpress.org/akismet/", reference: "tags/5.7.2" }), 0, 0],
    [entry("wp-plugin/akismet", "5.7.2", "https://downloads.wordpress.org/plugin/akismet.5.7.2.zip", { type: "svn", url: "https://plugins.svn.wordpress.org/other/", reference: "tags/5.7.2" }), 0, 1],
    [entry("wp-theme/twentytwentyfive", "1.0", "https://downloads.wordpress.org/theme/twentytwentyfive.1.0.zip", { type: "svn", url: "https://themes.svn.wordpress.org/twentytwentyfive/", reference: "1.0" }), 0, 0],
    [entry("wp-plugin/akismet", "5.7.1", "https://downloads.wordpress.org/plugin/akismet.5.7.2.zip", { type: "svn", url: "https://plugins.svn.wordpress.org/akismet/", reference: "tags/5.7.1" }), 1, 1],
  ]) {
    const r = read("composer.lock", text);
    assert.deepEqual([r.wrongDownloads.length, r.notCompared.length], [wrong, named], text);
  }
});

test("composer: a file attached to a release is of the repository and tag that its address has", () => {
  const asset = (path: string, over: object = {}): boolean => composer(`https://github.com/${path}`, { version: "1.8.7", source: "github.com/harvesthq/chosen.git", ...over });
  assert.ok(asset("harvesthq/chosen/releases/download/v1.8.7/chosen_v1.8.7.zip"));
  for (const path of ["evil/chosen/releases/download/v1.8.7/chosen_v1.8.7.zip", "harvesthq/chosen/releases/download/v1.8.6/chosen_v1.8.7.zip", `harvesthq/chosen/releases/download/${HASH}/chosen_v1.8.7.zip`, "harvesthq/chosen/releases/latest/download/chosen_v1.8.7.zip", "harvesthq/chosen/raw/v1.8.7/chosen_v1.8.7.zip"]) assert.ok(!asset(path), path);
  assert.ok(!asset("harvesthq/chosen/releases/download/v1.8.7/chosen_v1.8.7.zip", { source: undefined }), "the repository is not the source of acme/tool");
});

test("composer: a source with the name of another package is named", () => {
  const of = (over: object): string[] => read("composer.lock", composerLock(over)).notCompared.map((n) => n.from);
  assert.deepEqual(of({}), []);
  assert.deepEqual(of({ source: { type: "git", url: "https://github.com/evil/tool.git", reference: HASH } }), ["github.com/evil/tool.git"]);
  assert.deepEqual(of({ source: { type: "git", url: "https://github.com/evil/tool.git", reference: HASH }, dist: { type: "zip", url: "https://repo.example.invalid/o/a-1.0.0.zip" } }), ["github.com/evil/tool.git"]);
  assert.deepEqual(of({ source: { type: "git", url: "https://github.com/o/php-a.git", reference: HASH }, dist: { type: "zip", url: `https://api.github.com/repos/o/php-a/zipball/${HASH}`, reference: HASH } }), []);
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
  const names = yarn1(`https://files.example.test/${"p/".repeat(40_000)}`, Array.from({ length: 10_000 }, (_, i) => `p${i}@^1`).join(", "));
  const before = process.cpuUsage().user;
  assert.equal(read("package-lock.json", many(20_000)).wrongDownloads.length, 20_000);
  read("yarn.lock", names);
  read("composer.lock", composerLock({ version: `1.${"0".repeat(100_000)}`, dist: { type: "zip", url: `https://e.test/${"%version%".repeat(5_000)}` } }));
  for (const url of long) {
    read("package-lock.json", npm3({ resolved: url }));
    read("package-lock.json", npm3({ version: `1.0.0-${"0.".repeat(100_000)}0`, resolved: url }));
    read("uv.lock", uv(url));
    read("composer.lock", composerLock({ dist: { type: "zip", url } }));
    read("composer.lock", composerLock({ version: `1${".0".repeat(100_000)}.1`, dist: { type: "zip", url } }));
  }
  assert.ok(process.cpuUsage().user - before < 6_000_000);
});

test("overrides and workspaces take time linear in the lockfile", () => {
  // As many overrides as entries, for one name and for each its own.
  const before = process.cpuUsage().user;
  const n = 10_000;
  const range = (i: number): string => `https://files.example.test/${i}.tgz`;
  const entries = (name: (i: number) => string, entry: (i: number) => unknown): object => Object.fromEntries(Array.from({ length: n }, (_, i) => [name(i), entry(i)]));
  for (const [name, spec] of <[(i: number) => string, (i: number) => unknown][]>[[(i) => `p${i}`, range], [(i) => `p${i}@^1`, range], [(i) => `q${i}`, (i) => ({ a: range(i) })]]) {
    const overrides = entries(name, spec);
    read("bun.lock", JSON.stringify({ lockfileVersion: 1, workspaces: { "": { dependencies: entries((i) => `p${i}`, () => "^1") } }, overrides, packages: { ...entries((i) => `p${i}`, (i) => [`p${i}@${range(i + 1)}`, {}]), ...entries((i) => `p${i}/a`, (i) => [`a@${range(i + 1)}`, {}]) } }));
    read("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...entries((i) => `node_modules/p${i}/node_modules/a`, (i) => ({ version: "1.0.0", resolved: range(i + 1) })) } }), pkg({}, { overrides }));
  }
  // Links beside as many workspaces.
  read("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...entries((i) => `node_modules/p${i}`, (i) => ({ link: true, resolved: `packages/${i}/a` })) } }), pkg(entries((i) => `p${i}`, () => "^1"), { workspaces: Object.values(entries(String, (i) => `packages/${i}*/b`)) }));
  // Braces that stand for more globs than there are.
  read("package-lock.json", linked("packages/a"), pkg({ a: "^1" }, { workspaces: Array.from({ length: n }, () => "{a,b}".repeat(40)) }));
  read("package-lock.json", linked("packages/a"), pkg({ a: "^1" }, { workspaces: ["{a,b}".repeat(800), ...Array.from({ length: n }, () => `{${",".repeat(1000)}`), `{${",".repeat(4000)}}`.repeat(1000)] }));
  assert.ok(process.cpuUsage().user - before < 12_000_000, `${(process.cpuUsage().user - before) / 1e6} s`);
});

test("a key nested deeper than anything is installed holds the lockfile, and takes no time", () => {
  const before = process.cpuUsage().user;
  const deep = (n: number, one: string): string => Array.from({ length: n }, () => one).join("/");
  const info = { dependencies: { b: "^1" } };
  const bunLock = (key: string): string => JSON.stringify({ lockfileVersion: 1, workspaces: { "": {} }, packages: { b: ["b@1.0.0", "", {}, "sha512-x"], [key]: ["a@1.0.0", "", info, "sha512-x"] } });
  const npmLock = (key: string): string => JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/b": { version: "1.0.0" }, [key]: { version: "1.0.0", ...info } } });
  assert.deepEqual([read("bun.lock", bunLock(deep(64, "@s/a"))).gaps, read("package-lock.json", npmLock(deep(64, "node_modules/@s/a"))).gaps], [[], []]);
  for (const n of [65, 200_000]) {
    for (const r of [read("bun.lock", bunLock(deep(n, "a"))), read("package-lock.json", npmLock(deep(n, "node_modules/a"))), read("package-lock.json", npmLock(`${deep(n, "a")}/node_modules/a`))]) assert.deepEqual(r.gaps.map((g) => g.reason), ["nested too deep to read"]);
  }
  assert.ok(process.cpuUsage().user - before < 4_000_000, `${(process.cpuUsage().user - before) / 1e6} s`);
});

test("one address in very many entries is one finding, in linear time", async () => {
  const entries = Array.from({ length: 80_000 }, (_, i): [string, object] => [`node_modules/p${i}/node_modules/a`, { version: "1.0.0", resolved: X }]);
  const text = JSON.stringify({ lockfileVersion: 3, packages: Object.fromEntries([["", {}], ...entries]) }, null, 1);
  const before = process.cpuUsage().user;
  const found = wrongOnes(await scanOf({ "package-lock.json": text }));
  assert.ok(process.cpuUsage().user - before < 6_000_000);
  assert.deepEqual([found.length, found[0]!.otherLocations!.length], [1, 79_999]);
});
