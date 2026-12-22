// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { lockfileKind, normalizePyPIName, parseLockfiles, parsePnpmKey, stripJsonc } from "../../src/sca/lockfiles.js";
import { loadFixtureFiles, memFile } from "./helpers.js";

/** "name@version" plus " direct" / " transitive" and a path when known. */
function summary(dir: string): { list: string[]; unresolved: number; errors: string[] } {
  const r = parseLockfiles(loadFixtureFiles(dir));
  const list = r.packages.map((p) => {
    let s = `${p.ecosystem}:${p.name}@${p.version}`;
    if (p.direct === true) s += " direct";
    if (p.direct === false) s += " transitive";
    if (p.path) s += " via " + p.path.join(">");
    return s;
  });
  return { list, unresolved: r.unresolved, errors: r.errors };
}

test("lockfileKind recognises every supported file", () => {
  const cases: [string, string | null][] = [
    ["a/package-lock.json", "npm"],
    ["npm-shrinkwrap.json", "npm"],
    ["pnpm-lock.yaml", "pnpm"],
    ["x/yarn.lock", "yarn"],
    ["bun.lock", "bun"],
    ["requirements.txt", "requirements"],
    ["requirements-dev.txt", "requirements"],
    ["Pipfile.lock", "pipfile"],
    ["poetry.lock", "poetry"],
    ["uv.lock", "uv"],
    ["go.mod", "gomod"],
    ["go.sum", "gosum"],
    ["Cargo.lock", "cargo"],
    ["Gemfile.lock", "gemfile"],
    ["composer.lock", "composer"],
    ["package.json", null],
    ["bun.lockb", null],
  ];
  for (const [p, k] of cases) assert.equal(lockfileKind(p), k, p);
});

test("package-lock.json v3 with direct flags, nested path, alias, link and git", () => {
  const s = summary("npm-v3");
  assert.deepEqual(s.errors, []);
  assert.deepEqual(s.list, [
    "npm:@types/node@20.11.30 transitive",
    "npm:body-parser@1.19.0 transitive",
    "npm:express@4.17.1 direct",
    "npm:lodash@4.17.15 direct",
    "npm:qs@6.7.0 transitive via express>qs",
    "npm:string-width@4.2.3 transitive",
    "npm:typescript@5.4.5 direct",
  ]);
  assert.equal(s.unresolved, 3);
});

test("npm-shrinkwrap.json v1 with nested dependencies and npm: alias", () => {
  const s = summary("npm-v1");
  assert.deepEqual(s.list, [
    "npm:left-pad@1.3.0 direct",
    "npm:minimist@0.0.8 transitive via mkdirp>minimist",
    "npm:minimist@1.2.0 direct",
    "npm:mkdirp@0.5.1 transitive",
  ]);
  assert.equal(s.unresolved, 1);
});

test("pnpm-lock.yaml v5.4", () => {
  const s = summary("pnpm-v5");
  assert.deepEqual(s.list, [
    "npm:@babel/runtime@7.12.0 transitive",
    "npm:lodash@4.17.15 direct",
    "npm:react@17.0.2 transitive",
    "npm:react-dom@17.0.2 direct",
  ]);
  assert.equal(s.unresolved, 2);
});

test("pnpm-lock.yaml v6", () => {
  const s = summary("pnpm-v6");
  assert.deepEqual(s.list, ["npm:@babel/traverse@7.20.0 direct", "npm:axios@0.21.1 direct", "npm:follow-redirects@1.14.0 transitive"]);
  assert.equal(s.unresolved, 0);
});

test("pnpm-lock.yaml v9 with importers and workspace link", () => {
  const s = summary("pnpm-v9");
  assert.deepEqual(s.list, [
    "npm:bufferutil@4.0.8 transitive",
    "npm:lru-cache@6.0.0 transitive",
    "npm:nanoid@3.1.30 direct",
    "npm:semver@7.5.1 direct",
    "npm:ws@8.17.0 direct",
  ]);
  assert.equal(s.unresolved, 1);
});

test("parsePnpmKey handles every key form", () => {
  assert.deepEqual(parsePnpmKey("/lodash/4.17.15", 5), { name: "lodash", version: "4.17.15" });
  assert.deepEqual(parsePnpmKey("/@babel/core/7.0.0_supports-color@5.5.0", 5), { name: "@babel/core", version: "7.0.0" });
  assert.deepEqual(parsePnpmKey("/@babel/core@7.0.0(supports-color@5.5.0)", 6), { name: "@babel/core", version: "7.0.0" });
  assert.deepEqual(parsePnpmKey("ws@8.17.0(bufferutil@4.0.8)", 9), { name: "ws", version: "8.17.0" });
  assert.equal(parsePnpmKey("github.com/a/b/0123", 5), null);
  assert.equal(parsePnpmKey("thing@https://codeload.github.com/a/b/tar.gz/0123", 9), null);
});

test("yarn.lock v1 with aliases, file and git entries", () => {
  const s = summary("yarn-v1");
  assert.deepEqual(s.list, [
    "npm:@babel/code-frame@7.12.13 direct",
    "npm:@babel/highlight@7.13.10 transitive",
    "npm:left-pad@1.3.0 direct",
    "npm:minimist@1.2.5 direct",
  ]);
  assert.equal(s.unresolved, 2);
});

test("yarn.lock berry with workspace and patch: protocol", () => {
  const s = summary("yarn-berry");
  assert.deepEqual(s.errors, []);
  assert.deepEqual(s.list, ["npm:lodash@4.17.20 direct", "npm:path-parse@1.0.6 transitive", "npm:resolve@1.20.0 direct"]);
  assert.equal(s.unresolved, 1);
});

test("bun.lock text format with comments and trailing commas", () => {
  const s = summary("bun");
  assert.deepEqual(s.list, ["npm:jsonwebtoken@8.5.1 direct", "npm:jws@3.2.2 transitive", "npm:ms@2.1.3 transitive via jsonwebtoken>ms"]);
  assert.equal(s.unresolved, 1);
});

test("stripJsonc keeps comment-like text inside strings", () => {
  assert.deepEqual(JSON.parse(stripJsonc('{"a": "x // y", /* c */ "b": [1,2,],}')), { a: "x // y", b: [1, 2] });
});

test("requirements*.txt pins and Pipfile.lock", () => {
  const s = summary("python");
  assert.deepEqual(s.list, [
    "PyPI:black@22.3.0",
    "PyPI:jinja2@2.10.1",
    "PyPI:werkzeug@0.15.3",
    "PyPI:pytest@7.0.0rc1 direct",
    "PyPI:django@3.2.0 direct",
    "PyPI:pyyaml@5.3.1 direct",
    "PyPI:requests@2.25.0 direct",
    "PyPI:zope-interface@5.4.0 direct",
  ]);
  // flask>=2.0 (unpinned), the -e git line, and the git entry in Pipfile.lock
  assert.equal(s.unresolved, 3);
});

test("poetry.lock with pyproject.toml direct dependencies", () => {
  const s = summary("poetry");
  assert.deepEqual(s.list, ["PyPI:pytest@7.0.0 direct", "PyPI:typing-extensions@4.1.1 transitive", "PyPI:urllib3@1.26.4 direct"]);
  assert.equal(s.unresolved, 1);
});

test("uv.lock with editable root", () => {
  const s = summary("uv");
  assert.deepEqual(s.list, ["PyPI:certifi@2022.12.7 direct", "PyPI:idna@3.6 transitive", "PyPI:requests@2.31.0 direct"]);
  assert.equal(s.unresolved, 2);
});

test("go.mod with indirect markers, replace directives and quoted paths; go.sum ignored beside it", () => {
  const s = summary("go");
  assert.deepEqual(s.list, [
    "Go:github.com/example/quoted-fork@v1.2.4 direct",
    "Go:github.com/gin-gonic/gin@v1.7.0 direct",
    "Go:github.com/sirupsen/logrus@v1.8.1 direct",
    "Go:golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110 transitive",
    "Go:golang.org/x/text@v0.3.5 transitive",
  ]);
  assert.equal(s.unresolved, 1);
});

test("go.sum alone keeps the highest version per module", () => {
  const s = summary("gosum-only");
  assert.deepEqual(s.list, ["Go:github.com/pkg/errors@v0.9.1"]);
});

test("Cargo.lock with root package, sparse registry and git source", () => {
  const s = summary("cargo");
  assert.deepEqual(s.list, ["crates.io:memchr@2.4.0 transitive", "crates.io:regex@1.5.4 direct", "crates.io:smallvec@1.6.0 direct"]);
  // root crate, local-helper and the git crate
  assert.equal(s.unresolved, 3);
});

test("Gemfile.lock with GIT, PATH and platform suffixes", () => {
  const s = summary("ruby");
  assert.deepEqual(s.list, [
    "RubyGems:actionpack@6.1.0 direct",
    "RubyGems:nokogiri@1.11.0 direct",
    "RubyGems:racc@1.5.2 transitive",
    "RubyGems:rack@2.2.3 transitive",
    "RubyGems:rails-html-sanitizer@1.4.0.rc1 transitive",
  ]);
  assert.equal(s.unresolved, 2);
});

test("composer.lock with composer.json direct dependencies", () => {
  const s = summary("composer");
  assert.deepEqual(s.list, [
    "Packagist:guzzlehttp/guzzle@7.4.0 direct",
    "Packagist:guzzlehttp/psr7@2.1.0 transitive",
    "Packagist:phpunit/phpunit@9.5.10 direct",
    "Packagist:symfony/http-kernel@5.4.0 direct",
  ]);
  assert.equal(s.unresolved, 1);
});

test("PEP 503 name normalization", () => {
  assert.equal(normalizePyPIName("Typing_Extensions"), "typing-extensions");
  assert.equal(normalizePyPIName("zope.interface"), "zope-interface");
  assert.equal(normalizePyPIName("Foo__Bar-.baz"), "foo-bar-baz");
});

test("malformed lockfiles are reported as errors, not thrown", () => {
  const r = parseLockfiles([
    memFile("bad/package-lock.json", "{ not json"),
    memFile("bad/Cargo.lock", "[[package]\nname = 1"),
    memFile("bad/pnpm-lock.yaml", "a: b\n   c: d\n"),
    memFile("ok/requirements.txt", "six==1.16.0\n"),
  ]);
  assert.equal(r.errors.length, 3);
  assert.ok(r.errors.every((e) => e.startsWith("bad/")));
  assert.deepEqual(r.packages.map((p) => p.name), ["six"]);
});

test("requirements layouts: requirements/ dir, dev-/test- prefixes, and -r includes", () => {
  for (const p of ["requirements/base.txt", "dev-requirements.txt", "test_requirements.txt", "requirements.in.txt", "a/requirements/prod.txt"]) assert.equal(lockfileKind(p), "requirements", p);
  for (const p of ["notes.txt", "requirementsx.txt", "docs/requirements.md"]) assert.equal(lockfileKind(p), null, p);
  const r = parseLockfiles([
    memFile("requirements.txt", "-r requirements/base.txt\n-r common.txt\n-r ../escape.txt\n-r requirements.txt\n"),
    memFile("requirements/base.txt", "Django==3.2.0\n"),
    memFile("dev-requirements.txt", "PyYAML==5.3\n"),
    memFile("test-requirements.txt", "--requirement=common.txt\nJinja2==2.11.2\n"),
    memFile("common.txt", "requests==2.19.0\n-r common.txt\n"),
  ]);
  const got = r.packages.map((p) => `${p.manifest}:${p.name}@${p.version}`).sort();
  assert.deepEqual(got, [
    "dev-requirements.txt:pyyaml@5.3",
    "requirements.txt:requests@2.19.0",
    "requirements/base.txt:django@3.2.0",
    "test-requirements.txt:jinja2@2.11.2",
    "test-requirements.txt:requests@2.19.0",
  ]);
});

test("legacy go.mod (go < 1.17) merges transitive modules from go.sum", () => {
  const gomod = "module example.com/app\n\ngo 1.16\n\nrequire github.com/gin-gonic/gin v1.6.0\n";
  const gosum = [
    "github.com/gin-gonic/gin v1.6.0 h1:abc=",
    "github.com/gin-gonic/gin v1.6.0/go.mod h1:abc=",
    "golang.org/x/sys v0.0.0-20190222072716-a9d3bda3a223/go.mod h1:x=",
    "golang.org/x/sys v0.0.0-20200116001909-b77594299b42 h1:x=",
    "golang.org/x/sys v0.0.0-20200116001909-b77594299b42/go.mod h1:x=",
  ].join("\n");
  const legacy = parseLockfiles([memFile("go.mod", gomod), memFile("go.sum", gosum)]);
  assert.deepEqual(legacy.packages.map((p) => `${p.name}@${p.version} ${p.direct}`), ["github.com/gin-gonic/gin@v1.6.0 true", "golang.org/x/sys@v0.0.0-20200116001909-b77594299b42 false"]);
  assert.deepEqual(legacy.lockfiles, ["go.mod"]);
  const modern = parseLockfiles([memFile("go.mod", gomod.replace("go 1.16", "go 1.21")), memFile("go.sum", gosum)]);
  assert.deepEqual(modern.packages.map((p) => p.name), ["github.com/gin-gonic/gin"]);
});

test("composer.lock license arrays become SPDX expressions", () => {
  const lock = { packages: [{ name: "acme/agpl-lib", version: "1.2.0", license: ["AGPL-3.0-only"] }, { name: "acme/dual", version: "v2.0.0", license: ["MIT", "GPL-2.0-or-later"] }], "packages-dev": [{ name: "acme/none", version: "1.0.0" }] };
  const r = parseLockfiles([memFile("composer.lock", JSON.stringify(lock))]);
  assert.deepEqual(r.packages.map((p) => `${p.name}=${p.license ?? "?"}`), ["acme/agpl-lib=AGPL-3.0-only", "acme/dual=MIT OR GPL-2.0-or-later", "acme/none=?"]);
});

test("npm workspace members' dependencies are direct", () => {
  const lock = {
    lockfileVersion: 3,
    packages: {
      "": { name: "root", workspaces: ["packages/*"], devDependencies: { minimist: "1.2.0" } },
      "packages/a": { name: "a", version: "1.0.0", dependencies: { lodash: "4.17.15", ms: "2.0.0" } },
      "node_modules/a": { resolved: "packages/a", link: true },
      "node_modules/lodash": { version: "4.17.15" },
      "node_modules/minimist": { version: "1.2.0", dev: true },
      "node_modules/ms": { version: "2.1.3" },
      "packages/a/node_modules/ms": { version: "2.0.0" },
      "node_modules/debug": { version: "4.3.4" },
    },
  };
  const r = parseLockfiles([memFile("package-lock.json", JSON.stringify(lock))]);
  const d = Object.fromEntries(r.packages.map((p) => [`${p.name}@${p.version}`, p.direct]));
  assert.equal(d["lodash@4.17.15"], true);
  assert.equal(d["ms@2.0.0"], true);
  assert.equal(d["minimist@1.2.0"], true);
  assert.equal(d["debug@4.3.4"], false);
});
