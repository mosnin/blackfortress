// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { discoverFiles, isGitignored, isLockfileName, isLockfilePath, parseGitignore } from "../src/discover.js";
import type { UnreadFile, WithheldFile } from "../src/model.js";
import { DEFAULT_POLICY, type Policy } from "../src/policy.js";
import { lockfileKind } from "../src/sca/lockfiles.js";

function tree(files: Record<string, string | Buffer>): string {
  const root = mkdtempSync(join(tmpdir(), "bf-discover-"));
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, ...rel.split("/"));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return root;
}

function policy(over: Partial<Policy> = {}): Policy {
  return { ...structuredClone(DEFAULT_POLICY), ...over };
}

function paths(root: string, p: Policy = policy()): string[] {
  return discoverFiles(root, p).map((f) => f.path);
}

test("gitignore: unanchored name matches at any depth", () => {
  const rules = parseGitignore("*.log\nsecret.txt\n", "");
  assert.equal(isGitignored(rules, "a.log", false), true);
  assert.equal(isGitignored(rules, "x/y/a.log", false), true);
  assert.equal(isGitignored(rules, "x/secret.txt", false), true);
  assert.equal(isGitignored(rules, "x/secret.txt.bak", false), false);
});

test("gitignore: anchored patterns only match from the .gitignore directory", () => {
  const rules = parseGitignore("/top.txt\nsub/inner.txt\n", "");
  assert.equal(isGitignored(rules, "top.txt", false), true);
  assert.equal(isGitignored(rules, "a/top.txt", false), false);
  assert.equal(isGitignored(rules, "sub/inner.txt", false), true);
  assert.equal(isGitignored(rules, "a/sub/inner.txt", false), false);
});

test("gitignore: directory-only patterns do not match files", () => {
  const rules = parseGitignore("cache/\n", "");
  assert.equal(isGitignored(rules, "cache", true), true);
  assert.equal(isGitignored(rules, "a/cache", true), true);
  assert.equal(isGitignored(rules, "cache", false), false);
});

test("gitignore: negation, last match wins, comments and escapes", () => {
  const rules = parseGitignore("# comment\n*.env\n!example.env\n\\#hash\n\n", "");
  assert.equal(isGitignored(rules, "prod.env", false), true);
  assert.equal(isGitignored(rules, "example.env", false), false);
  assert.equal(isGitignored(rules, "#hash", false), true);
  assert.equal(isGitignored(rules, "# comment", false), false);
});

test("gitignore: double star forms and character classes", () => {
  const rules = parseGitignore("**/logs\nfoo/**/bar.txt\nout/**\nfile[0-9].txt\n", "");
  assert.equal(isGitignored(rules, "logs", true), true);
  assert.equal(isGitignored(rules, "a/b/logs", true), true);
  assert.equal(isGitignored(rules, "foo/bar.txt", false), true);
  assert.equal(isGitignored(rules, "foo/a/b/bar.txt", false), true);
  assert.equal(isGitignored(rules, "out/x/y.js", false), true);
  assert.equal(isGitignored(rules, "out", true), false);
  assert.equal(isGitignored(rules, "file7.txt", false), true);
  assert.equal(isGitignored(rules, "fileA.txt", false), false);
});

test("gitignore: nested files apply relative to their directory and override parents", () => {
  const rules = [...parseGitignore("*.tmp\n", ""), ...parseGitignore("!keep.tmp\n/local.txt\n", "pkg")];
  assert.equal(isGitignored(rules, "pkg/keep.tmp", false), false);
  assert.equal(isGitignored(rules, "pkg/other.tmp", false), true);
  assert.equal(isGitignored(rules, "keep.tmp", false), true);
  assert.equal(isGitignored(rules, "pkg/local.txt", false), true);
  assert.equal(isGitignored(rules, "pkg/deeper/local.txt", false), false);
  assert.equal(isGitignored(rules, "local.txt", false), false);
});

test("discoverFiles: walks, sorts, honours root and nested .gitignore", () => {
  const root = tree({
    ".gitignore": "*.log\nignored-dir/\n",
    "b.js": "b",
    "a.js": "a",
    "debug.log": "x",
    "ignored-dir/x.js": "x",
    "pkg/.gitignore": "secret.js\n!keep.log\n",
    "pkg/secret.js": "s",
    "pkg/main.js": "m",
    "pkg/keep.log": "k",
  });
  try {
    assert.deepEqual(paths(root), [".gitignore", "a.js", "b.js", "pkg/.gitignore", "pkg/keep.log", "pkg/main.js"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("discoverFiles: built-in skip dirs and policy excludes", () => {
  const root = tree({
    "src/a.ts": "a",
    "node_modules/x/index.js": "x",
    ".git/config": "c",
    "dist/out.js": "o",
    "vendor/v.go": "v",
    ".blackfortress/cache/q.json": "{}",
    "docs/readme.md": "d",
    "src/gen/big.ts": "g",
  });
  try {
    assert.deepEqual(paths(root, policy({ exclude: ["docs/**", "src/gen"] })), ["src/a.ts"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("discoverFiles: binary and oversized files are skipped", () => {
  const root = tree({
    "text.txt": "hello",
    "img.bin": Buffer.from([0x89, 0x50, 0x00, 0x01]),
    "huge.txt": Buffer.alloc(2 * 1024 * 1024 + 1, 0x61),
  });
  try {
    assert.deepEqual(paths(root), ["text.txt"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("discoverFiles: symlinks are never followed", () => {
  const outside = tree({ "outside-secret.txt": "nope" });
  const root = tree({ "real.txt": "r" });
  try {
    symlinkSync(join(outside, "outside-secret.txt"), join(root, "link.txt"));
    symlinkSync(outside, join(root, "linkdir"), "dir");
    assert.deepEqual(paths(root), ["real.txt"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test("discoverFiles: lockfiles are kept even when gitignored, also inside ignored dirs", () => {
  const root = tree({
    ".gitignore": "package-lock.json\nrequirements.txt\nsub/\n",
    "package-lock.json": "{}",
    "requirements.txt": "flask==2.0.0\n",
    "sub/Cargo.lock": "# lock\n",
    "sub/other.rs": "fn main() {}",
  });
  try {
    assert.deepEqual(paths(root), [".gitignore", "package-lock.json", "requirements.txt", "sub/Cargo.lock"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("discoverFiles: read() returns content lazily", () => {
  const root = tree({ "a.txt": "content-a" });
  try {
    const [f] = discoverFiles(root, policy());
    assert.ok(f);
    assert.equal(f.size, 9);
    assert.equal(f.read(), "content-a");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("isLockfileName", () => {
  assert.equal(isLockfileName("yarn.lock"), true);
  assert.equal(isLockfileName("requirements-dev.txt"), true);
  assert.equal(isLockfileName("notes.txt"), false);
});

test("isLockfilePath and the sca parsers agree on what a lockfile is", () => {
  const names = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "Pipfile.lock", "poetry.lock", "uv.lock", "go.mod", "go.sum", "Cargo.lock", "Gemfile.lock", "gems.locked", "composer.lock", "requirements.txt", "dev-requirements.txt", "requirements/base.txt", "a/requirements/x/y.txt", "notes.txt", "package.json", "bun.lockb"];
  for (const n of names) assert.equal(isLockfilePath(n), lockfileKind(n) !== null, n);
});

test("discoverFiles: unread lockfiles are listed with a reason, stand-ins are not", () => {
  const root = tree({
    "a/go.mod": "module a\n",
    "a/go.sum": Buffer.from([0]),
    "b/bun.lock": "{}",
    "b/bun.lockb": Buffer.from([0]),
    "old/requirements/base.txt": "flask==1.0\n",
    "old/vendor/yarn.lock": "",
    "old/node_modules/x/yarn.lock": "",
    "old/notes.txt": "n",
    "vendor/x/Cargo.lock": "",
    "vendor/x/lib.rs": "",
    "vendor/node_modules/y/yarn.lock": "",
  });
  const run = (p: Policy, tracked: ReadonlySet<string> | null): { files: string[]; unread: UnreadFile[] } => {
    const unread: UnreadFile[] = [];
    return { files: discoverFiles(root, p, { unread, tracked }).map((f) => f.path), unread };
  };
  try {
    const p = policy({ exclude: ["old"] });
    const r = run(p, null);
    assert.deepEqual(r.files, ["a/go.mod", "b/bun.lock", "vendor/x/Cargo.lock"]);
    assert.deepEqual(r.unread.map((u) => u.path), ["old/requirements/base.txt", "old/vendor/yarn.lock"]);
    assert.ok(r.unread.every((u) => u.reason === "excluded by policy"));
    // With git, what is not tracked under a skipped directory does not count, and a submodule's lockfiles do.
    const g = run(p, new Set(["a/go.mod", "old/requirements/base.txt", "vendor/x"]));
    assert.deepEqual(g.files, ["a/go.mod", "b/bun.lock", "vendor/x/Cargo.lock"]);
    assert.deepEqual(g.unread.map((u) => u.path), ["old/requirements/base.txt"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("discoverFiles: an oversized lockfile is listed as unread", () => {
  const root = tree({ "yarn.lock": Buffer.alloc(64 * 1024 * 1024 + 1, 0x61) });
  try {
    const unread: UnreadFile[] = [];
    assert.deepEqual(discoverFiles(root, policy(), { unread, tracked: null }), []);
    assert.deepEqual(unread, [{ path: "yarn.lock", reason: "over the size limit" }]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("discoverFiles: manifests that are not scanned are handed over apart, and git ignores nothing it tracks", () => {
  const root = tree({
    ".gitignore": "gone/\n",
    "app/package.json": "{}",
    "gone/package.json": "{}",
    "gone/build/package.json": "{}",
    "kept/package.json": "{}",
    "node_modules/x/package.json": "{}",
    "old/pom.xml": "<project/>",
    "win/app.csproj": Buffer.from("\ufeff<Project/>", "utf16le"),
    "bin/Cargo.toml": Buffer.from([1, 0, 2]),
  });
  try {
    symlinkSync("../app/package.json", join(root, "kept", "Pipfile"));
    symlinkSync("../app/package.json", join(root, "old", "package.json"));
    symlinkSync(join(tmpdir(), "nowhere"), join(root, "kept", "Gemfile"));
    const run = (tracked: ReadonlySet<string> | null): { files: string[]; unread: string[]; withheld: [string, string][] } => {
      const unread: UnreadFile[] = [];
      const withheld: WithheldFile[] = [];
      const files = discoverFiles(root, policy({ exclude: ["old/**"] }), { unread, withheld, tracked }).map((f) => f.path);
      return { files, unread: unread.map((u) => u.path), withheld: withheld.map((w): [string, string] => [w.file.path, w.file.read()]).sort() };
    };
    const r = run(null);
    assert.deepEqual(r.files, [".gitignore", "app/package.json", "kept/package.json"]);
    assert.deepEqual(r.withheld, [["kept/Pipfile", "{}"], ["old/pom.xml", "<project/>"], ["win/app.csproj", "<Project/>"]]);
    assert.deepEqual(r.unread, ["bin/Cargo.toml", "kept/Gemfile"]);
    assert.deepEqual(run(new Set(["gone/package.json"])).files, [".gitignore", "app/package.json", "gone/package.json", "kept/package.json"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
