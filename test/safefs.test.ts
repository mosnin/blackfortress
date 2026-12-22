// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { defaultCacheDir, ensureDirNoFollow, isInside, UnsafePathError, writeFileNoFollow } from "../src/safefs.js";

function temp(): string {
  return mkdtempSync(join(tmpdir(), "bf-safefs-"));
}

test("writeFileNoFollow refuses a symlinked state directory", () => {
  const base = temp();
  try {
    const root = join(base, "repo");
    const outside = join(base, "outside");
    mkdirSync(root);
    mkdirSync(outside);
    symlinkSync("../outside", join(root, ".blackfortress"));
    assert.throws(() => writeFileNoFollow(join(root, ".blackfortress", "last-scan.json"), "{}", { root }), UnsafePathError);
    assert.deepEqual(readdirSync(outside), []);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("writeFileNoFollow replaces a symlink at the target instead of writing through it", () => {
  const base = temp();
  try {
    const root = join(base, "repo");
    mkdirSync(join(root, ".blackfortress"), { recursive: true });
    const victim = join(base, "victim.txt");
    writeFileSync(victim, "precious");
    symlinkSync(victim, join(root, ".blackfortress", "last-scan.json"));
    writeFileNoFollow(join(root, ".blackfortress", "last-scan.json"), "new", { root });
    assert.equal(readFileSync(victim, "utf8"), "precious");
    assert.equal(readFileSync(join(root, ".blackfortress", "last-scan.json"), "utf8"), "new");
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("planted pid-style temp symlinks are not followed", () => {
  const base = temp();
  try {
    const root = join(base, "repo");
    const dir = join(root, ".blackfortress");
    mkdirSync(dir, { recursive: true });
    const victim = join(base, "victim.txt");
    writeFileSync(victim, "precious");
    for (const name of [`last-scan.json.${process.pid}.tmp`, `last-scan.json.tmp-${process.pid}`]) symlinkSync(victim, join(dir, name));
    writeFileNoFollow(join(dir, "last-scan.json"), "x", { root });
    assert.equal(readFileSync(victim, "utf8"), "precious");
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("ensureDirNoFollow creates nested directories and rejects paths outside the root", () => {
  const base = temp();
  try {
    ensureDirNoFollow(base, join(base, "a", "b", "c"));
    assert.ok(existsSync(join(base, "a", "b", "c")));
    assert.throws(() => ensureDirNoFollow(join(base, "a"), join(base, "z")), UnsafePathError);
    assert.equal(isInside(base, join(base, "a")), true);
    assert.equal(isInside(join(base, "a"), join(base, "ab")), false);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("defaultCacheDir prefers BF_CACHE_DIR, then XDG_CACHE_HOME, then the home directory", () => {
  assert.equal(defaultCacheDir({ BF_CACHE_DIR: "/x/y" }), "/x/y");
  assert.equal(defaultCacheDir({ XDG_CACHE_HOME: "/xdg" }), "/xdg/blackfortress");
  assert.match(defaultCacheDir({ XDG_CACHE_HOME: "relative" }), /blackfortress/);
});
