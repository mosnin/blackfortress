// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { compareVersions, isPrerelease } from "../../src/sca/version.js";

/** Each row is strictly ascending. */
function assertAscending(eco: string, versions: string[]): void {
  for (let i = 0; i < versions.length; i++) {
    for (let j = 0; j < versions.length; j++) {
      const c = Math.sign(compareVersions(eco, versions[i]!, versions[j]!));
      assert.equal(c, Math.sign(i - j), `${eco}: ${versions[i]} vs ${versions[j]}`);
    }
  }
}

test("semver ordering (npm, crates.io)", () => {
  assertAscending("npm", ["0.0.1", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.2.0", "1.10.0", "2.0.0"]);
  assert.equal(compareVersions("npm", "1.0.0+build.1", "1.0.0"), 0);
  assertAscending("crates.io", ["0.1.9", "0.1.10", "1.0.0-pre", "1.0.0"]);
});

test("Go versions keep the v prefix and pseudo-versions sort as pre-releases", () => {
  assertAscending("Go", ["v0.0.0-20210226172049-e18ecbb05110", "v0.0.0-20220101000000-abcdefabcdef", "v0.1.0", "v1.7.0", "v1.7.7", "v1.10.0"]);
  assertAscending("Go", ["v1.2.3", "v1.2.4-0.20220101000000-abcdefabcdef", "v1.2.4"]);
  assert.equal(compareVersions("Go", "v1.2.3", "1.2.3"), 0);
  assert.equal(compareVersions("Go", "v2.0.0+incompatible", "v2.0.0"), 0);
});

test("PEP 440 ordering", () => {
  assertAscending("PyPI", [
    "1.0.dev0",
    "1.0a1",
    "1.0a2.dev1",
    "1.0a2",
    "1.0b1",
    "1.0rc1",
    "1.0",
    "1.0+local.1",
    "1.0.post1.dev2",
    "1.0.post1",
    "1.0.1",
    "1.1",
    "2!0.1",
  ]);
  assert.equal(compareVersions("PyPI", "1.0", "1.0.0"), 0);
  assert.equal(compareVersions("PyPI", "1.0-1", "1.0.post1"), 0);
  assert.equal(compareVersions("PyPI", "1.0.0RC1", "1.0rc1"), 0);
  assert.equal(compareVersions("PyPI", "2022.12.7", "2023.7.22") < 0, true);
});

test("RubyGems ordering", () => {
  assertAscending("RubyGems", ["1.0.a", "1.0.b1", "1.0.rc1", "1.0", "1.0.1", "1.1", "1.11.0", "2.0.0.pre.1", "2.0.0"]);
  assert.equal(compareVersions("RubyGems", "1.0", "1.0.0"), 0);
  assert.equal(compareVersions("RubyGems", "1.0.0-rc1", "1.0.0.pre.rc1"), 0);
});

test("Composer ordering", () => {
  assertAscending("Packagist", ["5.4.0-dev", "5.4.0-alpha1", "5.4.0-beta2", "5.4.0-RC1", "5.4.0", "5.4.0-p1", "5.4.1", "v5.4.20", "6.0.0"]);
  assert.equal(compareVersions("Packagist", "v1.2", "1.2.0.0"), 0);
});

test("Maven and generic dotted ordering", () => {
  assertAscending("Maven", ["1.0-alpha-1", "1.0-beta", "1.0-milestone-1", "1.0-rc1", "1.0-SNAPSHOT", "1.0", "1.0-sp1", "1.0.1", "1.2", "1.10"]);
  assert.equal(compareVersions("Maven", "1.0.0", "1.0"), 0);
  assert.equal(compareVersions("Maven", "1.0.Final", "1.0"), 0);
});

test("isPrerelease per ecosystem", () => {
  assert.equal(isPrerelease("npm", "1.0.0-rc.1"), true);
  assert.equal(isPrerelease("npm", "1.0.0"), false);
  assert.equal(isPrerelease("PyPI", "7.0.0rc1"), true);
  assert.equal(isPrerelease("PyPI", "1.0.post1"), false);
  assert.equal(isPrerelease("RubyGems", "1.4.0.rc1"), true);
  assert.equal(isPrerelease("Packagist", "5.4.0-beta1"), true);
  assert.equal(isPrerelease("Packagist", "5.4.0"), false);
});
