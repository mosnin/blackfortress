// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import type { PackageRef } from "../../src/model.js";
import { computeFix, inRange, isAffected, smallestFix, upgradeCommands, type AdvisoryLike } from "../../src/sca/fix.js";

const adv = (id: string, eco: string, name: string, events: Record<string, string>[], versions?: string[], type = "ECOSYSTEM"): AdvisoryLike => ({
  id,
  affected: [{ package: { ecosystem: eco, name }, ranges: [{ type, events }], versions }],
});

test("OSV range evaluation with introduced, fixed and last_affected", () => {
  const r = { type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] };
  assert.equal(inRange("npm", "4.17.15", r), true);
  assert.equal(inRange("npm", "4.17.21", r), false);
  const two = { type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.2.0" }, { introduced: "2.0.0" }, { fixed: "2.0.3" }] };
  assert.equal(inRange("npm", "0.9.0", two), false);
  assert.equal(inRange("npm", "1.1.0", two), true);
  assert.equal(inRange("npm", "1.5.0", two), false);
  assert.equal(inRange("npm", "2.0.2", two), true);
  assert.equal(inRange("npm", "2.0.3", two), false);
  const la = { type: "ECOSYSTEM", events: [{ introduced: "0" }, { last_affected: "3.0.0" }] };
  assert.equal(inRange("PyPI", "3.0", la), true);
  assert.equal(inRange("PyPI", "3.0.1", la), false);
  assert.equal(inRange("npm", "1.0.0", { type: "GIT", events: [{ introduced: "0" }] }), false);
});

test("isAffected honours explicit versions and PyPI name normalization", () => {
  const a = adv("PYSEC-1", "PyPI", "PyYAML", [{ introduced: "0" }, { fixed: "5.4" }]);
  assert.equal(isAffected("PyPI", "pyyaml", "5.3.1", a), true);
  assert.equal(isAffected("PyPI", "pyyaml", "5.4", a), false);
  const listed = adv("X-1", "npm", "foo", [], ["1.2.3"]);
  assert.equal(isAffected("npm", "foo", "1.2.3", listed), true);
  assert.equal(isAffected("npm", "bar", "1.2.3", listed), false);
});

test("smallest fix clears every advisory on the package", () => {
  const a1 = adv("A", "npm", "lodash", [{ introduced: "0" }, { fixed: "4.17.16" }]);
  const a2 = adv("B", "npm", "lodash", [{ introduced: "0" }, { fixed: "4.17.19" }]);
  const a3 = adv("C", "npm", "lodash", [{ introduced: "4.0.0" }, { fixed: "4.17.21" }]);
  assert.equal(smallestFix("npm", "lodash", "4.17.15", [a1]), "4.17.16");
  assert.equal(smallestFix("npm", "lodash", "4.17.15", [a1, a2, a3]), "4.17.21");
  // Backported fixes: the 1.x line fixed in 1.2.0, 2.x in 2.0.3; installed 2.0.1 needs 2.0.3, not 1.2.0.
  const b = adv("D", "npm", "x", [{ introduced: "1.0.0" }, { fixed: "1.2.0" }, { introduced: "2.0.0" }, { fixed: "2.0.3" }]);
  assert.equal(smallestFix("npm", "x", "2.0.1", [b]), "2.0.3");
  // last_affected only: no published fix.
  const c = adv("E", "npm", "y", [{ introduced: "0" }, { last_affected: "9.9.9" }]);
  assert.equal(smallestFix("npm", "y", "1.0.0", [c]), undefined);
  // A later advisory's fix can clear a last_affected advisory.
  assert.equal(smallestFix("npm", "y", "1.0.0", [c, adv("F", "npm", "y", [{ introduced: "0" }, { fixed: "10.0.0" }])]), "10.0.0");
  // Pre-release fixes are skipped for stable installs.
  const pre = adv("G", "npm", "z", [{ introduced: "0" }, { fixed: "2.0.0-rc.1" }, { introduced: "2.0.0" }, { fixed: "2.0.1" }]);
  assert.equal(smallestFix("npm", "z", "1.0.0", [pre]), "2.0.1");
});

test("Go fixed versions gain the v prefix", () => {
  const g = adv("GO-1", "Go", "github.com/gin-gonic/gin", [{ introduced: "0" }, { fixed: "1.7.7" }], undefined, "SEMVER");
  assert.equal(smallestFix("Go", "github.com/gin-gonic/gin", "v1.7.0", [g]), "v1.7.7");
  assert.equal(isAffected("Go", "github.com/gin-gonic/gin", "v1.7.0", g), true);
});

test("PEP 440, RubyGems and Composer fix targets", () => {
  assert.equal(smallestFix("PyPI", "django", "3.2.0", [adv("P", "PyPI", "django", [{ introduced: "3.2" }, { fixed: "3.2.4" }, { introduced: "4.0a1" }, { fixed: "4.0.1" }])]), "3.2.4");
  assert.equal(smallestFix("RubyGems", "nokogiri", "1.11.0", [adv("R", "RubyGems", "nokogiri", [{ introduced: "0" }, { fixed: "1.11.0.rc4" }, { introduced: "1.11.0" }, { fixed: "1.13.10" }])]), "1.13.10");
  assert.equal(smallestFix("Packagist", "symfony/http-kernel", "5.4.0", [adv("C", "Packagist", "symfony/http-kernel", [{ introduced: "5.0.0" }, { fixed: "5.4.20" }])]), "5.4.20");
});

const ref = (over: Partial<PackageRef>): PackageRef => ({ ecosystem: "npm", name: "lodash", version: "4.17.15", manifest: "package-lock.json", ...over });

test("fix suggestions carry package-manager commands", () => {
  const a = adv("A", "npm", "lodash", [{ introduced: "0" }, { fixed: "4.17.21" }]);
  const f = computeFix(ref({ direct: true }), [a]);
  assert.equal(f.type, "upgrade");
  assert.equal(f.targetVersion, "4.17.21");
  assert.equal(f.automatable, true);
  assert.deepEqual(f.commands, ["npm install lodash@4.17.21"]);
  assert.deepEqual(upgradeCommands(ref({ manifest: "pnpm-lock.yaml" }), "4.17.21"), ["pnpm up lodash@4.17.21"]);
  assert.deepEqual(upgradeCommands(ref({ ecosystem: "PyPI", name: "django", manifest: "requirements.txt" }), "3.2.4"), ["pip install django==3.2.4"]);
  assert.deepEqual(upgradeCommands(ref({ ecosystem: "Go", name: "github.com/gin-gonic/gin", manifest: "go.mod" }), "v1.7.7"), ["go get github.com/gin-gonic/gin@v1.7.7", "go mod tidy"]);
  assert.deepEqual(upgradeCommands(ref({ ecosystem: "crates.io", name: "regex", manifest: "Cargo.lock" }), "1.5.5"), ["cargo update -p regex --precise 1.5.5"]);
  assert.deepEqual(upgradeCommands(ref({ ecosystem: "RubyGems", name: "rack", manifest: "Gemfile.lock" }), "2.2.6"), ["bundle update rack --conservative"]);
  assert.deepEqual(upgradeCommands(ref({ ecosystem: "Packagist", name: "guzzlehttp/guzzle", manifest: "composer.lock" }), "7.4.5"), ["composer require guzzlehttp/guzzle:^7.4.5"]);
  const transitive = computeFix(ref({ direct: false, path: ["express", "lodash"] }), [a]);
  assert.match(transitive.summary, /via express/);
  assert.deepEqual(transitive.commands, ["npm update lodash"]);
});

test("no published fix yields a non-automatable suggestion", () => {
  const f = computeFix(ref({}), [adv("A", "npm", "lodash", [{ introduced: "0" }])]);
  assert.equal(f.automatable, false);
  assert.equal(f.targetVersion, undefined);
  assert.match(f.summary, /^No fixed version published/);
});
