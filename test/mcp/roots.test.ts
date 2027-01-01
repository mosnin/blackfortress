// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { after, test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { allowedRootsFromEnv, isInside, resolveAllowedDir, RootError } from "../../src/mcp/roots.js";
import { AcceptError, buildIgnoreRule } from "../../src/mcp/accept.js";
import { checkSchema } from "../../src/mcp/schema.js";
import { lookupRule } from "../../src/mcp/catalog.js";
import { parseScanResult, ScanFileError } from "../../src/mcp/lastscan.js";
import { cleanupTemp, tempDir } from "../cli/helpers.js";

after(() => cleanupTemp());

test("isInside handles prefixes that are not parents", () => {
  assert.equal(isInside("/a/b", "/a/b"), true);
  assert.equal(isInside("/a/b", "/a/b/c"), true);
  assert.equal(isInside("/a/b", "/a/bc"), false);
  assert.equal(isInside("/a/b", "/a"), false);
});

test("allowedRootsFromEnv: env list, cwd default, missing entries dropped", () => {
  const a = realpathSync(tempDir());
  const b = realpathSync(tempDir());
  assert.deepEqual(allowedRootsFromEnv({ BF_ALLOWED_ROOTS: `${a}:${join(a, "missing")}:${b}` }, "/"), [a, b]);
  assert.deepEqual(allowedRootsFromEnv({}, a), [a]);
  assert.throws(() => allowedRootsFromEnv({ BF_ALLOWED_ROOTS: join(a, "missing") }, a), RootError);
});

test("resolveAllowedDir confines paths, following symlinks", () => {
  const root = realpathSync(tempDir());
  const out = realpathSync(tempDir());
  mkdirSync(join(root, "sub"));
  writeFileSync(join(root, "file.txt"), "x");
  symlinkSync(out, join(root, "link"));
  assert.equal(resolveAllowedDir([root]), root);
  assert.equal(resolveAllowedDir([root], "sub"), join(root, "sub"));
  assert.equal(resolveAllowedDir([root], join(root, "sub")), join(root, "sub"));
  assert.throws(() => resolveAllowedDir([root], "link"), /outside/);
  assert.throws(() => resolveAllowedDir([root], ".."), /outside/);
  assert.throws(() => resolveAllowedDir([root], out), /outside/);
  assert.throws(() => resolveAllowedDir([root], "file.txt"), /not a directory/);
  assert.throws(() => resolveAllowedDir([root], "nope"), /does not exist/);
  assert.throws(() => resolveAllowedDir([root], "a\u0000b"), /NUL/);
});

test("buildIgnoreRule validates target, reason and expiry", () => {
  const today = new Date("2026-12-20T12:00:00Z");
  const fp = "bf1:" + "0123456789abcdef".repeat(2);
  assert.deepEqual(buildIgnoreRule({ target: fp, reason: "  not   reachable ", expires: "2027-03-01" }, today), { fingerprint: fp, reason: "not reachable", expires: "2027-03-01" });
  assert.deepEqual(buildIgnoreRule({ target: "GHSA-aaaa-bbbb-cccc", reason: "no fix yet", expires: "2027-12-20", owner: "ana" }, today), { ruleId: "GHSA-aaaa-bbbb-cccc", reason: "no fix yet", expires: "2027-12-20", owner: "ana" });
  assert.throws(() => buildIgnoreRule({ target: "X", reason: "ok reason", expires: "2027-12-21" }, today), /365 days/);
  assert.throws(() => buildIgnoreRule({ target: "X", reason: "ok reason", expires: "2026-12-20" }, today), /future/);
  assert.throws(() => buildIgnoreRule({ target: "X", reason: "ok reason", expires: "2027-02-30" }, today), /not a valid date/);
  assert.throws(() => buildIgnoreRule({ target: "X", reason: "no", expires: "2027-01-01" }, today), AcceptError);
  assert.throws(() => buildIgnoreRule({ target: "../x y", reason: "ok reason", expires: "2027-01-01" }, today), /fingerprint .* or a rule id/);
});

test("checkSchema covers the keywords the tools use", () => {
  const s = { type: "object" as const, properties: { n: { type: "integer" as const, minimum: 1, maximum: 3 }, l: { type: "array" as const, items: { type: "string" as const, enum: ["a"] }, maxItems: 1 } }, required: ["n"], additionalProperties: false };
  assert.equal(checkSchema(s, { n: 2, l: ["a"] }), null);
  assert.match(checkSchema(s, {}) ?? "", /required/);
  assert.match(checkSchema(s, { n: 4 }) ?? "", /at most 3/);
  assert.match(checkSchema(s, { n: 1.5 }) ?? "", /integer/);
  assert.match(checkSchema(s, { n: 1, l: ["b"] }) ?? "", /one of/);
  assert.match(checkSchema(s, { n: 1, l: ["a", "a"] }) ?? "", /at most 1 items/);
  assert.match(checkSchema(s, { n: 1, z: 1 }) ?? "", /not a known argument/);
  assert.match(checkSchema(s, [1]) ?? "", /must be an object/);
});

test("rule catalog knows built-in rules from every content scanner", () => {
  assert.equal(lookupRule("BF-CONFIG-GHA-UNPINNED-ACTION")?.scanner, "config");
  assert.equal(lookupRule("BF-LICENSE-DENIED")?.severity, "high");
  assert.equal(lookupRule("GHSA-xxxx-yyyy-zzzz"), undefined);
});

test("parseScanResult rejects documents that are not scan results", () => {
  assert.throws(() => parseScanResult("[]", "x"), ScanFileError);
  assert.throws(() => parseScanResult('{"schema":"other"}', "x"), /not a blackfortress.scan.v1/);
  assert.throws(() => parseScanResult('{"schema":"blackfortress.scan.v1","findings":[{}],"coverage":[],"inputs":{}}', "x"), /malformed finding/);
});
