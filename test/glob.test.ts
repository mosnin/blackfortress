// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { compileGlob } from "../src/glob.js";
import { globToRegExp } from "../src/policy.js";
import { isGitignored, parseGitignore } from "../src/discover.js";

test("compileGlob: stars, globstars, classes and escapes", () => {
  const g = (p: string, s: string): boolean => compileGlob(p).test(s);
  assert.equal(g("*.js", "a.js"), true);
  assert.equal(g("*.js", "a/b.js"), false);
  assert.equal(g("**/*.js", "a.js"), true);
  assert.equal(g("**/*.js", "a/b/c.js"), true);
  assert.equal(g("a/**/b", "a/b"), true);
  assert.equal(g("a/**/b", "a/x/y/b"), true);
  assert.equal(g("a/**", "a"), false);
  assert.equal(g("a/**", "a/x"), true);
  assert.equal(g("f?o", "foo"), true);
  assert.equal(g("f?o", "f/o"), false);
  assert.equal(g("[a-c]x", "bx"), true);
  assert.equal(g("[!a-c]x", "bx"), false);
  assert.equal(g("\\*x", "*x"), true);
  assert.equal(g("\\*x", "ax"), false);
  assert.equal(g("a*b*c", "aXXbYYc"), true);
  assert.equal(g("a*b*c", "aXXbYY"), false);
});

test("policy globs keep their loose ** semantics", () => {
  assert.equal(globToRegExp("**").test("a/b/c"), true);
  assert.equal(globToRegExp("src/**").test("src/a/b.js"), true);
  assert.equal(globToRegExp("src/**").test("src"), false);
  assert.equal(globToRegExp("**.min.js").test("a/b/x.min.js"), true);
  assert.equal(globToRegExp("*.test.*").test("a.test.js"), true);
  assert.equal(globToRegExp("*.test.*").test("x/a.test.js"), false);
});

test("ReDoS: repeated **/ in .gitignore and policy globs stays fast", () => {
  const deep = Array.from({ length: 40 }, () => "a").join("/") + "/b.js";
  const t0 = Date.now();
  const rules = parseGitignore("**/".repeat(12) + "zz\n", "");
  assert.equal(isGitignored(rules, deep, false), false);
  assert.equal(isGitignored(rules, "a/b/zz", false), true);
  assert.equal(globToRegExp("**/".repeat(30) + "zz").test(deep), false);
  assert.equal(globToRegExp("**/a/".repeat(30) + "zz").test(deep), false);
  assert.equal(globToRegExp("*a".repeat(200) + "z").test("a".repeat(2000)), false);
  assert.ok(Date.now() - t0 < 2000, `took ${Date.now() - t0} ms`);
});
