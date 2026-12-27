// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { lexLines, matchInCode } from "../../src/rules/lexer.js";
import { parseInlineIgnore, inlineSuppression } from "../../src/rules/suppress.js";
import { isExamplePath, isLockfile, isTestPath, pathConfidenceFactor } from "../../src/rules/paths.js";
import { detectLanguage } from "../../src/sast/language.js";

test("js lexer strips line and block comments and keeps columns", () => {
  const lines = lexLines("a(); // eval(x)\n/* eval(y)\n still */ b();\n", "js");
  assert.equal(lines[0]!.code, "a();");
  assert.equal(lines[1]!.code, "");
  assert.equal(lines[2]!.code.trim(), "b();");
  assert.equal(lines[2]!.code.indexOf("b"), lines[2]!.raw.indexOf("b"));
});

test("strings are marked and comment markers inside strings are kept", () => {
  const [l] = lexLines('const u = "http://x/y"; // c', "js");
  assert.equal(l!.code, 'const u = "http://x/y";');
  assert.equal(l!.inString[l!.code.indexOf("h")], 1);
  assert.equal(l!.inString[l!.code.indexOf('"')], 0);
});

test("template literals and python triple quotes span lines", () => {
  const js = lexLines("x = `a\neval(y)\n`; eval(z)", "js");
  assert.equal(matchInCode(/eval\(/g, js[1]!), null);
  assert.ok(matchInCode(/eval\(/g, js[2]!));
  const py = lexLines('"""\neval(x)\n"""\neval(y)', "python");
  assert.equal(matchInCode(/eval\(/g, py[1]!), null);
  assert.ok(matchInCode(/eval\(/g, py[3]!));
});

test("single-line strings do not leak across lines", () => {
  const lines = lexLines("x = 'unterminated\neval(y)", "js");
  assert.ok(matchInCode(/eval\(/g, lines[1]!));
});

test("shell # needs whitespace before it; php #[ is an attribute", () => {
  assert.equal(lexLines("echo $# # note", "shell")[0]!.code, "echo $#");
  assert.equal(lexLines("#[Route('/')] # c", "php")[0]!.code, "#[Route('/')]");
});

test("ruby =begin blocks are comments", () => {
  const l = lexLines("=begin\neval(x)\n=end\neval(y)", "ruby");
  assert.equal(l[1]!.code, "");
  assert.equal(l[3]!.code, "eval(y)");
});

test("parseInlineIgnore reads ids and reason", () => {
  assert.deepEqual(parseInlineIgnore("x // bf-ignore BF-A, BF-B because reasons */"), { ruleIds: ["BF-A", "BF-B"], reason: "because reasons" });
  assert.equal(parseInlineIgnore("x // bf-ignore"), null);
  assert.equal(inlineSuppression(["# bf-ignore BF-A ok here", "code"], 1, "BF-A"), "ok here");
  assert.equal(inlineSuppression(["# bf-ignore BF-A ok here", "code", "more"], 2, "BF-A"), null);
});

test("path helpers", () => {
  assert.ok(isTestPath("test/a.ts"));
  assert.ok(isTestPath("pkg/foo_test.go"));
  assert.ok(isTestPath("src/a.spec.ts"));
  assert.ok(!isTestPath("src/latest.ts"));
  assert.ok(!isTestPath("src/contest/a.ts"));
  assert.ok(isExamplePath(".env.example"));
  assert.ok(isExamplePath("docs/setup.md"));
  assert.ok(!isExamplePath("src/app.ts"));
  assert.ok(isLockfile("a/package-lock.json"));
  assert.equal(pathConfidenceFactor("src/app.ts"), 1);
  assert.equal(pathConfidenceFactor("test/fixtures/a.ts"), 0.5);
});

test("detectLanguage", () => {
  assert.equal(detectLanguage("a.tsx"), "js");
  assert.equal(detectLanguage("a.py"), "python");
  assert.equal(detectLanguage("A.java"), "java");
  assert.equal(detectLanguage("a.d.ts"), null);
  assert.equal(detectLanguage("a.min.js"), null);
  assert.equal(detectLanguage("run", "#!/usr/bin/env bash"), "shell");
  assert.equal(detectLanguage("run", "#!/usr/bin/env python3"), "python");
  assert.equal(detectLanguage("Makefile", "all:"), null);
});

test("a carriage return alone ends a line, so it hides nothing behind a comment", () => {
  const lines = lexLines("a(); // note\reval(x);\r\nb();\rc();\n", "js");
  assert.deepEqual(lines.map((l) => l.code.trim()), ["a();", "eval(x);", "b();", "c();", ""]);
});

test("a line separator ends a line comment in JavaScript, and nothing in other languages", () => {
  for (const sep of ["\u2028", "\u2029"]) {
    assert.equal(lexLines(`a(); // note${sep}eval(x); // more${sep}b();`, "js")[0]!.code.replace(/\s+/g, " "), "a(); eval(x); b();");
    assert.equal(lexLines(`a() # note${sep}eval(x)`, "python")[0]!.code.trim(), "a()");
  }
});
