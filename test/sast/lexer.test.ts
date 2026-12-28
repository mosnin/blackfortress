// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { lexLines, matchInCode, type LexLang } from "../../src/rules/lexer.js";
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
  assert.equal(lexLines("<?php #[Route('/')] # c", "php")[0]!.code, "<?php #[Route('/')]");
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

/** The code of a text: without its comments, and with a "_" for each character in a string. */
const seen = (text: string, lang: LexLang = "js", jsx = true): string => lexLines(text, lang, jsx).map((l) => [...l.code].map((c, i) => (l.inString[i] === 1 ? "_" : c)).join("")).join("\n");

test("js: a regular expression starts no string and no comment, and a division is none", () => {
  const same = [
    "const r = /[/*]/; x()", "const r = /[^\\]/]*\\//; x()", "return /a\\/*b/g; x()", "if (y) /\\/*/.test(z); x()", "for (const c of /\\/*/.exec(y)) x()", "f(1, /a[/]*/)", "y => /\\/*/", "!/\\/*/", "`${/\\/*/}`",
    "a++ / 2", "a! / b / c", "a[1] / b / c", "(a) / b / c", "a.return / b / c", "1. / 2 / 3", "{ b: 1 } / 2",
  ];
  for (const text of same) assert.equal(seen(text), text);
  // Quotes in it are marked, since a rule that starts with one means a string.
  assert.equal(seen("f(/'/, /[\"`]/); g('a')"), "f(/_/, /[__]/); g('_')");
  for (const a of ["b", "b()", "b[1]", "this", "b.in", "b++", "b!", "1", "'_'", "`_`", "({})"]) assert.equal(seen(`${a.replace("_", "x")} / c + '/ d' // e`), `${a} / c + '___'`, a);
});

test("js: the code in a template is code, and the text around it is not", () => {
  assert.equal(seen("a = `x ${b ? `y ${'z'}` : '}'} // w\n\n'${{ a: {} }}`; c // d"), "a = `__${b ? `__${'_'}` : '_'}_____\n\n_${{ a: {} }}`; c");
});

test("js: the text of JSX has no strings and no comments", () => {
  for (const text of ["<p>Don't</p>; x()", "<>it's {y} /api/* `a //b</>; x()", "<a.b c={d}>'<br/>'{e}'</a.b>; x()", "<A<B> c>it's</A>; x()", "y && <p>it's\n'</p>; x()", "<p>{a} / {b}'</p>; x()"]) assert.equal(seen(text), text);
  assert.equal(seen("<p>{/'/}'</p>; 'x'"), "<p>{/_/}'</p>; '_'");
  assert.equal(seen("<p a='b\nc\\' d={'e' /* f */}>'{'g'}</p>; 'h'"), "<p a='_\n__' d={'_'        }>'{'_'}</p>; '_'");
  // Not every "<" starts a tag.
  for (const text of ["a < b; '_'", "f<A>('_')", "<T,>(a: T) => '_'", "<T extends A>(a: T) => '_'", "const f: <T>(a: T) => A = '_'", "i<n; '_'"]) assert.equal(seen(text), text);
  assert.equal(seen("<A>'b'", "js", false), "<A>'_'");
});

test("a quote that is not closed on its line starts no string where a string ends with its line", () => {
  for (const lang of ["js", "python", "go", "java"] as const) {
    assert.equal(seen("a ' b \" c", lang), "a ' b \" c");
    assert.equal(seen("a ' b \"c\" d", lang), "a ' b \"_\" d");
  }
  // A backslash at the end of the line goes on, and one in front of a quote does not close.
  assert.equal(seen("a = 'b\\\nc' + d; e' f"), "a = '__\n_' + d; e' f");
  assert.equal(seen("a = 'b\\' c"), "a = 'b\\' c");
  assert.equal(seen("a = 'b\nc' d", "ruby"), "a = '_\nc'__");
  assert.equal(seen("a 'b\nc' d", "shell"), "a '_\n_' d");
});

test("ruby: a regular expression starts no string and no comment", () => {
  for (const text of ["a =~ /#/; b", "a.split /#/; b", "when /#/ then b", "%r{a{1}/#}; b", "f %r!#!; b", "/#{a[/x/]}#/; b", "a / b / c"]) assert.equal(seen(text, "ruby"), text);
  assert.equal(seen("a / b # c / d", "ruby"), "a / b");
  assert.equal(seen("a /'/\n/'/ =~ `b`", "ruby"), "a /_/\n/_/ =~ `_`");
});

test("php: what stands around the code has no strings and no comments", () => {
  assert.equal(seen("<p>Don't # /*\n<?php a('b'); // c ?>it's<?= d ?>'\n<?xml '?>", "php"), "<p>Don't # /*\n<?php a('_');      ?>it's<?= d ?>'\n<?xml '?>");
  assert.equal(seen("<?php a('?>\n'); b", "php"), "<?php a('__\n'); b");
});

test("lexing takes time in line with the length of the line, whatever is left open", () => {
  const parts: [string, LexLang][] = [["/[", "js"], ["(/\\/", "js"], ["(/a/b", "js"], ["'\\", "js"], ["<a>{", "js"], ["(<T>(", "js"], ["`${", "js"], ["}{(", "js"], ["//\u2028", "js"], ["/#{", "ruby"], ["%r{", "ruby"], ["#?><?", "php"], ["/**/", "java"], ["'\\", "python"]];
  const time = (part: string, lang: LexLang, n: number): number => {
    const t0 = process.cpuUsage();
    lexLines(part.repeat(n), lang);
    const t = process.cpuUsage(t0);
    return (t.user + t.system) / 1000;
  };
  for (const [part, lang] of parts) assert.ok(time(part, lang, 200_000) < 3000, part);
});
