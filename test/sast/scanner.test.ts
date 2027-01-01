// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { scanCode } from "../../src/sast/engine.js";
import { sastScanner } from "../../src/sast/index.js";
import type { ScanContext, SourceFile } from "../../src/model.js";
import { DEFAULT_POLICY } from "../../src/policy.js";

function file(path: string, content: string): SourceFile {
  return { path, absPath: "/virtual/" + path, size: content.length, read: () => content };
}

test("sastScanner.run scans supported files and reports coverage", async () => {
  const ctx: ScanContext = {
    root: "/virtual",
    files: [file("src/a.js", "eval(req.body.x);\n"), file("README.md", "eval(x)\n"), file("bin/setup", "#!/bin/bash\nchmod 777 /tmp/x\n"), file("Makefile", "all:\n")],
    policy: structuredClone(DEFAULT_POLICY),
    options: { offline: true, cacheDir: "/tmp/none", useExternal: false, failOn: "high" },
    log: () => {},
  };
  const out = await sastScanner.run(ctx);
  assert.deepEqual(out.findings.map((f) => f.ruleId).sort(), ["BF-CODE-JS-EVAL", "BF-CODE-SH-CHMOD-WORLD-WRITABLE"]);
  assert.equal(out.coverage.scanner, "sast");
  assert.equal(out.coverage.status, "ran");
  assert.equal(out.coverage.filesExamined, 2);
});

test("code after a comment that ends in a lone carriage return is checked", () => {
  const at = (text: string): number[] => scanCode("src/a.js", text).map((f) => f.location!.startLine!);
  const code = 'const { exec } = require("child_process"); // note\nexec("ls " + req.query.dir);\n';
  assert.ok(at(code).includes(2));
  assert.deepEqual(at(code.replaceAll("\n", "\r")), at(code));
  // These end a comment for JavaScript, and no line for an editor.
  for (const sep of ["\u2028", "\u2029"]) assert.ok(at(code.replace("note\n", `note${sep}`)).includes(1));
});

test("a finding names every line it takes to report it, and no more", () => {
  const lines = (text: string): (number | undefined)[][] => scanCode("a.py", text).filter((f) => f.ruleId === "BF-CODE-PY-SQL-INJECTION").map((f) => [f.location!.startLine, f.location!.endLine]);
  assert.deepEqual(lines(`cur.execute("SELECT * FROM t WHERE name = '%s'" % name)\nlog(name)\n`), [[1, 1]]);
  assert.deepEqual(lines(`cur.execute(\n    "SELECT * FROM t WHERE name = '%s'" % name\n)\nlog(name)\n`), [[1, 2]]);
});

test("a sign in a regular expression, in JSX or in HTML hides no code", () => {
  const found = (path: string, text: string): string[] => scanCode(path, text).map((f) => `${f.ruleId.slice(8)}:${f.location!.startLine}`);
  const cases: [string, string, string][] = [
    ["a.js", "if (!/'/.test(m)) el.innerHTML = m;", "JS-XSS:1"],
    ["a.js", "const r = /[/*]/; const v = eval(x);", "JS-EVAL:1"],
    ["a.ts", "const r = /`/;\nconst v = eval(x);", "JS-EVAL:2"],
    ["a.js", "const url = /^https?:\\/\\//; eval(x);", "JS-EVAL:1"],
    ["a.js", "const s = `${v.replace(/`/g, \"\")}`;\nel.innerHTML = m;", "JS-XSS:2"],
    ["a.js", "const s = `<b onclick=${() => { el.innerHTML = m; }}>`;", "JS-XSS:1"],
    ["a.jsx", "const A = () => <p><b>Don't</b><i dangerouslySetInnerHTML={{ __html: m }} /></p>;", "JS-XSS:1"],
    ["a.jsx", "const A = () => <p><b>Don't</b><i dangerouslySetInnerHTML={{ __html: m }} /><b>Don't</b></p>;", "JS-XSS:1"],
    ["a.tsx", "const A = () => <p>/api/* and `</p>;\neval(x);", "JS-EVAL:2"],
    ["a.rb", "return if m =~ /[\"#]/; eval(params[:code])", "RB-EVAL:1"],
    ["a.rb", "kb = f.size? / 1024; `gzip #{f} > /tmp/x`", "RB-CMD-INJECTION:1"],
    ["a.rb", 'w = width /2; s = "a/b"; `ls #{x}`', "RB-CMD-INJECTION:1"],
    ["a.rb", "x = @a /@b; `ls #{y}/z`", "RB-CMD-INJECTION:1"],
    ["a.rb", 'x = %(<b>a</b>); system("rm /tmp/#{params[:f]}")', "RB-CMD-INJECTION:1"],
    ["a.rb", 'x = %(a, /b); system("rm /tmp/#{params[:f]}")', "RB-CMD-INJECTION:1"],
    ["a.rb", "return if m =~ /a#{eval(key)}b/", "RB-EVAL:1"],
    ["a.rb", 'eval("%r{#{x}}")', "RB-EVAL:1"],
    ["a.php", "<?php $a = <<<A\n<?php it's ?>\nA;\neval($x);", "PHP-EVAL:4"],
    ["a.php", "<p>Don't</p>\n<?php eval($x); ?>", "PHP-EVAL:2"],
    ["a.php", "<?php // what's this ?><p>Don't</p><?php eval($x); ?>", "PHP-EVAL:1"],
    ["a.blade.php", "<p>Don't</p>\n@php eval($code); @endphp", "PHP-EVAL:2"],
    ["a.blade.php", "@if ($a)\n{!! eval($b->body) !!}\n@endif", "PHP-EVAL:2"],
    ["a.rb", "r = total /count if `gzip #{f} > /tmp/x`", "RB-CMD-INJECTION:1"],
    ["a.rb", "r = foo(total /count, `gzip #{f} > /tmp/x`)", "RB-CMD-INJECTION:1"],
    ["a.py", "x = y \\' ; eval(x)", "PY-EVAL:1"],
  ];
  for (const [path, text, want] of cases) assert.deepEqual(found(path, text), [want], text);
  // And what is a comment, a string or a quote in a pattern is still none of it.
  for (const [path, text] of [
    ["a.js", "const a = b / c; // eval(x)"],
    ["a.js", "const a = f(b) / 2 + '/ eval(x)';"],
    ["a.js", "const s = `eval(x) ${a} eval(x)`;"],
    ["a.jsx", "const A = () => <p>{/* eval(x) */}</p>;"],
    ["a.rb", 't.gsub(/[`*]/) { |c| "\\\\#{c}" }'],
    ["a.rb", "match = details.match(/#{name}(?:[\\._\\s](parse|eval))?$/)"],
    ["a.php", "<?php $s = '\neval($x)\n'; # eval($x)"],
  ] as const) assert.deepEqual(found(path, text), [], text);
});
