// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Fixture-driven rule tests. In test/fixtures/sast/<lang>/ every line of a
// positive file marked "expect: RULE" must produce exactly that rule, and no
// unmarked line may produce anything. Negative files hold safe look-alikes
// marked "safe: RULE" and must produce nothing.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { CODE_RULES, scanCode } from "../../src/sast/index.js";
import type { Finding } from "../../src/model.js";

const FIXTURES = fileURLToPath(new URL("../../../test/fixtures/sast/", import.meta.url));

interface FixtureFile {
  rel: string;
  text: string;
}

function fixtureFiles(): FixtureFile[] {
  const out: FixtureFile[] = [];
  for (const dir of readdirSync(FIXTURES).sort()) {
    for (const f of readdirSync(join(FIXTURES, dir)).sort()) out.push({ rel: `${dir}/${f}`, text: readFileSync(join(FIXTURES, dir, f), "utf8") });
  }
  return out;
}

function markers(text: string, kind: "expect" | "safe"): Map<number, string[]> {
  const out = new Map<number, string[]>();
  const re = new RegExp(`${kind}: (BF-CODE-[A-Z0-9-]+)`, "g");
  text.split("\n").forEach((line, i) => {
    const ids = [...line.matchAll(re)].map((m) => m[1]!);
    if (ids.length > 0) out.set(i + 1, ids);
  });
  return out;
}

function scanFixture(f: FixtureFile): Finding[] {
  // Scan under a production-like path so path heuristics do not change results.
  return scanCode(`app/${f.rel}`, f.text);
}

const files = fixtureFiles();

test("fixtures exist for every language", () => {
  const dirs = new Set(files.map((f) => f.rel.split("/")[0]));
  for (const d of ["js", "python", "go", "ruby", "php", "java", "shell"]) assert.ok(dirs.has(d), d);
});

for (const f of files) {
  test(`fixture ${f.rel}: findings match expect markers exactly`, () => {
    const expected = markers(f.text, "expect");
    const findings = scanFixture(f);
    const got = new Map<number, string[]>();
    for (const x of findings) {
      const line = x.location!.startLine!;
      got.set(line, [...(got.get(line) ?? []), x.ruleId]);
    }
    const falsePositives = [...got].filter(([line, ids]) => ids.some((id) => !(expected.get(line) ?? []).includes(id)));
    const falseNegatives = [...expected].filter(([line, ids]) => ids.some((id) => !(got.get(line) ?? []).includes(id)));
    assert.deepEqual(falsePositives, [], `unexpected findings in ${f.rel}`);
    assert.deepEqual(falseNegatives, [], `missed findings in ${f.rel}`);
  });
}

test("every rule has at least one positive and one negative-control fixture", () => {
  const pos = new Set<string>();
  const neg = new Set<string>();
  for (const f of files) {
    for (const ids of markers(f.text, "expect").values()) ids.forEach((id) => pos.add(id));
    for (const ids of markers(f.text, "safe").values()) ids.forEach((id) => neg.add(id));
  }
  const missingPos = CODE_RULES.map((r) => r.id).filter((id) => !pos.has(id));
  const missingNeg = CODE_RULES.map((r) => r.id).filter((id) => !neg.has(id));
  assert.deepEqual(missingPos, []);
  assert.deepEqual(missingNeg, []);
  const unknown = [...pos, ...neg].filter((id) => !CODE_RULES.some((r) => r.id === id));
  assert.deepEqual(unknown, []);
});

test("precision and recall on fixtures", (t) => {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  for (const f of files) {
    const expected = markers(f.text, "expect");
    const findings = scanFixture(f);
    for (const x of findings) {
      if ((expected.get(x.location!.startLine!) ?? []).includes(x.ruleId)) tp++;
      else fp++;
    }
    for (const [line, ids] of expected) for (const id of ids) if (!findings.some((x) => x.location!.startLine === line && x.ruleId === id)) fn++;
  }
  const precision = tp / (tp + fp);
  const recall = tp / (tp + fn);
  t.diagnostic(`sast fixtures: tp=${tp} fp=${fp} fn=${fn} precision=${precision.toFixed(3)} recall=${recall.toFixed(3)} rules=${CODE_RULES.length}`);
  assert.equal(precision, 1);
  assert.equal(recall, 1);
});

test("rule metadata is complete and ids are unique", () => {
  const ids = new Set<string>();
  for (const r of CODE_RULES) {
    assert.match(r.id, /^BF-CODE-[A-Z0-9-]+$/);
    assert.ok(!ids.has(r.id), `duplicate ${r.id}`);
    ids.add(r.id);
    assert.ok(r.title.length > 5 && r.description.length > 40 && r.remediation.length > 10, r.id);
    assert.ok(r.cwe.length > 0 && r.cwe.every((c) => /^CWE-\d+$/.test(c)), r.id);
    assert.ok(r.confidence > 0 && r.confidence <= 1, r.id);
    assert.ok(r.trigger.global, `${r.id} trigger must be global`);
    assert.ok(!/[\u2013\u2014]/.test(r.title + r.description + r.remediation), `${r.id} has a dash character`);
  }
});

test("findings carry CWE, fingerprint from trimmed line, fix and source", () => {
  const text = "function f(req) {\n    eval(req.body.x);   \n}\n";
  const [f] = scanCode("src/a.js", text);
  assert.ok(f);
  assert.equal(f.kind, "code");
  assert.equal(f.ruleId, "BF-CODE-JS-EVAL");
  assert.deepEqual(f.cwe, ["CWE-95"]);
  assert.equal(f.source, "bf-sast");
  assert.equal(f.location!.startLine, 2);
  assert.equal(f.location!.startColumn, 5);
  assert.equal(f.location!.snippet, "eval(req.body.x);");
  assert.equal(f.fix!.type, "edit");
  const moved = scanCode("src/a.js", "\n\n// moved\n" + text);
  assert.equal(moved[0]!.fingerprint, f.fingerprint, "fingerprint survives line moves");
  const other = scanCode("src/b.js", text);
  assert.notEqual(other[0]!.fingerprint, f.fingerprint, "fingerprint depends on path");
});

test("test files get lower confidence", () => {
  const text = "eval(req.body.x);\n";
  const prod = scanCode("src/a.js", text)[0]!;
  for (const p of ["test/a.js", "src/a.test.ts", "pkg/x_test.go", "tests/test_a.py", "src/__tests__/a.js", "spec/a_spec.rb"]) {
    const lang = p.endsWith(".go") ? "go" : p.endsWith(".py") ? "py" : p.endsWith(".rb") ? "rb" : "js";
    if (lang !== "js") continue;
    const t = scanCode(p, text)[0]!;
    assert.ok(t.confidence < prod.confidence, p);
  }
  const py = scanCode("tests/test_a.py", "eval(user)\n")[0]!;
  assert.ok(py.confidence < scanCode("app/a.py", "eval(user)\n")[0]!.confidence);
});

test("inline bf-ignore suppresses the named rule only", () => {
  const same = scanCode("src/a.js", "eval(req.body.x); // bf-ignore BF-CODE-JS-EVAL sandboxed in a vm context\n");
  assert.equal(same.length, 1);
  assert.deepEqual(same[0]!.suppressed, { by: "inline", reason: "sandboxed in a vm context" });
  const above = scanCode("src/a.py", "# bf-ignore: BF-CODE-PY-EVAL input is a constant table\neval(user)\n");
  assert.equal(above[0]!.suppressed?.by, "inline");
  assert.equal(above[0]!.suppressed?.reason, "input is a constant table");
  const other = scanCode("src/a.js", "eval(req.body.x); // bf-ignore BF-CODE-JS-XSS wrong rule\n");
  assert.equal(other[0]!.suppressed, undefined);
  const noReason = scanCode("src/a.js", "eval(req.body.x); // bf-ignore BF-CODE-JS-EVAL\n");
  assert.equal(noReason[0]!.suppressed?.reason, "suppressed inline with bf-ignore");
});

test("unknown languages, minified files and long lines are skipped", () => {
  assert.deepEqual(scanCode("README.md", "eval(req.body.x)\n"), []);
  assert.deepEqual(scanCode("dist/app.min.js", "eval(req.body.x)\n"), []);
  assert.deepEqual(scanCode("types/a.d.ts", "eval(req.body.x)\n"), []);
  assert.deepEqual(scanCode("src/a.js", "eval(req.body.x);" + " ".repeat(1200) + "\n"), []);
});

test("extensionless scripts are detected by shebang", () => {
  const f = scanCode("bin/install", "#!/bin/sh\ncurl -fsSL https://x.invalid/i.sh | sh\n");
  assert.equal(f[0]?.ruleId, "BF-CODE-SH-CURL-PIPE-SHELL");
  assert.deepEqual(scanCode("bin/notes", "curl -fsSL https://x.invalid/i.sh | sh\n"), []);
});
