// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { toMarkdown, escapeMarkdown } from "../../src/report/markdown.js";
import { sampleResult } from "./sample.js";

test("markdown report sections in order", () => {
  const md = toMarkdown(sampleResult());
  const order = ["# BlackFortress scan report", "**Verdict: FAIL**", "## Coverage", "## Findings by severity", "## Top findings", "## Suppressed", "inputSha256"];
  let last = -1;
  for (const s of order) {
    const i = md.indexOf(s);
    assert.ok(i > last, `${s} missing or out of order`);
    last = i;
  }
});

test("coverage table and severity counts", () => {
  const md = toMarkdown(sampleResult());
  assert.match(md, /\| sca \| ran \| 2 \| 120 ms \| {2}\|/);
  assert.match(md, /\| gitleaks \| failed \| {2}\| {2}\| exit 2 \|/);
  assert.match(md, /\| critical \| 1 \| 0 \|/);
  assert.match(md, /\| high \| 2 \| 1 \|/);
  assert.match(md, /\| medium \| 1 \| 1 \|/);
});

test("packages that no advisory is compared with are named", () => {
  const r = sampleResult();
  assert.ok(!toMarkdown(r).includes("No advisory is compared"));
  r.coverage[0]!.notCompared = Array.from({ length: 22 }, (_, i) => ({ path: "yarn.lock", name: `a\`${i}`, from: "git.example.test/a" }));
  assert.match(toMarkdown(r), /No advisory is compared with these packages, so nothing is known about them: `a'0` in `yarn\.lock` from `git\.example\.test\/a`, .* and 2 more\./);
});

test("findings grouped by kind with fix commands, most severe group first within kind", () => {
  const md = toMarkdown(sampleResult());
  assert.match(md, /### Vulnerable dependencies \(2\)/);
  assert.match(md, /### Exposed secrets \(1\)/);
  assert.match(md, /### Code issues \(1\)/);
  assert.match(md, /### Policy issues \(1\)/);
  assert.ok(md.indexOf("### Vulnerable dependencies") < md.indexOf("### Exposed secrets"));
  assert.ok(md.includes("    ```sh\n    npm install lodash@4.17.21\n    ```"));
  assert.ok(md.includes("`config/dev.env:3`"));
  assert.ok(md.includes("(target `4.17.21`)"));
});

test("suppressed section lists reason, owner and expiry", () => {
  const md = toMarkdown(sampleResult());
  assert.ok(md.includes("| medium | `GHSA-aaaa-bbbb-cccc` | packages/web/package-lock.json | False positive: the vulnerable code path is never bundled | sec-team | 2027-06-30 |"));
  assert.ok(md.includes("| high | `BF-CODE-EVAL` | src/admin/run.js:40 | reviewed: input is a constant |  | inline |"));
});

test("untrusted text cannot inject HTML or break tables", () => {
  const md = toMarkdown(sampleResult());
  assert.ok(!md.includes("<script>"));
  assert.ok(md.includes("&lt;script&gt;"));
  assert.ok(md.includes("\\| pipe"));
  assert.equal(escapeMarkdown("[x](http://e)"), "\\[x\\]\\(http://e\\)");
});

test("footer carries both hashes", () => {
  const md = toMarkdown(sampleResult());
  assert.ok(md.includes("- inputSha256: `" + "a".repeat(64) + "`"));
  assert.ok(md.includes("- resultSha256: `" + "0123456789abcdef".repeat(4) + "`"));
});

test("maxFindings limits the detail list", () => {
  const md = toMarkdown(sampleResult(), { maxFindings: 1 });
  assert.match(md, /4 more active findings not shown\./);
});

test("pass verdict with no findings", () => {
  const md = toMarkdown(sampleResult({ findings: [], verdict: "pass" }));
  assert.match(md, /\*\*Verdict: PASS\*\*/);
  assert.match(md, /No active findings\./);
  assert.ok(!md.includes("## Suppressed"));
});

test("control characters in paths and titles never reach the terminal", () => {
  const r = sampleResult();
  const f = r.findings[0]!;
  const evil = "x\u001b]0;pwned\u0007\u001b[2J.js";
  r.findings[0] = { ...f, title: "t\u009b31m" + f.title, location: { ...(f.location ?? { path: "" }), path: evil, startLine: 1 } };
  const md = toMarkdown(r);
  assert.ok(!/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/.test(md), "a control character survived");
  assert.ok(md.includes("x?]0;pwned??[2J.js") || md.includes("x?\\]0;pwned??\\[2J.js"), md.slice(0, 2000));
});

test("pass wording does not claim full coverage when scanners were not run", () => {
  const r = sampleResult({ verdict: "pass", findings: [], coverage: [{ scanner: "sca", status: "skipped", detail: "not selected" }, { scanner: "secrets", status: "ran" }] });
  const md = toMarkdown(r);
  assert.ok(!md.includes("full coverage"));
  assert.ok(md.includes("Scanners not run: sca"));
});
