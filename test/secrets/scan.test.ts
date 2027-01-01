// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { SECRET_RULES, redact, redactSpans, redactSecretsInText, scanSecrets, secretsScanner, shannonEntropy } from "../../src/secrets/index.js";
import type { Finding, ScanContext, SourceFile } from "../../src/model.js";
import { DEFAULT_POLICY } from "../../src/policy.js";
import { ALNUM, Fake, fakeValues, fillTemplate } from "./fake.js";

const FIXTURES = fileURLToPath(new URL("../../../test/fixtures/secrets/", import.meta.url));
const template = readFileSync(FIXTURES + "positives.tmpl", "utf8");
const negatives = readFileSync(FIXTURES + "negatives.txt", "utf8");
const values = fakeValues();
const positives = fillTemplate(template, values);

function markers(text: string, kind: "expect" | "safe"): Map<number, string[]> {
  const out = new Map<number, string[]>();
  const re = new RegExp(`${kind}: (BF-SECRET-[A-Z0-9-]+)`, "g");
  text.split("\n").forEach((line, i) => {
    const ids = [...line.matchAll(re)].map((m) => m[1]!);
    if (ids.length > 0) out.set(i + 1, ids);
  });
  return out;
}

function byLine(findings: Finding[]): Map<number, string[]> {
  const got = new Map<number, string[]>();
  for (const f of findings) got.set(f.location!.startLine!, [...(got.get(f.location!.startLine!) ?? []), f.ruleId]);
  return got;
}

// Production-like path so path heuristics do not change the result.
const POS_PATH = "app/settings.py";

test("positive template: each expect line yields exactly its rule", () => {
  const expected = markers(template, "expect");
  const got = byLine(scanSecrets(POS_PATH, positives));
  assert.deepEqual([...got].sort((a, b) => a[0] - b[0]), [...expected].sort((a, b) => a[0] - b[0]));
});

test("negative controls yield nothing", () => {
  assert.deepEqual(scanSecrets("app/settings.py", negatives), []);
  assert.deepEqual(scanSecrets("app/.env", negatives), []);
});

test("every rule has a positive and a negative control", () => {
  const pos = new Set([...markers(template, "expect").values()].flat());
  const neg = new Set([...markers(negatives, "safe").values()].flat());
  assert.deepEqual(SECRET_RULES.map((r) => r.id).filter((id) => !pos.has(id)), []);
  assert.deepEqual(SECRET_RULES.map((r) => r.id).filter((id) => !neg.has(id)), []);
});

test("precision and recall on fixtures", (t) => {
  const expected = markers(template, "expect");
  const findings = [...scanSecrets(POS_PATH, positives), ...scanSecrets("app/settings.py", negatives)];
  let tp = 0;
  let fp = 0;
  const pos = scanSecrets(POS_PATH, positives);
  for (const f of pos) (expected.get(f.location!.startLine!) ?? []).includes(f.ruleId) ? tp++ : fp++;
  fp += findings.length - pos.length;
  let fn = 0;
  for (const [line, ids] of expected) for (const id of ids) if (!pos.some((f) => f.location!.startLine === line && f.ruleId === id)) fn++;
  t.diagnostic(`secret fixtures: tp=${tp} fp=${fp} fn=${fn} precision=${(tp / (tp + fp)).toFixed(3)} recall=${(tp / (tp + fn)).toFixed(3)} rules=${SECRET_RULES.length}`);
  assert.equal(fp, 0);
  assert.equal(fn, 0);
});

test("redaction: no secret value, or any 8-character piece of it, appears in finding JSON", () => {
  const findings = scanSecrets(POS_PATH, positives);
  const json = JSON.stringify(findings);
  for (const [name, v] of Object.entries(values)) {
    assert.ok(!json.includes(v), `${name} leaked in full`);
    for (let i = 0; i + 8 <= v.length; i++) {
      const piece = v.slice(i, i + 8);
      if (name === "JWT" && i < 20) continue; // the JWT header is a fixed public prefix
      assert.ok(!json.includes(piece), `${name} leaked a fragment: ${piece.slice(0, 2)}..`);
    }
  }
  for (const f of findings) assert.match(f.location!.snippet!, /\*\*\*\*/);
});

test("redact keeps at most 4 characters", () => {
  assert.equal(redact("ghp_abcdefghijklmnop"), "ghp_****");
  assert.equal(redact("abcdefgh"), "ab****");
  assert.equal(redact("abc"), "****");
  assert.equal(redactSpans("a=SECRETVALUE12345;b=OTHERVALUE999999", [{ start: 2, end: 18 }, { start: 21, end: 37 }]), "a=SECR****;b=OTHE****");
  assert.equal(redactSpans("x=ABCDEFGHIJKLMNOPQRST", [{ start: 2, end: 12 }, { start: 8, end: 22 }]), "x=ABCD****");
});

test("fingerprint hashes the secret value: same value same fingerprint, different value different", () => {
  const v = values.GITHUB_TOKEN!;
  const a = scanSecrets("src/a.ts", `const t = "${v}";`)[0]!;
  const b = scanSecrets("src/a.ts", `\n\n// moved\nexport const t = "${v}";`)[0]!;
  assert.equal(a.fingerprint, b.fingerprint);
  const other = "ghp" + "_" + new Fake(7).chars(ALNUM, 36);
  const c = scanSecrets("src/a.ts", `const t = "${other}";`)[0]!;
  assert.notEqual(a.fingerprint, c.fingerprint);
  assert.ok(!a.fingerprint.includes(v));
});

test("finding shape", () => {
  const f = scanSecrets("src/a.ts", `  const key = "${values.STRIPE_KEY}";`)[0]!;
  assert.equal(f.kind, "secret");
  assert.equal(f.severity, "critical");
  assert.equal(f.source, "bf-secrets");
  assert.deepEqual(f.cwe, ["CWE-798"]);
  assert.equal(f.fix?.type, "rotate");
  assert.equal(f.location?.startLine, 1);
  assert.equal(f.location?.startColumn, 16);
  assert.equal(f.location?.snippet, 'const key = "sk_l****";');
});

test("severity tiers", () => {
  const sev = (id: string) => SECRET_RULES.find((r) => r.id === id)!.severity;
  for (const id of ["BF-SECRET-AWS-ACCESS-KEY", "BF-SECRET-AWS-SECRET-KEY", "BF-SECRET-STRIPE-LIVE-KEY", "BF-SECRET-GCP-SERVICE-ACCOUNT", "BF-SECRET-AZURE-STORAGE-KEY"]) assert.equal(sev(id), "critical", id);
  assert.equal(sev("BF-SECRET-JWT"), "medium");
  assert.equal(sev("BF-SECRET-GENERIC"), "medium");
  assert.equal(sev("BF-SECRET-GITHUB-TOKEN"), "high");
});

test("confidence is lower in test, fixture, example and docs paths", () => {
  const line = `token = "${values.GITHUB_TOKEN}"`;
  const prod = scanSecrets("src/a.py", line)[0]!.confidence;
  for (const p of ["test/a.py", "test/fixtures/a.json", "examples/a.py", "docs/setup.md", "config/.env.example", "app/settings.sample.py"]) {
    const c = scanSecrets(p, line)[0]!.confidence;
    assert.ok(c < prod, `${p}: ${c} !< ${prod}`);
  }
});

test("generic rule is skipped in lockfiles, minified files and very long lines; specific rules still run", () => {
  const generic = `api_secret = "${values.GENERIC_SECRET}"`;
  assert.equal(scanSecrets("src/a.py", generic).length, 1);
  assert.equal(scanSecrets("package-lock.json", generic).length, 0);
  assert.equal(scanSecrets("dist/app.min.js", generic).length, 0);
  assert.equal(scanSecrets("src/a.js", generic + ";" + "x".repeat(600)).length, 0);
  assert.equal(scanSecrets("package-lock.json", `"t": "${values.NPM_TOKEN}"`)[0]?.ruleId, "BF-SECRET-NPM-TOKEN");
});

test("generic rule: unquoted values only in config files, entropy gate", () => {
  const unq = `API_TOKEN=${values.GENERIC_SECRET}`;
  assert.equal(scanSecrets(".env", unq)[0]?.ruleId, "BF-SECRET-GENERIC");
  assert.equal(scanSecrets("config/app.yaml", `api_token: ${values.GENERIC_SECRET}`)[0]?.ruleId, "BF-SECRET-GENERIC");
  assert.deepEqual(scanSecrets("src/a.js", unq), []);
  assert.deepEqual(scanSecrets("src/a.py", 'password = "abababababababababab"'), []);
  assert.ok(shannonEntropy("abababababababababab") < 3.5);
  assert.ok(shannonEntropy(values.GENERIC_SECRET!) >= 3.5);
});

test("inline bf-ignore suppresses with reason, on the same line or the line above", () => {
  const same = scanSecrets("src/a.py", `token = "${values.GITHUB_TOKEN}"  # bf-ignore BF-SECRET-GITHUB-TOKEN revoked on 2026-12-01`)[0]!;
  assert.deepEqual(same.suppressed, { by: "inline", reason: "revoked on 2026-12-01" });
  const above = scanSecrets("src/a.py", `# bf-ignore: BF-SECRET-SLACK-TOKEN test workspace only\nslack = "${values.SLACK_TOKEN}"`)[0]!;
  assert.equal(above.suppressed?.reason, "test workspace only");
  const wrong = scanSecrets("src/a.py", `token = "${values.GITHUB_TOKEN}"  # bf-ignore BF-SECRET-JWT`)[0]!;
  assert.equal(wrong.suppressed, undefined);
  // A reason written before the secret on the same line must not leak it.
  const before = scanSecrets("src/a.ts", `/* bf-ignore BF-SECRET-GITHUB-TOKEN rotated */ const t = "${values.GITHUB_TOKEN}";`)[0]!;
  assert.ok(before.suppressed);
  assert.ok(!JSON.stringify(before).includes(values.GITHUB_TOKEN!.slice(4, 12)));
});

test("multi-line PEM: one finding spanning the block, body lines not rescanned", () => {
  const text = `x\n-----BEGIN EC PRIVATE KEY-----\n${values.PEM_LINE_1}\n${values.PEM_LINE_2}\n-----END EC PRIVATE KEY-----\n`;
  const f = scanSecrets("keys/server.key", text);
  assert.equal(f.length, 1);
  assert.equal(f[0]!.location!.startLine, 2);
  assert.equal(f[0]!.location!.endLine, 5);
  const pgp = scanSecrets("k.asc", `-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n${values.PEM_LINE_1}\n${values.PEM_LINE_2}\n-----END PGP PRIVATE KEY BLOCK-----`);
  assert.equal(pgp[0]?.ruleId, "BF-SECRET-PRIVATE-KEY");
});

test("AWS documentation example keys are not reported", () => {
  assert.deepEqual(scanSecrets("README.md", 'k = "AKIA' + 'IOSFODNN7EXAMPLE"'), []);
  assert.deepEqual(scanSecrets("README.md", 'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY' + 'EXAMPLEKEY"'), []);
});

test("placeholder and all-zero vendor-format values are not reported", () => {
  const lines = [
    `const t = "${"ghp" + "_" + "0".repeat(36)}";`,
    `const t2 = "${"ghp" + "_" + "x".repeat(36)}";`,
    `const t3 = "${"ghp" + "_" + "X".repeat(36)}";`,
    `const s = "${"sk" + "_live_" + "x".repeat(24)}";`,
    `STRIPE_SECRET_KEY=${"sk" + "_live_" + "xxxx".repeat(6)}`,
    `const a = "${"AKIA" + "X".repeat(16)}";`,
    `const g = "${"AI" + "za" + "X".repeat(35)}";`,
    `const n = "${"npm" + "_" + "abc".repeat(12)}";`,
  ];
  for (const l of lines) assert.deepEqual(scanSecrets("config.js", l).map((f) => f.ruleId), [], l);
  // Real-looking values on the same shapes are still found.
  assert.equal(scanSecrets("config.js", `const t = "${values.GITHUB_TOKEN}";`)[0]?.ruleId, "BF-SECRET-GITHUB-TOKEN");
  assert.equal(scanSecrets("config.js", `const a = "${values.AWS_ACCESS_KEY}";`)[0]?.ruleId, "BF-SECRET-AWS-ACCESS-KEY");
});

test("generic rule keeps unquoted values that contain '#'", () => {
  const pw = "Rk8" + "#vW2qLm9zTp4XyZ";
  const env = scanSecrets(".env", `DB_PASSWORD=${pw}`);
  assert.equal(env[0]?.ruleId, "BF-SECRET-GENERIC");
  const props = scanSecrets("src/main/resources/application.properties", `spring.datasource.password=${pw}`);
  assert.equal(props[0]?.ruleId, "BF-SECRET-GENERIC");
  for (const f of [...env, ...props]) assert.ok(!f.location!.snippet!.includes(pw.slice(4)));
  // An inline comment after whitespace is not part of the value.
  assert.deepEqual(scanSecrets(".env", "DB_PASSWORD=short # a comment that is long enough"), []);
});

test("redactSecretsInText masks every secret on a line, not only the first", () => {
  const pw = "Sup3rS3cret" + "Passw0rdQ";
  const line = `ENV DB_PASSWORD=${pw} AWS_SECRET_ACCESS_KEY=${values.AWS_SECRET_KEY}`;
  const out = redactSecretsInText(line);
  assert.ok(!out.includes(pw), out);
  assert.ok(!out.includes(values.AWS_SECRET_KEY!.slice(4)), out);
  const curl = `RUN curl -H "Authorization: token ${values.GITHUB_TOKEN}" https://x | sh`;
  assert.ok(!redactSecretsInText(curl).includes(values.GITHUB_TOKEN!.slice(4)));
  const tail = redactSecretsInText("DB_PASSWORD=Sup3rS3cretPassw0rd!\npassword: hunter2hunter2\nok line", { aggressive: true });
  assert.ok(!tail.includes("Sup3rS3cretPassw0rd") && !tail.includes("hunter2hunter2"), tail);
  assert.ok(tail.includes("ok line"));
  // Secret finding snippets mask the other secrets on the same line as well.
  const f = scanSecrets("Dockerfile", line);
  for (const x of f) assert.ok(!x.location!.snippet!.includes(pw), x.location!.snippet);
});

test("two secrets on one line are both redacted in each snippet", () => {
  const line = `a = "${values.GITHUB_TOKEN}"; b = "${values.NPM_TOKEN}"`;
  const f = scanSecrets("src/a.py", line);
  assert.equal(f.length, 2);
  for (const x of f) {
    assert.ok(!x.location!.snippet!.includes(values.GITHUB_TOKEN!.slice(4, 12)));
    assert.ok(!x.location!.snippet!.includes(values.NPM_TOKEN!.slice(4, 12)));
  }
});

test("rule metadata", () => {
  const ids = new Set<string>();
  for (const r of SECRET_RULES) {
    assert.match(r.id, /^BF-SECRET-[A-Z0-9-]+$/);
    assert.ok(!ids.has(r.id));
    ids.add(r.id);
    assert.ok(r.pattern.global && r.pattern.hasIndices, `${r.id} needs g and d flags`);
    assert.ok(!/[\u2013\u2014]/.test(r.title + r.description), r.id);
  }
});

function file(path: string, content: string): SourceFile {
  return { path, absPath: "/virtual/" + path, size: content.length, read: () => content };
}

test("secretsScanner.run reports coverage and findings, partial on read errors", async () => {
  const logs: string[] = [];
  const bad: SourceFile = { path: "bad.txt", absPath: "/virtual/bad.txt", size: 1, read: () => { throw new Error("EACCES"); } };
  const ctx: ScanContext = {
    root: "/virtual",
    files: [file("src/a.ts", `const t = "${values.GITHUB_TOKEN}";`), file("README.md", "hello"), bad],
    policy: structuredClone(DEFAULT_POLICY),
    options: { offline: true, cacheDir: "/tmp/none", useExternal: false, failOn: "high" },
    log: (m) => logs.push(m),
  };
  const out = await secretsScanner.run(ctx);
  assert.equal(out.findings.length, 1);
  assert.equal(out.coverage.scanner, "secrets");
  assert.equal(out.coverage.status, "partial");
  assert.equal(out.coverage.filesExamined, 2);
  assert.equal(logs.length, 1);
  ctx.files = ctx.files.slice(0, 2);
  assert.equal((await secretsScanner.run(ctx)).coverage.status, "ran");
});
