// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseOsvScannerJson, fixedVersionFor } from "../../src/external/osv-scanner.js";
import { parseGitleaksJson, gitleaksArgs, gitleaksHasDir } from "../../src/external/gitleaks.js";
import { parseOpengrepJson, opengrepArgs } from "../../src/external/opengrep.js";
import { compareVersions } from "../../src/external/util.js";

function fixture(name: string): string {
  return readFileSync(fileURLToPath(new URL(`../../../test/fixtures/external/${name}`, import.meta.url)), "utf8");
}

test("osv-scanner sample: one finding per group, GHSA preferred", () => {
  const { ok, findings, errors } = parseOsvScannerJson(fixture("osv-scanner-sample.json"), "/ROOT");
  assert.equal(ok, true);
  assert.deepEqual(errors, []);
  assert.deepEqual(findings.map((f) => f.ruleId), ["GHSA-g3rq-g295-4j3m", "GHSA-h5c8-rqwp-cp95", "GO-2023-1988"]);
  const [jinja1, jinja2, go] = findings;
  assert.equal(jinja1!.kind, "dependency");
  assert.equal(jinja1!.source, "osv-scanner");
  assert.deepEqual(jinja1!.package, { ecosystem: "PyPI", name: "Jinja2", version: "2.11.2", manifest: "services/api/requirements.txt", affected: [{ version: "2.11.2", targetVersion: "3.1.3" }] });
  assert.equal(jinja1!.severity, "medium");
  assert.deepEqual(jinja1!.cvss, { version: "3.1", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", score: 5.3 });
  assert.deepEqual(jinja1!.cwe, ["CWE-400"]);
  assert.deepEqual(jinja1!.references, ["CVE-2020-28493", "CWE-400", "PYSEC-2021-66"]);
  assert.equal(jinja1!.title, "Jinja2@2.11.2: Regular Expression Denial of Service in Jinja2");
  // The package-level target resolves both advisories.
  assert.equal(jinja1!.fix!.targetVersion, "3.1.3");
  assert.deepEqual(jinja1!.fix!.commands, ['pip install "Jinja2>=3.1.3"']);
  assert.equal(jinja2!.cvss!.score, 5.4);
  assert.equal(go!.severity, "medium", "no score and no database severity falls back to medium");
  assert.equal(go!.cvss, undefined);
  assert.deepEqual(go!.fix!.commands, ["go get golang.org/x/net@v0.13.0", "go mod tidy"]);
  assert.equal(go!.package!.manifest, "go.mod");
  assert.match(jinja1!.fingerprint, /^bf1:[0-9a-f]{32}$/);
  assert.notEqual(jinja1!.fingerprint, jinja2!.fingerprint);
});

test("osv-scanner real 2.3.0 output parses", () => {
  const { ok, findings, errors } = parseOsvScannerJson(fixture("real/osv-scanner-2.3.0.json"), "/ROOT");
  assert.equal(ok, true);
  assert.deepEqual(errors, []);
  assert.ok(findings.length >= 6);
  for (const f of findings) {
    assert.equal(f.package!.manifest, "package-lock.json");
    assert.equal(f.package!.ecosystem, "npm");
    assert.ok(f.ruleId.startsWith("GHSA-"));
  }
  const minimist = findings.find((f) => f.package!.name === "minimist")!;
  assert.equal(minimist.ruleId, "GHSA-xvch-5gv4-984h");
  assert.equal(minimist.severity, "critical");
  assert.equal(minimist.cvss!.score, 9.8);
  assert.deepEqual(minimist.cwe, ["CWE-1321"]);
  assert.equal(minimist.fix!.targetVersion, "1.2.6");
  assert.deepEqual(minimist.fix!.commands, ["npm install minimist@1.2.6"]);
  const proto = findings.find((f) => f.ruleId === "GHSA-p6mc-m468-83gw")!;
  assert.equal(proto.severity, "high");
  assert.ok(proto.references!.includes("CVE-2020-8203"));
});

test("osv-scanner parser rejects garbage", () => {
  assert.equal(parseOsvScannerJson("not json", "/").ok, false);
  assert.equal(parseOsvScannerJson("[]", "/").ok, false);
  assert.deepEqual(parseOsvScannerJson('{"results":[]}', "/"), { ok: true, findings: [], errors: [] });
});

test("fixedVersionFor picks the smallest fix above the installed version", () => {
  const vuln = {
    affected: [
      { package: { ecosystem: "npm", name: "x" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.3" }, { introduced: "2.0.0" }, { fixed: "2.1.0" }] }] },
      { package: { ecosystem: "npm", name: "other" }, ranges: [{ type: "SEMVER", events: [{ fixed: "1.0.1" }] }] },
    ],
  };
  assert.equal(fixedVersionFor(vuln, "x", "npm", "1.0.0"), "1.2.3");
  assert.equal(fixedVersionFor(vuln, "x", "npm", "2.0.5"), "2.1.0");
  assert.equal(fixedVersionFor(vuln, "x", "npm", "3.0.0"), undefined);
});

test("compareVersions", () => {
  assert.ok(compareVersions("1.10.0", "1.9.9") > 0);
  assert.ok(compareVersions("v1.2.3", "1.2.3") === 0);
  assert.ok(compareVersions("1.0.0-beta", "1.0.0") < 0);
  assert.ok(compareVersions("1.0", "1.0.0") === 0);
});

test("gitleaks sample: redacted, relative paths, stable fingerprints without line numbers", () => {
  const text = fixture("gitleaks-sample.json");
  const { ok, findings, errors } = parseGitleaksJson(text, "/ROOT");
  assert.equal(ok, true);
  assert.deepEqual(errors, []);
  assert.equal(findings.length, 3);
  const [a, b, c] = findings;
  assert.equal(a!.ruleId, "gitleaks/generic-api-key");
  assert.equal(a!.kind, "secret");
  assert.equal(a!.source, "gitleaks");
  assert.deepEqual(a!.location, { path: "app/settings.env", startLine: 4, endLine: 4, startColumn: 10 });
  assert.equal(b!.location!.startLine, 9);
  assert.notEqual(a!.fingerprint, b!.fingerprint);
  assert.equal(c!.location!.path, "scripts/notify.sh");
  assert.match(c!.description, /commit 0123456789ab/);
  const serialized = JSON.stringify(findings);
  for (const banned of ["REDACTED", "author@example.invalid", "Example Author"]) assert.ok(!serialized.includes(banned), banned);
  for (const f of findings) assert.equal(f.location!.snippet, undefined);
  // Moving the leak to another line keeps the fingerprint.
  const moved = text.replace('"StartLine": 4', '"StartLine": 5');
  assert.equal(parseGitleaksJson(moved, "/ROOT").findings[0]!.fingerprint, a!.fingerprint);
});

test("gitleaks parser never copies an unredacted secret", () => {
  const leak = [{ RuleID: "github-pat", Description: "d", File: "x.js", StartLine: 1, Match: "token = ghp_FAKEFAKEFAKE", Secret: "ghp_FAKEFAKEFAKE" }];
  const { findings } = parseGitleaksJson(JSON.stringify(leak), "/r");
  assert.equal(findings.length, 1);
  assert.ok(!JSON.stringify(findings).includes("ghp_FAKE"));
});

test("gitleaks real 8.30.0 output parses", () => {
  const { ok, findings } = parseGitleaksJson(fixture("real/gitleaks-8.30.0.json"), "/ROOT");
  assert.equal(ok, true);
  assert.deepEqual(findings.map((f) => [f.ruleId, f.location!.path, f.location!.startLine]), [
    ["gitleaks/aws-access-token", "config.js", 2],
    ["gitleaks/github-pat", "config.js", 3],
  ]);
});

test("gitleaks empty and invalid reports", () => {
  assert.deepEqual(parseGitleaksJson("[]", "/"), { ok: true, findings: [], errors: [] });
  assert.deepEqual(parseGitleaksJson("", "/"), { ok: true, findings: [], errors: [] });
  assert.equal(parseGitleaksJson("{", "/").ok, false);
  assert.equal(parseGitleaksJson("{}", "/").ok, false);
});

test("gitleaks command selection", () => {
  assert.equal(gitleaksHasDir("8.30.0"), true);
  assert.equal(gitleaksHasDir("8.19.0"), true);
  assert.equal(gitleaksHasDir("8.18.4"), false);
  assert.equal(gitleaksHasDir("unknown", "Available Commands:\n  detect  x\n  dir     scan directories\n"), true);
  assert.equal(gitleaksHasDir("unknown", ""), false);
  const dirArgs = gitleaksArgs(true, "/tmp/r.json");
  assert.deepEqual(dirArgs.slice(0, 2), ["dir", "."]);
  assert.ok(dirArgs.includes("--redact"));
  const detectArgs = gitleaksArgs(false, "/tmp/r.json");
  assert.deepEqual(detectArgs.slice(0, 4), ["detect", "--no-git", "--source", "."]);
  assert.ok(detectArgs.includes("--redact"));
});

test("opengrep sample", () => {
  const { ok, findings, errors } = parseOpengrepJson(fixture("opengrep-sample.json"), "/ROOT");
  assert.equal(ok, true);
  assert.equal(errors.length, 1, "warn-level errors are ignored");
  assert.match(errors[0]!, /Invalid rule/);
  assert.equal(findings.length, 3);
  const [evalF, md5, token] = findings;
  assert.equal(evalF!.kind, "code");
  assert.equal(evalF!.source, "opengrep");
  assert.equal(evalF!.severity, "high");
  assert.equal(evalF!.confidence, 0.9);
  assert.deepEqual(evalF!.cwe, ["CWE-95"]);
  assert.deepEqual(evalF!.location, { path: "src/handler.js", startLine: 12, endLine: 12, startColumn: 5, snippet: "    eval(req.query.code);" });
  assert.equal(md5!.location!.path, "lib/crypto.py");
  assert.equal(md5!.severity, "medium");
  assert.equal(md5!.location!.snippet, undefined, "'requires login' is not a snippet");
  assert.equal(md5!.fix!.type, "edit");
  assert.equal(token!.kind, "secret");
  assert.equal(token!.severity, "low");
  assert.equal(token!.location!.snippet, undefined);
  assert.ok(!JSON.stringify(token).includes("FAKE_TOKEN"));
});

test("opengrep args always use an explicit local config", () => {
  assert.deepEqual(opengrepArgs("opengrep", "/r/.blackfortress/rules"), ["scan", "--json", "--config", "/r/.blackfortress/rules", "."]);
  const s = opengrepArgs("semgrep", "/r/.blackfortress/rules");
  assert.ok(s.includes("--metrics=off"));
  assert.ok(!s.some((a) => a === "auto" || a.startsWith("p/") || a.startsWith("r/")));
});
