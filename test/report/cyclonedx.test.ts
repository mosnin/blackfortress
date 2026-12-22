// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { toCycloneDx, uuidFromHex } from "../../src/report/cyclonedx.js";
import { sampleResult } from "./sample.js";

test("top level CycloneDX 1.6 fields", () => {
  const bom = toCycloneDx(sampleResult());
  assert.equal(bom.bomFormat, "CycloneDX");
  assert.equal(bom.specVersion, "1.6");
  assert.equal(bom.version, 1);
  assert.match(bom.serialNumber, /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(bom.metadata.timestamp, "2026-12-20T10:00:05.000Z");
  assert.deepEqual(bom.metadata.tools.components.map((c) => [c.type, c.name, c.version]), [["application", "BlackFortress", "0.1.0"]]);
  assert.equal(bom.metadata.component.name, "acme-shop");
  assert.equal(bom.metadata.component.type, "application");
});

test("serial number is derived deterministically from resultSha256", () => {
  const a = toCycloneDx(sampleResult());
  const b = toCycloneDx(sampleResult());
  const c = toCycloneDx(sampleResult({ resultSha256: "f".repeat(64) }));
  assert.equal(a.serialNumber, b.serialNumber);
  assert.notEqual(a.serialNumber, c.serialNumber);
  assert.equal(uuidFromHex("0123456789abcdef0123456789abcdef"), "01234567-89ab-5def-8123-456789abcdef");
});

test("components are deduplicated by purl with bom-ref = purl and license expressions", () => {
  const bom = toCycloneDx(sampleResult());
  const refs = bom.components.map((c) => c["bom-ref"]);
  assert.equal(new Set(refs).size, refs.length);
  for (const c of bom.components) assert.equal(c["bom-ref"], c.purl);
  assert.ok(refs.includes("pkg:npm/lodash@4.17.15"));
  assert.ok(refs.includes("pkg:pypi/django-rest@3.14.0"));
  assert.ok(refs.includes("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"));
  // added from a finding even though it is not in packages
  assert.ok(refs.includes("pkg:npm/%40acme/widget@1.0.0-beta.1"));
  const log4j = bom.components.find((c) => c.purl?.startsWith("pkg:maven/"))!;
  assert.equal(log4j.group, "org.apache.logging.log4j");
  assert.equal(log4j.name, "log4j-core");
  assert.deepEqual(log4j.licenses, [{ expression: "Apache-2.0 OR MIT" }]);
  const widget = bom.components.find((c) => c.purl?.includes("widget"))!;
  assert.equal(widget.group, "@acme");
  assert.equal(widget.licenses, undefined);
});

test("vulnerabilities come from dependency findings only", () => {
  const bom = toCycloneDx(sampleResult());
  assert.deepEqual(bom.vulnerabilities.map((v) => v.id), ["GHSA-35jh-r3h4-6jhm", "GHSA-aaaa-bbbb-cccc", "GHSA-p6mc-m468-83gw"]);
  const v = bom.vulnerabilities.find((x) => x.id === "GHSA-p6mc-m468-83gw")!;
  assert.deepEqual(v.source, { name: "OSV", url: "https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw" });
  assert.deepEqual(v.ratings, [{ severity: "high", method: "CVSSv31", score: 7.4, vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H" }]);
  assert.deepEqual(v.cwes, [770, 1321]);
  assert.deepEqual(v.affects, [{ ref: "pkg:npm/lodash@4.17.15", versions: [{ version: "4.17.15", status: "affected" }] }]);
  assert.deepEqual(v.analysis, { state: "in_triage" });
  assert.deepEqual(v.references, [{ id: "CVE-2020-8203", source: { name: "OSV", url: "https://osv.dev/vulnerability/CVE-2020-8203" } }]);
  assert.equal(v.recommendation, "Upgrade lodash to 4.17.21");
  const componentRefs = new Set(bom.components.map((c) => c["bom-ref"]));
  for (const vv of bom.vulnerabilities) for (const a of vv.affects) assert.ok(componentRefs.has(a.ref), a.ref);
});

test("suppressed findings map to analysis states", () => {
  const bom = toCycloneDx(sampleResult());
  const fp = bom.vulnerabilities.find((x) => x.id === "GHSA-aaaa-bbbb-cccc")!;
  assert.equal(fp.analysis.state, "false_positive");
  assert.equal(fp.ratings[0]!.method, "other");
  const r = sampleResult();
  r.findings[0]!.suppressed = { reason: "Not reachable from our code", by: "policy" };
  const v = toCycloneDx(r).vulnerabilities.find((x) => x.id === "GHSA-p6mc-m468-83gw")!;
  assert.deepEqual(v.analysis, { state: "not_affected", detail: "Not reachable from our code" });
});

test("CVSS 4 ratings use the CVSSv4 method and bom-refs stay unique", () => {
  const r = sampleResult();
  const base = r.findings[0]!;
  r.findings = [
    { ...base, cvss: { version: "4.0", vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", score: 9.3 } },
    { ...base, package: { ...base.package!, version: "4.17.16" } },
  ];
  const bom = toCycloneDx(r);
  assert.equal(bom.vulnerabilities[0]!.ratings[0]!.method, "CVSSv4");
  const refs = bom.vulnerabilities.map((v) => v["bom-ref"]);
  assert.equal(new Set(refs).size, refs.length);
});

test("no dependencies section is emitted", () => {
  const bom = toCycloneDx(sampleResult()) as unknown as Record<string, unknown>;
  assert.equal(bom.dependencies, undefined);
});
