// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { rmSync } from "node:fs";
import { licenseScan, projectIsPermissive, requiresStrongCopyleft } from "../../src/license/index.js";
import type { PackageRef } from "../../src/model.js";
import { DEFAULT_POLICY } from "../../src/policy.js";
import type { Policy } from "../../src/policy.js";
import { materialize } from "./helpers.js";

const npm = (name: string, version: string): PackageRef => ({ ecosystem: "npm", name, version, manifest: "package-lock.json" });
const PKGS = [npm("permissive", "1.0.0"), npm("gpl-lib", "2.0.0"), npm("agpl-lib", "3.0.0"), npm("dual", "1.1.0"), npm("@scope/apache", "0.1.0"), npm("legacy-lib", "4.0.0"), npm("mystery", "9.9.9")];

function policy(licenses: Policy["licenses"]): Policy {
  return { ...structuredClone(DEFAULT_POLICY), licenses };
}

test("default policy: denied AGPL, GPL conflicts with MIT project, dual license accepted", () => {
  const root = materialize("npm-project");
  try {
    const out = licenseScan(root, PKGS, structuredClone(DEFAULT_POLICY));
    const summary = out.findings.map((f) => `${f.ruleId}:${f.package?.name}:${f.severity}`).sort();
    assert.deepEqual(summary, ["BF-LICENSE-DENIED:agpl-lib:high", "BF-LICENSE-PROJECT-CONFLICT:gpl-lib:medium"]);
    const denied = out.findings.find((f) => f.ruleId === "BF-LICENSE-DENIED")!;
    assert.equal(denied.kind, "license");
    assert.equal(denied.fix?.type, "replace");
    assert.equal(denied.location?.path, "package-lock.json");
    assert.equal(denied.package?.license, "AGPL-3.0-only");
    assert.equal(out.packages!.length, PKGS.length);
    assert.equal(out.packages!.find((p) => p.name === "dual")!.license, "MIT OR GPL-3.0-only");
    assert.equal(out.coverage.scanner, "license");
    assert.equal(out.coverage.status, "ran", "1 unknown of 7 is under 20%");
    assert.match(out.coverage.detail!, /7 packages, 6 with a known license, 1 unknown/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("deny GPL: the dual-licensed package stays acceptable", () => {
  const root = materialize("npm-project");
  try {
    const out = licenseScan(root, PKGS, policy({ deny: ["GPL-3.0-only", "AGPL-3.0-only"] }), { projectLicense: "GPL-3.0-only" });
    assert.deepEqual(out.findings.map((f) => f.package?.name).sort(), ["agpl-lib", "gpl-lib"]);
    assert.ok(out.findings.every((f) => f.ruleId === "BF-LICENSE-DENIED"));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("allow list: unknown is low, unlisted is denied", () => {
  const root = materialize("npm-project");
  try {
    const out = licenseScan(root, PKGS, policy({ deny: [], allow: ["MIT", "Apache-2.0"] }), { projectLicense: "MIT" });
    const summary = out.findings.map((f) => `${f.ruleId}:${f.package?.name}`).sort();
    assert.deepEqual(summary, [
      "BF-LICENSE-DENIED:agpl-lib",
      "BF-LICENSE-DENIED:gpl-lib",
      "BF-LICENSE-UNKNOWN:mystery",
    ]);
    assert.equal(out.findings.find((f) => f.ruleId === "BF-LICENSE-UNKNOWN")!.severity, "low");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("coverage is partial when more than 20% of licenses are unknown", () => {
  const root = materialize("npm-project");
  try {
    const out = licenseScan(root, [npm("permissive", "1.0.0"), npm("mystery", "9.9.9"), npm("nothing", "0.0.0")], structuredClone(DEFAULT_POLICY));
    assert.equal(out.coverage.status, "partial");
    assert.deepEqual(out.findings, [], "unknown licenses are not findings without an allow list");
    const empty = licenseScan(root, [], structuredClone(DEFAULT_POLICY));
    assert.equal(empty.coverage.status, "ran");
    // Lockfiles that never record licenses (pnpm, Cargo, Go, ...) do not make coverage partial.
    const pnpm = licenseScan(root, [{ ecosystem: "npm", name: "ms", version: "2.1.3", manifest: "pnpm-lock.yaml" }, { ecosystem: "crates.io", name: "serde", version: "1.0.0", manifest: "Cargo.lock" }], structuredClone(DEFAULT_POLICY));
    assert.equal(pnpm.coverage.status, "ran");
    assert.match(pnpm.coverage.detail ?? "", /record no license/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("fingerprints are stable across versions of the same package", () => {
  const root = materialize("npm-project");
  try {
    const a = licenseScan(root, [{ ...npm("x", "1.0.0"), license: "AGPL-3.0-only" }], structuredClone(DEFAULT_POLICY));
    const b = licenseScan(root, [{ ...npm("x", "2.0.0"), license: "AGPL-3.0-only" }], structuredClone(DEFAULT_POLICY));
    assert.equal(a.findings[0]!.fingerprint, b.findings[0]!.fingerprint);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("copyleft and permissive helpers", () => {
  assert.equal(requiresStrongCopyleft("GPL-3.0-only"), true);
  assert.equal(requiresStrongCopyleft("MIT OR GPL-3.0-only"), false);
  assert.equal(requiresStrongCopyleft("MIT AND GPL-2.0+"), true);
  assert.equal(requiresStrongCopyleft("GPL-2.0-only WITH Classpath-exception-2.0"), false);
  assert.equal(requiresStrongCopyleft("LGPL-3.0-only"), false);
  assert.equal(projectIsPermissive("MIT OR Apache-2.0"), true);
  assert.equal(projectIsPermissive("GPL-3.0-only"), false);
});

test("every version of a package with a refused license is kept, lowest first", () => {
  const pkgs: PackageRef[] = ["10.0.0", "9.0.0", "9.0.0"].map((version) => ({ ecosystem: "npm", name: "copyleft", version, manifest: "package-lock.json", license: version === "9.0.0" ? "GPL-3.0-only" : "AGPL-3.0-only" }));
  const r = licenseScan("/nonexistent", pkgs, policy({ deny: ["AGPL-3.0-only", "GPL-3.0-only"] }), { projectLicense: "MIT" });
  assert.equal(r.findings.length, 1);
  const f = r.findings[0]!;
  assert.equal(f.package!.version, "9.0.0");
  assert.deepEqual(f.package!.affected!.map((v) => v.version), ["9.0.0", "10.0.0"]);
  assert.match(f.title, /copyleft@10\.0\.0 \(AGPL-3\.0-only\); copyleft@9\.0\.0 \(GPL-3\.0-only\)/);
  assert.match(f.description, /copyleft@9\.0\.0 is licensed GPL-3\.0-only/);
  assert.ok(r.packages!.every((p) => p.affected === undefined), "the inventory is not annotated");
});
