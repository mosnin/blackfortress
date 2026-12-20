// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { rmSync, symlinkSync, writeFileSync, mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cargoRootLicense, collectLicenses, detectProjectLicense, licenseFromMetadata, readInside } from "../../src/license/collect.js";
import type { PackageRef } from "../../src/model.js";
import { materialize } from "./helpers.js";

const npm = (name: string, version: string, manifest = "package-lock.json"): PackageRef => ({ ecosystem: "npm", name, version, manifest });

test("npm licenses from lockfile and installed package.json", () => {
  const root = materialize("npm-project");
  try {
    const pkgs = [
      npm("permissive", "1.0.0"),
      npm("gpl-lib", "2.0.0"),
      npm("@scope/apache", "0.1.0"),
      npm("nested", "0.0.1"),
      npm("legacy-lib", "4.0.0"),
      npm("mismatch", "5.0.0"),
      npm("mystery", "9.9.9"),
      { ecosystem: "npm", name: "declared", version: "1.0.0", manifest: "package-lock.json", license: "Apache 2.0" } as PackageRef,
    ];
    const { packages, sources } = collectLicenses(root, pkgs);
    assert.deepEqual(packages.map((p) => p.license), ["MIT", "GPL-3.0-only", "Apache-2.0", "ISC", "MIT OR Apache-2.0", undefined, undefined, "Apache-2.0"]);
    assert.deepEqual(sources, ["lockfile", "lockfile", "lockfile", "lockfile", "installed", undefined, undefined, "declared"]);
    assert.equal(pkgs[0]!.license, undefined, "input packages are not mutated");
    assert.deepEqual(detectProjectLicense(root), { license: "MIT", source: "LICENSE" });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("PyPI licenses from .venv dist-info METADATA", () => {
  const root = materialize("py-project");
  try {
    const py = (name: string, version: string): PackageRef => ({ ecosystem: "PyPI", name, version, manifest: "requirements.txt" });
    const { packages } = collectLicenses(root, [py("requests", "2.32.0"), py("Six", "1.16.0"), py("gpl-thing", "1.0"), py("longtext", "0.1"), py("six", "9.9"), py("absent", "1.0")]);
    assert.deepEqual(packages.map((p) => p.license), ["Apache-2.0", "MIT", "GPL-3.0-only", "BSD-3-Clause", undefined, undefined]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("Cargo root crate license only", () => {
  const root = materialize("cargo-project");
  try {
    const crate = (name: string): PackageRef => ({ ecosystem: "crates.io", name, version: "0.1.0", manifest: "Cargo.lock" });
    const { packages } = collectLicenses(root, [crate("fixture-crate"), crate("serde")]);
    assert.deepEqual(packages.map((p) => p.license), ["MIT OR Apache-2.0", undefined]);
    assert.equal(detectProjectLicense(root).license, "MIT OR Apache-2.0");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("Cargo.toml parsing", () => {
  assert.deepEqual(cargoRootLicense('[package]\nname = "x" # c\nlicense = "MIT"\n'), { name: "x", license: "MIT" });
  assert.deepEqual(cargoRootLicense('[dependencies]\nlicense = "MIT"\n'), {});
});

test("METADATA precedence", () => {
  assert.equal(licenseFromMetadata("Name: a\nLicense-Expression: MIT\nLicense: GPLv3\n"), "MIT");
  assert.equal(licenseFromMetadata("Name: a\nLicense: UNKNOWN\nClassifier: License :: OSI Approved :: MIT License\nClassifier: License :: OSI Approved :: Apache Software License\n"), "MIT OR Apache-2.0");
  assert.equal(licenseFromMetadata("Name: a\n\nLicense: MIT\n"), undefined);
});

test("symlinks that escape the root are not read", () => {
  const outside = mkdtempSync(join(tmpdir(), "bf-outside-"));
  const root = mkdtempSync(join(tmpdir(), "bf-root-"));
  try {
    writeFileSync(join(outside, "package.json"), JSON.stringify({ name: "evil", version: "1.0.0", license: "MIT" }));
    mkdirSync(join(root, "node_modules"), { recursive: true });
    symlinkSync(outside, join(root, "node_modules", "evil"));
    assert.equal(readInside(root, join(root, "node_modules", "evil", "package.json")), undefined);
    const { packages } = collectLicenses(root, [npm("evil", "1.0.0")]);
    assert.equal(packages[0]!.license, undefined);
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});
