// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { classifierToSpdx, normalizeLicense, npmLicenseField } from "../../src/license/normalize.js";

test("normalizes common non-SPDX strings", () => {
  const rows: [string, string | undefined][] = [
    ["MIT", "MIT"],
    ["mit", "MIT"],
    ["MIT License", "MIT"],
    ["The MIT License", "MIT"],
    ["Apache 2.0", "Apache-2.0"],
    ["Apache License 2.0", "Apache-2.0"],
    ["Apache License, Version 2.0", "Apache-2.0"],
    ["Apache-2", "Apache-2.0"],
    ["ASL 2.0", "Apache-2.0"],
    ["BSD", "BSD-3-Clause"],
    ["BSD License", "BSD-3-Clause"],
    ["New BSD License", "BSD-3-Clause"],
    ["Simplified BSD", "BSD-2-Clause"],
    ["GPLv3", "GPL-3.0-only"],
    ["GPLv3+", "GPL-3.0-or-later"],
    ["GPL v2 or later", "GPL-2.0-or-later"],
    ["GPLv2", "GPL-2.0-only"],
    ["GPL-3.0", "GPL-3.0-only"],
    ["GPL-2.0+", "GPL-2.0-or-later"],
    ["LGPLv2.1", "LGPL-2.1-only"],
    ["AGPLv3", "AGPL-3.0-only"],
    ["MPL 2.0", "MPL-2.0"],
    ["Mozilla Public License 2.0", "MPL-2.0"],
    ["ISC License", "ISC"],
    ["Unlicense", "Unlicense"],
    ["Public Domain", "LicenseRef-Public-Domain"],
    ["Python Software Foundation License", "PSF-2.0"],
    ["UNLICENSED", "LicenseRef-UNLICENSED"],
    ["(MIT OR Apache-2.0)", "MIT OR Apache-2.0"],
    ["mit OR apache-2.0", "MIT OR Apache-2.0"],
    ["MIT/Apache-2.0", "MIT OR Apache-2.0"],
    ["MIT or Apache 2.0", "MIT OR Apache-2.0"],
    ["Apache-2.0 AND (MIT OR BSD)", "Apache-2.0 AND (MIT OR BSD-3-Clause)"],
    ["GPL-2.0-only WITH classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"],
    ["LicenseRef-Acme-1", "LicenseRef-Acme-1"],
    ["Foo-1.0", "Foo-1.0"],
    ["SEE LICENSE IN LICENSE.md", undefined],
    ["UNKNOWN", undefined],
    ["", undefined],
    ["Totally Custom Terms", undefined],
  ];
  for (const [input, expected] of rows) assert.equal(normalizeLicense(input), expected, input);
});

test("npm legacy license fields", () => {
  assert.equal(npmLicenseField("MIT"), "MIT");
  assert.equal(npmLicenseField({ type: "ISC", url: "x" }), "ISC");
  assert.equal(npmLicenseField(undefined, [{ type: "MIT" }, { type: "Apache-2.0" }]), "MIT OR Apache-2.0");
  assert.equal(npmLicenseField(["BSD-2-Clause"]), "BSD-2-Clause");
  assert.equal(npmLicenseField(undefined, [{ type: "MIT" }, { nope: 1 }]), undefined);
  assert.equal(npmLicenseField(42), undefined);
});

test("Python trove classifiers", () => {
  assert.equal(classifierToSpdx("License :: OSI Approved :: MIT License"), "MIT");
  assert.equal(classifierToSpdx("License :: OSI Approved :: Apache Software License"), "Apache-2.0");
  assert.equal(classifierToSpdx("License :: OSI Approved :: BSD License"), "BSD-3-Clause");
  assert.equal(classifierToSpdx("License :: OSI Approved :: GNU General Public License v3 (GPLv3)"), "GPL-3.0-only");
  assert.equal(classifierToSpdx("License :: OSI Approved :: GNU Lesser General Public License v2 or later (LGPLv2+)"), "LGPL-2.0-or-later");
  assert.equal(classifierToSpdx("License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)"), "MPL-2.0");
  assert.equal(classifierToSpdx("License :: OSI Approved :: ISC License (ISCL)"), "ISC");
  assert.equal(classifierToSpdx("License :: OSI Approved"), undefined);
  assert.equal(classifierToSpdx("Programming Language :: Python"), undefined);
});
