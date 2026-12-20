// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { Ecosystem } from "../../src/model.js";
import { encodePurlComponent, purlFor } from "../../src/report/purl.js";

const table = JSON.parse(readFileSync(fileURLToPath(new URL("../../../test/fixtures/report/purls.json", import.meta.url)), "utf8")) as Array<{
  ecosystem: Ecosystem;
  name: string;
  version: string;
  purl: string;
}>;

for (const row of table) {
  test(`purl for ${row.ecosystem} ${row.name}`, () => {
    assert.equal(purlFor(row), row.purl);
  });
}

test("purl without version has no @ suffix", () => {
  assert.equal(purlFor({ ecosystem: "npm", name: "lodash", version: "" }), "pkg:npm/lodash");
});

test("encodePurlComponent encodes reserved characters and UTF-8", () => {
  assert.equal(encodePurlComponent("a@b/c?d#e"), "a%40b%2Fc%3Fd%23e");
  assert.equal(encodePurlComponent("1:2.0"), "1:2.0");
  assert.equal(encodePurlComponent("\u00e9"), "%C3%A9");
});
