// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { gapsElsewhere } from "../../src/harness/util.js";
import type { ScannerCoverage, UnreadFile } from "../../src/model.js";

const gap = (over: Partial<UnreadFile> = {}): UnreadFile => ({ path: "api/package.json", reason: "no lockfile", sha256: "aa", ...over });
const sca = (notRead?: UnreadFile[], status: ScannerCoverage["status"] = "partial"): ScannerCoverage[] => [{ scanner: "sca", status, ...(notRead ? { notRead } : {}) }];
const check = (before: ScannerCoverage[], after: ScannerCoverage[], path = "package-lock.json"): boolean => gapsElsewhere("dependency", path, before, after);

test("a partial scan confirms a fix only when its gaps are old, unchanged and elsewhere", () => {
  assert.equal(check(sca([gap()]), sca([gap()])), true);
  assert.equal(check(sca([gap(), gap({ path: "b/package.json" })]), sca([gap()])), true, "fewer gaps than before");
  assert.equal(check(sca([gap()]), sca([gap()]), "api/package.json"), false, "the file of the finding itself");
  assert.equal(check(sca([gap()]), sca([gap({ sha256: "bb" })])), false, "the dependency may have moved into it");
  assert.equal(check(sca([gap()]), sca([gap({ reason: "truncated" })])), false);
  assert.equal(check(sca([]), sca([gap()])), false, "a new gap");
  assert.equal(check(sca(undefined, "ran"), sca([gap()])), false);
  const { sha256: _, ...unknown } = gap();
  assert.equal(check(sca([unknown]), sca([unknown])), false, "content that nobody read");
  assert.equal(check(sca([gap()]), sca()), false, "other gaps, or a scanner that does not say");
  assert.equal(check(sca([gap()]), sca([gap()], "failed")), false);
});
