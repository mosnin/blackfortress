// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkCredFile, credFileKind } from "../../src/config/credfiles.js";
import { fixture, ids } from "./helpers.js";

test(".npmrc literal token is critical and redacted", () => {
  const hits = checkCredFile("npmrc", fixture("bad.npmrc.fixture"));
  assert.deepEqual(ids(hits), ["BF-CONFIG-NPMRC-AUTH-TOKEN"]);
  assert.equal(hits[0]!.rule.severity, "critical");
  assert.equal(hits[0]!.line, 2);
  assert.ok(!hits[0]!.snippet!.includes("FAKEFAKEFAKE"));
});

test(".npmrc environment reference is clean", () => {
  assert.deepEqual(checkCredFile("npmrc", fixture("good.npmrc.fixture")), []);
});

test(".pypirc and .netrc passwords", () => {
  assert.deepEqual(ids(checkCredFile("pypirc", fixture("bad.pypirc.fixture"))), ["BF-CONFIG-PYPIRC-PASSWORD"]);
  assert.deepEqual(ids(checkCredFile("netrc", fixture("bad.netrc.fixture"))), ["BF-CONFIG-NETRC-PASSWORD"]);
  assert.deepEqual(checkCredFile("pypirc", "[pypi]\nusername = __token__\npassword = ${PYPI_TOKEN}\n"), []);
  assert.deepEqual(checkCredFile("netrc", "machine example.com login me\n"), []);
});

test("credential file names", () => {
  assert.equal(credFileKind(".npmrc"), "npmrc");
  assert.equal(credFileKind("pkg/.npmrc"), "npmrc");
  assert.equal(credFileKind(".pypirc"), "pypirc");
  assert.equal(credFileKind("_netrc"), "netrc");
  assert.equal(credFileKind("npmrc.md"), undefined);
});
