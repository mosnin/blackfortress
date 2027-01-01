// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { addIgnore } from "../../src/harness/ignore.js";
import { cleanup, tempRepo } from "./helpers.js";

const NOW = new Date("2026-12-20T12:00:00Z");

test("addIgnore appends a validated rule and keeps other keys", () => {
  const root = tempRepo({ ".blackfortress.json": JSON.stringify({ failOn: "medium", custom: { keep: true }, verify: { commands: ["npm test"], protect: ["e2e/**"] } }) });
  try {
    const r = addIgnore(root, { ruleId: "GHSA-aaaa-bbbb-cccc", reason: "Not reachable: only used in the build script", expires: "2027-06-30", owner: "sec-team" }, { now: NOW });
    assert.equal(r.policy.ignores.length, 1);
    assert.equal(r.policy.failOn, "medium");
    const doc = JSON.parse(readFileSync(join(root, ".blackfortress.json"), "utf8"));
    assert.deepEqual(doc.custom, { keep: true });
    assert.deepEqual(doc.verify.protect, ["e2e/**"]);
    assert.equal(doc.ignores[0].owner, "sec-team");
    assert.throws(() => addIgnore(root, { ruleId: "GHSA-aaaa-bbbb-cccc", reason: "Second copy of the same rule", expires: "2027-01-31" }, { now: NOW }), /already exists/);
  } finally {
    cleanup(root);
  }
});

test("addIgnore enforces the expiry window, the reason and a target", () => {
  const root = tempRepo({});
  try {
    assert.throws(() => addIgnore(root, { ruleId: "X", reason: "a valid long reason", expires: "2028-01-01" }, { now: NOW }), /more than 365 days/);
    assert.throws(() => addIgnore(root, { ruleId: "X", reason: "a valid long reason", expires: "2026-01-01" }, { now: NOW }), /in the past/);
    assert.throws(() => addIgnore(root, { ruleId: "X", reason: "short", expires: "2027-01-01" }, { now: NOW }), /reason/);
    assert.throws(() => addIgnore(root, { reason: "a valid long reason", expires: "2027-01-01" }, { now: NOW }), /fingerprint, a ruleId or a path/);
    assert.throws(() => addIgnore(root, { path: "**", reason: "a valid long reason", expires: "2027-01-01" }, { now: NOW }), /every path/);
    assert.throws(() => addIgnore(root, { ruleId: "X", reason: "a valid long reason", expires: "next year" }, { now: NOW }), /YYYY-MM-DD/);
    const ok = addIgnore(root, { fingerprint: "bf1:0123", reason: "Accepted until the vendor ships a fix", expires: "2027-12-20" }, { now: NOW });
    assert.equal(ok.rule.expires, "2027-12-20");
  } finally {
    cleanup(root);
  }
});

test("addIgnore refuses to rewrite a broken policy file", () => {
  const root = tempRepo({ ".blackfortress.json": "{ broken" });
  try {
    assert.throws(() => addIgnore(root, { ruleId: "X", reason: "a valid long reason", expires: "2027-01-01" }, { now: NOW }), /not a valid JSON object/);
    assert.equal(readFileSync(join(root, ".blackfortress.json"), "utf8"), "{ broken");
  } finally {
    cleanup(root);
  }
});
