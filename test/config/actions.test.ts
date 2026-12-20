// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkWorkflow, isWorkflowPath } from "../../src/config/actions.js";
import { count, fixture, ids } from "./helpers.js";

test("bad workflow triggers the Actions rules", () => {
  const hits = checkWorkflow(fixture("bad-workflow.yml.fixture"));
  assert.deepEqual(ids(hits), [
    "BF-CONFIG-GHA-PERSIST-CREDENTIALS",
    "BF-CONFIG-GHA-PRT-CHECKOUT",
    "BF-CONFIG-GHA-SCRIPT-INJECTION",
    "BF-CONFIG-GHA-SCRIPT-INJECTION",
    "BF-CONFIG-GHA-SECRET-ECHO",
    "BF-CONFIG-GHA-UNPINNED-ACTION",
    "BF-CONFIG-GHA-UNPINNED-ACTION",
    "BF-CONFIG-GHA-WRITE-ALL",
  ]);
  const prt = hits.find((h) => h.rule.id === "BF-CONFIG-GHA-PRT-CHECKOUT")!;
  assert.equal(prt.rule.severity, "critical");
  assert.equal(prt.line, 10);
  const inj = hits.filter((h) => h.rule.id === "BF-CONFIG-GHA-SCRIPT-INJECTION").map((h) => h.line);
  assert.deepEqual(inj, [16, 18]);
  const unpinned = hits.filter((h) => h.rule.id === "BF-CONFIG-GHA-UNPINNED-ACTION");
  assert.deepEqual(unpinned.map((h) => h.severity), ["low", "medium"]);
  assert.equal(hits.find((h) => h.rule.id === "BF-CONFIG-GHA-SECRET-ECHO")!.line, 17);
});

test("hardened workflow is clean", () => {
  assert.deepEqual(checkWorkflow(fixture("good-workflow.yml.fixture")), []);
});

test("missing top-level permissions is low, satisfied by job-level permissions", () => {
  const base = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: make\n";
  const hits = checkWorkflow(base);
  assert.deepEqual(ids(hits), ["BF-CONFIG-GHA-NO-PERMISSIONS"]);
  assert.equal(hits[0]!.rule.severity, "low");
  const jobPerms = "on: push\njobs:\n  a:\n    runs-on: x\n    permissions:\n      contents: read\n    steps:\n      - run: make\n";
  assert.deepEqual(checkWorkflow(jobPerms), []);
});

test("injection patterns", () => {
  const wf = (expr: string): number =>
    count(checkWorkflow(`on: issues\npermissions: {}\njobs:\n  a:\n    steps:\n      - run: echo "${expr}"\n`), "BF-CONFIG-GHA-SCRIPT-INJECTION");
  assert.equal(wf("${{ github.event.issue.title }}"), 1);
  assert.equal(wf("${{ github.event.comment.body }}"), 1);
  assert.equal(wf("${{ github.event.head_commit.message }}"), 1);
  assert.equal(wf("${{ github.event.commits[0].author.name }}"), 1);
  assert.equal(wf("${{ github.event.pull_request.head.label }}"), 1);
  assert.equal(wf("${{ github.event.review.body }}"), 1);
  assert.equal(wf("${{github.head_ref}}"), 1);
  assert.equal(wf("${{ github.event.issue.number }}"), 0);
  assert.equal(wf("${{ github.event.pull_request.head.sha }}"), 0);
  assert.equal(wf("${{ github.ref_name }}"), 0);
  assert.equal(wf("$TITLE"), 0);
});

test("github-script inline script is checked for injection", () => {
  const text = [
    "on: issue_comment",
    "permissions: {}",
    "jobs:",
    "  a:",
    "    steps:",
    "      - uses: actions/github-script@0123456789abcdef0123456789abcdef01234567",
    "        with:",
    "          script: |",
    "            console.log(\"${{ github.event.comment.body }}\")",
  ].join("\n");
  const hits = checkWorkflow(text);
  assert.equal(count(hits, "BF-CONFIG-GHA-SCRIPT-INJECTION"), 1);
  assert.equal(hits.find((h) => h.rule.id === "BF-CONFIG-GHA-SCRIPT-INJECTION")!.line, 9);
});

test("pull_request_target without head checkout is not critical", () => {
  const text = "on: pull_request_target\npermissions:\n  contents: read\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n        with:\n          persist-credentials: false\n";
  assert.deepEqual(checkWorkflow(text), []);
});

test("pull_request checkout of head is not the pull_request_target rule", () => {
  const text = "on: [pull_request]\npermissions: read-all\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n        with:\n          ref: ${{ github.event.pull_request.head.ref }}\n";
  const hits = checkWorkflow(text);
  assert.equal(count(hits, "BF-CONFIG-GHA-PRT-CHECKOUT"), 0);
  assert.equal(count(hits, "BF-CONFIG-GHA-PERSIST-CREDENTIALS"), 1);
});

test("secret echo negative controls", () => {
  const text = "on: push\npermissions: {}\njobs:\n  a:\n    steps:\n      - run: echo \"::add-mask::${{ secrets.X }}\"\n      - run: deploy --token \"${{ secrets.X }}\"\n";
  assert.equal(count(checkWorkflow(text), "BF-CONFIG-GHA-SECRET-ECHO"), 0);
});

test("reusable workflow and docker uses", () => {
  const text = "on: push\npermissions: {}\njobs:\n  a:\n    uses: other-org/repo/.github/workflows/x.yml@main\n  b:\n    steps:\n      - uses: docker://alpine:3.20\n";
  const hits = checkWorkflow(text);
  assert.deepEqual(ids(hits), ["BF-CONFIG-GHA-UNPINNED-ACTION"]);
  assert.equal(hits[0]!.severity, "medium");
});

test("workflow path detection", () => {
  assert.equal(isWorkflowPath(".github/workflows/ci.yml"), true);
  assert.equal(isWorkflowPath("sub/.github/workflows/ci.yaml"), true);
  assert.equal(isWorkflowPath(".github/dependabot.yml"), false);
});
