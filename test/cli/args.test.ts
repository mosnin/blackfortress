// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin

import { test } from "node:test";
import assert from "node:assert/strict";
import { describeFinding, exitCodeFor, hookOutput, main, parseArgs, parseSeverity, safeText, UsageError, type CliIo, type FlagSpec } from "../../src/cli.js";
import { VERSION } from "../../src/version.js";

const SPEC: FlagSpec = {
  format: { type: "string", short: "f" },
  offline: { type: "boolean" },
  scanners: { type: "string", multiple: true },
};

test("parseArgs: positionals, long, inline, short and boolean flags", () => {
  const p = parseArgs(["repo", "--format", "sarif", "--offline"], SPEC);
  assert.deepEqual(p.positionals, ["repo"]);
  assert.equal(p.flags["format"], "sarif");
  assert.equal(p.flags["offline"], true);
  assert.equal(parseArgs(["--format=json"], SPEC).flags["format"], "json");
  assert.equal(parseArgs(["-f", "markdown"], SPEC).flags["format"], "markdown");
});

test("parseArgs: repeatable flags split on commas", () => {
  const p = parseArgs(["--scanners", "sca,secrets", "--scanners=sast"], SPEC);
  assert.deepEqual(p.flags["scanners"], ["sca", "secrets", "sast"]);
});

test("parseArgs: -- ends option parsing", () => {
  const p = parseArgs(["--offline", "--", "--format"], SPEC);
  assert.deepEqual(p.positionals, ["--format"]);
});

test("parseArgs: errors are UsageErrors", () => {
  assert.throws(() => parseArgs(["--nope"], SPEC), UsageError);
  assert.throws(() => parseArgs(["-x"], SPEC), UsageError);
  assert.throws(() => parseArgs(["--format"], SPEC), /needs a value/);
  assert.throws(() => parseArgs(["--format", "--offline"], SPEC), /needs a value/);
  assert.throws(() => parseArgs(["--offline=yes"], SPEC), /does not take a value/);
  assert.throws(() => parseArgs(["--format", "a", "--format", "b"], SPEC), /more than once/);
});

test("parseSeverity accepts the five severities in any case", () => {
  assert.equal(parseSeverity("HIGH", "--fail-on"), "high");
  assert.equal(parseSeverity(undefined, "--fail-on"), undefined);
  assert.throws(() => parseSeverity("severe", "--fail-on"), UsageError);
});

test("exitCodeFor follows the verdict rules", () => {
  assert.equal(exitCodeFor("pass", false), 0);
  assert.equal(exitCodeFor("fail", false), 1);
  assert.equal(exitCodeFor("fail", true), 1);
  assert.equal(exitCodeFor("hold", false), 1);
  assert.equal(exitCodeFor("hold", true), 0);
});

test("safeText neutralizes terminal escapes and bidi overrides", () => {
  assert.equal(safeText("a\u001b[31mb\u202ec\nd"), "a?[31mb?c\nd");
});

test("hookOutput never auto-allows; deny and ask carry the reason", () => {
  assert.deepEqual(hookOutput({ decision: "allow" }), {});
  assert.deepEqual(hookOutput({ decision: "deny", reason: "secret in command" }), {
    hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: "secret in command" },
  });
  assert.deepEqual(hookOutput({ decision: "ask" }), { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask" } });
});

function fakeIo(): CliIo & { out: string; err: string } {
  const io = {
    out: "",
    err: "",
    stdout: { write: (s: string) => (io.out += s) },
    stderr: { write: (s: string) => (io.err += s) },
    readStdin: async () => "",
    env: {},
    cwd: process.cwd(),
  };
  return io;
}

test("main: help, version and usage errors", async () => {
  let io = fakeIo();
  assert.equal(await main([], io), 0);
  assert.match(io.out, /Usage: bf <command>/);
  for (const t of ["fix [path]", "--open-pr", "--run-commands", "--allow-major"]) assert.ok(io.out.includes(t), t);
  io = fakeIo();
  assert.equal(await main(["version"], io), 0);
  assert.equal(io.out, VERSION + "\n");
  io = fakeIo();
  assert.equal(await main(["frobnicate"], io), 2);
  assert.equal(io.err.trim().split("\n").length, 1);
  assert.match(io.err, /unknown command/);
  io = fakeIo();
  assert.equal(await main(["scan", "--format", "pdf"], io), 2);
  assert.match(io.err, /--format must be one of/);
  io = fakeIo();
  assert.equal(await main(["ignore", "GHSA-x", "--reason", "accepted", "--expires", "2001-01-01"], io), 2);
  assert.match(io.err, /expires must be in the future/);
  io = fakeIo();
  assert.equal(await main(["explain"], io), 2);
});

test("explain names every installed version and every place", () => {
  const text = describeFinding({
    fingerprint: "bf1:x", kind: "dependency", ruleId: "GHSA-1", title: "t", description: "d", severity: "high", confidence: 1, source: "bf-sca",
    location: { path: "a", startLine: 1 },
    otherLocations: [{ path: "a", startLine: 9 }],
    package: { ecosystem: "npm", name: "two-line", version: "1.0.0", manifest: "package-lock.json", affected: [{ version: "1.0.0", direct: true, targetVersion: "1.0.5" }, { version: "2.0.0", direct: false, path: "p > two-line" }] },
  });
  assert.match(text, /two-line@1\.0\.0 \(package-lock\.json, direct\), fixed in 1\.0\.5/);
  assert.match(text, /two-line@2\.0\.0 \(package-lock\.json, transitive\)\ndependency path: p > two-line/);
  assert.match(text, /also at: a:9/);
});
