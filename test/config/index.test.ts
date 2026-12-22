// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkConfigFile, classifyConfigPath, configScanner } from "../../src/config/index.js";
import type { ScanContext, SourceFile } from "../../src/model.js";
import { DEFAULT_POLICY } from "../../src/policy.js";
import { fixture } from "./helpers.js";

function file(path: string, content: string): SourceFile {
  return { path, absPath: "/virtual/" + path, size: content.length, read: () => content };
}

function ctx(files: SourceFile[], log: string[] = []): ScanContext {
  return {
    root: "/virtual",
    files,
    policy: structuredClone(DEFAULT_POLICY),
    options: { offline: true, cacheDir: "/tmp/none", useExternal: false, failOn: "high" },
    log: (m) => log.push(m),
  };
}

test("classifies config paths", () => {
  assert.equal(classifyConfigPath("Dockerfile"), "dockerfile");
  assert.equal(classifyConfigPath(".github/workflows/ci.yml"), "workflow");
  assert.equal(classifyConfigPath("docker-compose.yml"), "compose");
  assert.equal(classifyConfigPath("infra/main.tf"), "terraform");
  assert.equal(classifyConfigPath("k8s/app.yaml"), "kubernetes");
  assert.equal(classifyConfigPath(".npmrc"), "credentials");
  assert.equal(classifyConfigPath("src/index.ts"), undefined);
});

test("findings carry rule metadata, location and edit fix", () => {
  const findings = checkConfigFile("Dockerfile", fixture("bad.Dockerfile.fixture"));
  const root = findings.find((f) => f.ruleId === "BF-CONFIG-DOCKER-ROOT-USER")!;
  assert.equal(root.kind, "config");
  assert.equal(root.source, "bf-config");
  assert.deepEqual(root.cwe, ["CWE-250"]);
  assert.equal(root.location?.path, "Dockerfile");
  assert.equal(root.location?.startLine, 10);
  assert.equal(root.fix?.type, "edit");
  assert.match(root.fingerprint, /^bf1:[0-9a-f]{32}$/);
  const ids = new Set(findings.map((f) => f.fingerprint));
  assert.equal(ids.size, findings.length, "fingerprints are unique");
});

test("fingerprints do not depend on line numbers", () => {
  const a = checkConfigFile("Dockerfile", "FROM node:latest\nUSER app\n");
  const b = checkConfigFile("Dockerfile", "\n\n# moved\nFROM node:latest\nUSER app\n");
  assert.equal(a[0]!.fingerprint, b[0]!.fingerprint);
  assert.notEqual(a[0]!.location?.startLine, b[0]!.location?.startLine);
});

test("scanner routes files and reports coverage", async () => {
  const files = [
    file("Dockerfile", fixture("bad.Dockerfile.fixture")),
    file(".github/workflows/ci.yml", fixture("bad-workflow.yml.fixture")),
    file("deploy/app.yaml", fixture("bad-k8s.yaml.fixture")),
    file("config/settings.yaml", "name: not kubernetes\n"),
    file("main.tf", fixture("bad.tf.fixture")),
    file("docker-compose.yml", fixture("bad-compose.yml.fixture")),
    file(".npmrc", fixture("bad.npmrc.fixture")),
    file("src/app.ts", "export const x = 1;\n"),
  ];
  const out = await configScanner.run(ctx(files));
  assert.equal(out.coverage.scanner, "config");
  assert.equal(out.coverage.status, "ran");
  assert.equal(out.coverage.filesExamined, 7);
  const byPath = new Set(out.findings.map((f) => f.location?.path));
  assert.deepEqual([...byPath].sort(), [".github/workflows/ci.yml", ".npmrc", "Dockerfile", "deploy/app.yaml", "docker-compose.yml", "main.tf"]);
  assert.ok(out.findings.every((f) => f.ruleId.startsWith("BF-CONFIG-")));
});

test("unreadable file makes coverage partial and is logged", async () => {
  const bad: SourceFile = { path: "Dockerfile", absPath: "/x", size: 1, read: () => { throw new Error("boom"); } };
  const log: string[] = [];
  const out = await configScanner.run(ctx([bad], log));
  assert.equal(out.coverage.status, "partial");
  assert.equal(log.length, 1);
});

test("the same problem on several lines is one finding that names every line", () => {
  const found = checkConfigFile("Dockerfile", "FROM node:latest AS a\nUSER app\nFROM node:latest AS a\nUSER app\n").filter((f) => f.location?.startLine === 1);
  assert.equal(found.length, 1);
  assert.deepEqual(found[0]!.otherLocations, [{ path: "Dockerfile", startLine: 3 }]);
});
