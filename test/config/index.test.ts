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

const POD = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      image: a:1.0.0\n      securityContext:\n        privileged: true\n";

test("a manifest is known by its keys, quoted or not, whatever a comment says", () => {
  const rules = (text: string): string[] => checkConfigFile("k8s/a.yaml", text).map((f) => f.ruleId).sort();
  assert.ok(rules(POD).includes("BF-CONFIG-K8S-NO-RESOURCE-LIMITS"));
  for (const text of [POD.replace("apiVersion", '"apiVersion"').replace("kind", "'kind'"), `# rendered from {{ name }}\n${POD}`, POD.replaceAll("\n", "\r"), JSON.stringify({ apiVersion: "v1", kind: "Pod", spec: { containers: [{ name: "c", image: "a:1.0.0", securityContext: { privileged: true } }] } }, null, 2)]) {
    assert.deepEqual(rules(text), rules(POD), text);
  }
});

test("a template names itself as a file that was not checked in full", async () => {
  const template = POD.replace("name: p", "name: {{ .Release.Name }}");
  const run = async (text: string) => (await configScanner.run(ctx([file("k8s/a.yaml", text)]))).coverage;
  const left = (await run(template)).incompleteFiles!;
  assert.deepEqual(left.map((f) => [f.path, f.reason]), [["k8s/a.yaml", "a template, so settings that are missing in it are not reported"]]);
  assert.equal((await run(template)).status, "ran");
  assert.equal((await run(`${template}# more\n`)).incompleteFiles![0]!.sha256, left[0]!.sha256);
  assert.equal("incompleteFiles" in (await run(POD)), false);
});

test("a finding quotes the file, and shows where the line has more words", () => {
  const snippet = (path: string, text: string, rule: string): string | undefined => checkConfigFile(path, text).find((f) => f.ruleId === rule)!.location!.snippet;
  assert.equal(snippet(".netrc", "machine example.invalid login a password abcdefgh1234\n", "BF-CONFIG-NETRC-PASSWORD"), "... password ab**********");
  assert.equal(snippet("k8s/a.yaml", POD.replace("privileged: true", "capabilities:\n          add: [ALL]"), "BF-CONFIG-K8S-DANGEROUS-CAPABILITY"), "add: [ALL]");
});

test("quoting is linear in the file", () => {
  const time = (n: number): number => {
    const t0 = process.cpuUsage();
    const found = checkConfigFile("Dockerfile", `FROM a:1.0.0\n${"RUN sudo true\n".repeat(n)}USER a\n`);
    const t = process.cpuUsage(t0);
    assert.equal(found[0]!.otherLocations!.length, n - 1);
    return (t.user + t.system) / 1000;
  };
  time(1000);
  assert.ok(time(60_000) < 6000);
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
