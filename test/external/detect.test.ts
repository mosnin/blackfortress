// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Detection with stub executables on a private PATH, plus adapter runs
// against stub tools that emit canned output. Linux and macOS only.

import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ScanContext } from "../../src/model.js";
import { DEFAULT_POLICY } from "../../src/policy.js";
import { detectExternalScanners, which, SEMGREP_NOTE } from "../../src/external/index.js";

const isWin = process.platform === "win32";

function stub(dir: string, name: string, body: string): void {
  const p = join(dir, name);
  writeFileSync(p, `#!/bin/sh\n${body}\n`);
  chmodSync(p, 0o755);
}

function ctx(root: string, logs: string[], offline = false): ScanContext {
  return {
    root,
    files: [],
    policy: structuredClone(DEFAULT_POLICY),
    options: { offline, cacheDir: join(root, ".cache"), useExternal: true, failOn: "high" },
    log: (m) => logs.push(m),
  };
}

test("which finds executables only", { skip: isWin }, () => {
  const dir = mkdtempSync(join(tmpdir(), "bf-which-"));
  try {
    stub(dir, "tool-a", "exit 0");
    writeFileSync(join(dir, "not-exec"), "x");
    assert.equal(which("tool-a", { PATH: dir }), join(dir, "tool-a"));
    assert.equal(which("not-exec", { PATH: dir }), undefined);
    assert.equal(which("missing", { PATH: dir }), undefined);
    assert.equal(which("../tool-a", { PATH: dir }), undefined);
    assert.equal(which("tool-a", { PATH: "relative/dir" }), undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("detectExternalScanners and adapters with stub tools", { skip: isWin }, async () => {
  const bin = mkdtempSync(join(tmpdir(), "bf-bin-"));
  const root = mkdtempSync(join(tmpdir(), "bf-root-"));
  try {
    stub(bin, "osv-scanner", [
      'if [ "$1" = "--version" ]; then echo "osv-scanner version: 2.3.0"; exit 0; fi',
      `echo '{"results":[{"source":{"path":"'"$PWD"'/package-lock.json","type":"lockfile"},"packages":[{"package":{"name":"minimist","version":"1.2.5","ecosystem":"npm"},"vulnerabilities":[{"id":"GHSA-xvch-5gv4-984h","summary":"Prototype Pollution in minimist","affected":[{"package":{"ecosystem":"npm","name":"minimist"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.6"}]}]}]}],"groups":[{"ids":["GHSA-xvch-5gv4-984h"],"aliases":["CVE-2021-44906"],"max_severity":"9.8"}]}]}]}'`,
      'echo "args: $*" >&2',
      "exit 1",
    ].join("\n"));
    stub(bin, "gitleaks", [
      'if [ "$1" = "version" ]; then echo "8.30.0"; exit 0; fi',
      'if [ "$1" != "dir" ]; then exit 2; fi',
      'case "$*" in *--redact*) ;; *) exit 3;; esac',
      'while [ $# -gt 0 ]; do if [ "$1" = "--report-path" ]; then shift; out="$1"; fi; shift; done',
      `echo '[{"RuleID":"github-pat","Description":"GitHub token","File":"src/a.js","StartLine":3,"EndLine":3,"StartColumn":5,"Match":"REDACTED","Secret":"REDACTED","Tags":[]}]' > "$out"`,
      "exit 1",
    ].join("\n"));
    stub(bin, "opengrep", ['if [ "$1" = "--version" ]; then echo "1.6.0"; exit 0; fi', `echo '{"results":[],"errors":[]}'`].join("\n"));
    stub(bin, "semgrep", 'echo "1.99.0"');

    const names = detectExternalScanners({ env: { PATH: bin } }).map((s) => `${s.id}@${s.version}`);
    assert.deepEqual(names, ["osv-scanner@2.3.0", "gitleaks@8.30.0", "opengrep@1.6.0"]);

    const notes: string[] = [];
    const withSemgrep = detectExternalScanners({ env: { PATH: bin, BF_ALLOW_SEMGREP: "1" }, log: (m) => notes.push(m) });
    assert.deepEqual(withSemgrep.map((s) => s.id), ["osv-scanner", "gitleaks", "opengrep", "semgrep"]);
    assert.deepEqual(notes, [SEMGREP_NOTE]);

    const scanners = detectExternalScanners({ env: { PATH: bin } });
    const logs: string[] = [];
    const osv = await scanners[0]!.run(ctx(root, logs));
    assert.equal(osv.coverage.status, "ran");
    assert.equal(osv.findings.length, 1);
    assert.equal(osv.findings[0]!.package!.manifest, "package-lock.json");
    assert.equal(osv.findings[0]!.severity, "critical");

    const offline = await scanners[0]!.run(ctx(root, logs, true));
    assert.equal(offline.coverage.status, "skipped");

    const gl = await scanners[1]!.run(ctx(root, logs));
    assert.equal(gl.coverage.status, "ran");
    assert.deepEqual(gl.findings.map((f) => [f.ruleId, f.location!.path]), [["gitleaks/github-pat", "src/a.js"]]);

    const og = await scanners[2]!.run(ctx(root, logs));
    assert.equal(og.coverage.status, "skipped", "no local rules directory");
    mkdirSync(join(root, ".blackfortress", "rules"), { recursive: true });
    const og2 = await scanners[2]!.run(ctx(root, logs));
    assert.equal(og2.coverage.status, "ran");
  } finally {
    rmSync(bin, { recursive: true, force: true });
    rmSync(root, { recursive: true, force: true });
  }
});

test("adapters report failure on error exit codes", { skip: isWin }, async () => {
  const bin = mkdtempSync(join(tmpdir(), "bf-bin-"));
  const root = mkdtempSync(join(tmpdir(), "bf-root-"));
  try {
    stub(bin, "osv-scanner", 'if [ "$1" = "--version" ]; then echo "2.3.0"; exit 0; fi\necho "boom" >&2\nexit 127');
    stub(bin, "gitleaks", 'if [ "$1" = "version" ]; then echo "8.30.0"; exit 0; fi\nexit 126');
    const [osv, gl] = detectExternalScanners({ env: { PATH: bin } });
    const r1 = await osv!.run(ctx(root, []));
    assert.equal(r1.coverage.status, "failed");
    assert.match(r1.coverage.detail!, /exit 127: boom/);
    const r2 = await gl!.run(ctx(root, []));
    assert.equal(r2.coverage.status, "failed");
    stub(bin, "osv-scanner", 'if [ "$1" = "--version" ]; then echo "2.3.0"; exit 0; fi\nexit 128');
    const [osv2] = detectExternalScanners({ env: { PATH: bin } });
    assert.equal((await osv2!.run(ctx(root, []))).coverage.status, "skipped");
  } finally {
    rmSync(bin, { recursive: true, force: true });
    rmSync(root, { recursive: true, force: true });
  }
});
