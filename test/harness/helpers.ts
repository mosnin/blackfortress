// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Shared helpers for the harness tests: temporary repositories, a fixed
// stepping clock and stub scanners that make findings from file content.

import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fingerprint } from "../../src/fingerprint.js";
import type { Finding, PackageRef, ScanContext, Scanner, ScannerCoverage, ScannerOutput } from "../../src/model.js";
import type { ScanHooks } from "../../src/scan.js";

export function tempRepo(files: Record<string, string> = {}): string {
  const root = mkdtempSync(join(tmpdir(), "bf-harness-"));
  writeFiles(root, files);
  return root;
}

export function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, text);
  }
}

export function cleanup(root: string): void {
  rmSync(root, { recursive: true, force: true });
}

/** A clock that starts at a fixed instant and moves one second per call. */
export function steppingClock(start = "2026-12-20T10:00:00.000Z"): () => Date {
  let t = Date.parse(start);
  return () => {
    const d = new Date(t);
    t += 1000;
    return d;
  };
}

/**
 * A stub "sast" scanner: every line containing VULN-<NAME> becomes a high
 * code finding BF-TEST-<NAME>. The fingerprint follows the real rules: kind,
 * rule, path and matched text, no line number.
 */
export function markerScanner(status: () => ScannerCoverage["status"] = () => "ran"): Scanner {
  return {
    id: "sast",
    version: "test",
    async run(ctx: ScanContext): Promise<ScannerOutput> {
      const findings: Finding[] = [];
      for (const file of ctx.files) {
        const lines = file.read().split("\n");
        lines.forEach((line, i) => {
          const m = /VULN-([A-Z]+)/.exec(line);
          if (!m) return;
          const ruleId = `BF-TEST-${m[1]}`;
          const severity = m[1] === "LOW" ? "low" : "high";
          findings.push({
            fingerprint: fingerprint({ kind: "code", ruleId, path: file.path, matched: line.trim() }),
            kind: "code",
            ruleId,
            title: `Test marker ${m[1]}`,
            description: "A marker planted by the test.",
            severity,
            confidence: 0.9,
            location: { path: file.path, startLine: i + 1, snippet: line.trim() },
            fix: { type: "edit", summary: "Remove the marker.", automatable: true },
            source: "bf-sast",
          });
        });
      }
      return { findings, coverage: { scanner: "sast", status: status(), filesExamined: ctx.files.length } };
    },
  };
}

export interface FakeAdvisory {
  id: string;
  pkg: PackageRef;
  target?: string;
}

/** A stub "sca" scanner with a mutable package list and advisory list. */
export function stubSca(state: { packages: PackageRef[]; advisories: FakeAdvisory[] }): Scanner {
  return {
    id: "sca",
    version: "test",
    async run(): Promise<ScannerOutput> {
      const findings: Finding[] = state.advisories.map((a) => ({
        fingerprint: fingerprint({ kind: "dependency", ruleId: a.id, path: a.pkg.manifest, packageKey: `${a.pkg.ecosystem}/${a.pkg.name}` }),
        kind: "dependency",
        ruleId: a.id,
        title: `${a.id} in ${a.pkg.name}`,
        description: "Fake advisory.",
        severity: "high",
        confidence: 1,
        package: a.pkg,
        fix: a.target ? { type: "upgrade", summary: `Upgrade to ${a.target}`, targetVersion: a.target, automatable: true } : { type: "upgrade", summary: "No fix", automatable: false },
        source: "bf-sca",
      }));
      return { findings, packages: state.packages, coverage: { scanner: "sca", status: "ran" }, advisorySource: "offline" };
    },
  };
}

export function hooksWith(scanners: Scanner[], now = steppingClock()): ScanHooks {
  return {
    now,
    scanners,
    licenseScan: () => ({ findings: [], coverage: { scanner: "license", status: "ran" } }),
  };
}

export function gitAvailable(): boolean {
  try {
    execFileSync("git", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

export function gitInit(root: string): void {
  const g = (...args: string[]): void => {
    execFileSync("git", ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd: root, stdio: "ignore" });
  };
  g("init", "-q", "-b", "main");
  g("add", "-A");
  g("commit", "-q", "-m", "initial");
}
