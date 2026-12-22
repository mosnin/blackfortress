// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Adapter for gitleaks. Always runs with --redact and writes its report to a
// private temporary file, so secret values never reach stdout, logs or the
// finding model. The parser additionally refuses to copy Match or Secret.

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Finding, Scanner, ScannerOutput } from "../model.js";
import { fingerprint } from "../fingerprint.js";
import { compareVersions, isRecord, num, relPath, str, arr } from "./util.js";
import { parseVersion, probeTool, runTool } from "./exec.js";

export const GITLEAKS_SOURCE = "gitleaks";

export interface GitleaksParseResult {
  ok: boolean;
  findings: Finding[];
  errors: string[];
}

/**
 * Parses a gitleaks JSON report (an array of leak objects with RuleID,
 * Description, File, StartLine, EndLine, StartColumn, Commit, Tags).
 * Match, Secret, Author and Email are never copied.
 */
export function parseGitleaksJson(text: string, root: string): GitleaksParseResult {
  if (text.trim() === "") return { ok: true, findings: [], errors: [] };
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    return { ok: false, findings: [], errors: [`gitleaks report is not valid JSON: ${(e as Error).message}`] };
  }
  if (doc === null) return { ok: true, findings: [], errors: [] };
  if (!Array.isArray(doc)) return { ok: false, findings: [], errors: ["gitleaks report is not a JSON array"] };
  const findings: Finding[] = [];
  const errors: string[] = [];
  const ordinals = new Map<string, number>();
  const leaks = doc.filter(isRecord).map((l) => ({
    rule: str(l.RuleID) ?? "unknown",
    description: str(l.Description) ?? "",
    path: relPath(str(l.File) ?? "", root),
    startLine: num(l.StartLine),
    endLine: num(l.EndLine),
    startColumn: num(l.StartColumn),
    commit: str(l.Commit) ?? "",
    tags: arr(l.Tags).filter((t): t is string => typeof t === "string"),
  }));
  leaks.sort((a, b) => (a.path === b.path ? (a.startLine ?? 0) - (b.startLine ?? 0) || (a.startColumn ?? 0) - (b.startColumn ?? 0) : a.path < b.path ? -1 : 1));
  for (const l of leaks) {
    if (!l.path) {
      errors.push(`gitleaks leak for rule ${l.rule} has no file`);
      continue;
    }
    const ruleId = `gitleaks/${l.rule}`;
    const key = `${l.path}\u0000${l.commit}\u0000${l.rule}`;
    const n = (ordinals.get(key) ?? 0) + 1;
    ordinals.set(key, n);
    const f: Finding = {
      // The value is redacted, so identity is rule, file, commit and occurrence order.
      fingerprint: fingerprint({ kind: "secret", ruleId, path: l.path, matched: `${l.commit}#${n}` }),
      kind: "secret",
      ruleId,
      title: `Possible secret (${l.rule}) in ${l.path}`,
      description: (l.description || `gitleaks rule ${l.rule} matched.`) + (l.commit ? ` Found in commit ${l.commit.slice(0, 12)}.` : ""),
      severity: "high",
      confidence: 0.8,
      location: { path: l.path },
      cwe: ["CWE-798"],
      fix: {
        type: "rotate",
        summary: "Revoke and rotate the credential, then remove it from the source and load it from a secret store or environment variable.",
        automatable: false,
      },
      source: GITLEAKS_SOURCE,
    };
    if (l.startLine !== undefined && l.startLine >= 1) f.location!.startLine = l.startLine;
    if (l.endLine !== undefined && l.endLine >= 1) f.location!.endLine = l.endLine;
    if (l.startColumn !== undefined && l.startColumn >= 1) f.location!.startColumn = l.startColumn;
    findings.push(f);
  }
  return { ok: true, findings, errors };
}

/** True when this gitleaks version has the `dir` subcommand (8.19 and later). */
export function gitleaksHasDir(version: string, helpText = ""): boolean {
  if (/^\s+dir\b/m.test(helpText)) return true;
  if (version === "unknown") return false;
  return compareVersions(version, "8.19.0") >= 0;
}

export function gitleaksArgs(useDir: boolean, reportPath: string): string[] {
  const common = ["--report-format", "json", "--report-path", reportPath, "--redact", "--no-banner", "--exit-code", "1", "--log-level", "error"];
  return useDir ? ["dir", ".", ...common] : ["detect", "--no-git", "--source", ".", ...common];
}

/** Builds the gitleaks adapter for the binary at `bin`. */
export function gitleaksAdapter(bin: string): Scanner {
  const version = parseVersion(probeTool(bin, ["version"])) ?? "unknown";
  const useDir = gitleaksHasDir(version, version === "unknown" ? probeTool(bin, ["--help"]) : "");
  return {
    id: "gitleaks",
    version,
    async run(ctx): Promise<ScannerOutput> {
      const started = Date.now();
      const dir = mkdtempSync(join(tmpdir(), "bf-gitleaks-"));
      const report = join(dir, "report.json");
      try {
        ctx.log(`gitleaks ${version}: scanning (${useDir ? "dir" : "detect --no-git"})`);
        const run = await runTool(bin, gitleaksArgs(useDir, report), { cwd: ctx.root });
        const durationMs = Date.now() - started;
        // stderr is not copied anywhere: even redacted, it may echo file content.
        if (run.error) return { findings: [], coverage: { scanner: "gitleaks", status: "failed", detail: run.error, durationMs } };
        if (run.code !== 0 && run.code !== 1) return { findings: [], coverage: { scanner: "gitleaks", status: "failed", detail: `exit ${run.code}`, durationMs } };
        let text = "";
        try {
          text = readFileSync(report, "utf8");
        } catch {
          if (run.code === 1) return { findings: [], coverage: { scanner: "gitleaks", status: "failed", detail: "leaks reported but no report file was written", durationMs } };
        }
        const parsed = parseGitleaksJson(text, ctx.root);
        if (!parsed.ok) return { findings: [], coverage: { scanner: "gitleaks", status: "failed", detail: parsed.errors.join("; "), durationMs } };
        return {
          findings: parsed.findings,
          coverage: { scanner: "gitleaks", status: parsed.errors.length ? "partial" : "ran", durationMs, ...(parsed.errors.length ? { detail: parsed.errors.slice(0, 5).join("; ") } : {}) },
        };
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  };
}
