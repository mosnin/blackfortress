// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Adapter for opengrep (and, only when BF_ALLOW_SEMGREP=1, semgrep). It runs
// exclusively with the project's local rules directory, .blackfortress/rules.
// Registry configurations ("auto", "p/...", "r/...", URLs) are never passed:
// registry rules carry their own license terms and are not used here.

import { lstatSync } from "node:fs";
import { join } from "node:path";
import type { Finding, Scanner, ScannerOutput, Severity } from "../model.js";
import { fingerprint } from "../fingerprint.js";
import { arr, isRecord, normalizeCwes, num, relPath, str } from "./util.js";
import { parseVersion, probeTool, runTool, stderrTail } from "./exec.js";

export const LOCAL_RULES_DIR = ".blackfortress/rules";

export interface OpengrepParseResult {
  ok: boolean;
  findings: Finding[];
  errors: string[];
}

function severityOf(word: string | undefined, impact: string | undefined): Severity {
  const i = (impact ?? "").toUpperCase();
  if (i === "CRITICAL") return "critical";
  switch ((word ?? "").toUpperCase()) {
    case "CRITICAL":
      return "critical";
    case "ERROR":
    case "HIGH":
      return "high";
    case "WARNING":
    case "MEDIUM":
      return "medium";
    case "INFO":
    case "LOW":
      return "low";
    case "INVENTORY":
    case "EXPERIMENT":
      return "info";
    default:
      return "medium";
  }
}

function confidenceOf(word: string | undefined): number {
  switch ((word ?? "").toUpperCase()) {
    case "HIGH":
      return 0.9;
    case "MEDIUM":
      return 0.7;
    case "LOW":
      return 0.5;
    default:
      return 0.7;
  }
}

/** True when `lines` is a usable code excerpt rather than a placeholder. */
function usableLines(lines: string | undefined): lines is string {
  return !!lines && lines.trim() !== "" && !/^requires login$/i.test(lines.trim());
}

/**
 * Parses opengrep or semgrep `--json` output: results[] with check_id, path,
 * start/end {line, col}, extra {message, severity, metadata, lines}, and errors[].
 */
export function parseOpengrepJson(text: string, root: string, source = "opengrep"): OpengrepParseResult {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch (e) {
    return { ok: false, findings: [], errors: [`${source} output is not valid JSON: ${(e as Error).message}`] };
  }
  if (!isRecord(doc)) return { ok: false, findings: [], errors: [`${source} output is not a JSON object`] };
  const errors: string[] = [];
  for (const e of arr(doc.errors).filter(isRecord)) {
    const level = (str(e.level) ?? "error").toLowerCase();
    if (level === "warn" || level === "warning" || level === "info") continue;
    const msg = str(e.message) ?? str(e.type) ?? "unknown error";
    errors.push(`${source}: ${msg.replace(/\s+/g, " ").slice(0, 200)}`);
  }
  const findings: Finding[] = [];
  for (const r of arr(doc.results).filter(isRecord)) {
    const checkId = str(r.check_id);
    const path = relPath(str(r.path) ?? "", root);
    if (!checkId || !path) {
      errors.push(`${source}: result without check_id or path`);
      continue;
    }
    const start = isRecord(r.start) ? r.start : {};
    const end = isRecord(r.end) ? r.end : {};
    const extra = isRecord(r.extra) ? r.extra : {};
    const meta = isRecord(extra.metadata) ? extra.metadata : {};
    const message = (str(extra.message) ?? checkId).trim();
    const lines = str(extra.lines);
    const category = (str(meta.category) ?? "").toLowerCase();
    const isSecretRule = category === "secret" || category === "secrets";
    const cwe = normalizeCwes(meta.cwe);
    const startLine = num(start.line);
    const f: Finding = {
      fingerprint: fingerprint({
        kind: isSecretRule ? "secret" : "code",
        ruleId: checkId,
        path,
        matched: usableLines(lines) ? lines : `${startLine ?? 0}`,
      }),
      kind: isSecretRule ? "secret" : "code",
      ruleId: checkId,
      title: message.split(/\r?\n/)[0]!.slice(0, 200),
      description: message,
      severity: severityOf(str(extra.severity), str(meta.impact)),
      confidence: confidenceOf(str(meta.confidence)),
      location: { path },
      source,
    };
    if (startLine !== undefined && startLine >= 1) f.location!.startLine = startLine;
    const endLine = num(end.line);
    if (endLine !== undefined && endLine >= 1) f.location!.endLine = endLine;
    const col = num(start.col);
    if (col !== undefined && col >= 1) f.location!.startColumn = col;
    // Secret-category rules never get a snippet: the matched text may be the secret.
    if (!isSecretRule && usableLines(lines)) f.location!.snippet = lines.replace(/\s+$/g, "").slice(0, 200);
    if (cwe.length) f.cwe = cwe;
    const refs = arr(meta.references).filter((x): x is string => typeof x === "string").slice(0, 10);
    if (refs.length || cwe.length) f.references = [...cwe, ...refs];
    const fixText = str(extra.fix);
    if (fixText !== undefined && !isSecretRule) {
      f.fix = { type: "edit", summary: `Suggested replacement: ${fixText.replace(/\s+/g, " ").slice(0, 200)}`, automatable: false };
    }
    findings.push(f);
  }
  return { ok: true, findings, errors };
}

/** Arguments for a local-rules-only scan. The config is always an explicit local directory. */
export function opengrepArgs(tool: "opengrep" | "semgrep", rulesDir: string): string[] {
  const args = ["scan", "--json", "--config", rulesDir];
  if (tool === "semgrep") args.push("--metrics=off", "--disable-version-check");
  args.push(".");
  return args;
}

function localRulesDir(root: string): string | undefined {
  const dir = join(root, LOCAL_RULES_DIR);
  try {
    const st = lstatSync(dir);
    return st.isDirectory() && !st.isSymbolicLink() ? dir : undefined;
  } catch {
    return undefined;
  }
}

/** Builds an adapter for opengrep or semgrep at `bin`. */
export function opengrepAdapter(bin: string, tool: "opengrep" | "semgrep" = "opengrep"): Scanner {
  const version = parseVersion(probeTool(bin, ["--version"])) ?? "unknown";
  return {
    id: tool,
    version,
    async run(ctx): Promise<ScannerOutput> {
      const started = Date.now();
      const rules = localRulesDir(ctx.root);
      if (!rules) {
        return { findings: [], coverage: { scanner: tool, status: "skipped", detail: `no local rules directory ${LOCAL_RULES_DIR}`, durationMs: 0 } };
      }
      ctx.log(`${tool} ${version}: scanning with local rules from ${LOCAL_RULES_DIR}`);
      const run = await runTool(bin, opengrepArgs(tool, rules), { cwd: ctx.root });
      const durationMs = Date.now() - started;
      if (run.error) return { findings: [], coverage: { scanner: tool, status: "failed", detail: run.error, durationMs } };
      const parsed = parseOpengrepJson(run.stdout, ctx.root, tool);
      if (!parsed.ok) {
        return { findings: [], coverage: { scanner: tool, status: "failed", detail: `exit ${run.code}: ${stderrTail(run.stderr)}`, durationMs } };
      }
      // Exit 0 is clean, 1 means findings with --error; anything else is an error, though partial JSON may still be usable.
      const failedExit = run.code !== 0 && run.code !== 1;
      const status = failedExit || parsed.errors.length ? "partial" : "ran";
      const detail = [failedExit ? `exit ${run.code}` : "", ...parsed.errors.slice(0, 5)].filter(Boolean).join("; ");
      return { findings: parsed.findings, coverage: { scanner: tool, status, durationMs, ...(detail ? { detail } : {}) } };
    },
  };
}
