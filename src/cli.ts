#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The `bf` command. Argument parsing is hand-written (no dependencies). Exit
// codes: 0 pass, 1 fail or hold (or a failed harness check), 2 invalid input,
// invalid policy or any other error. Errors print one line to stderr; set
// BF_DEBUG=1 for stack traces.

import { realpathSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { markStatus } from "./baseline.js";
import { affectedVersions, SEVERITY_ORDER, type Finding, type ScanOptions, type ScanResult, type Severity } from "./model.js";
import { PolicyError } from "./policy.js";
import { toCycloneDx, toJsonForAgents, toMarkdown, toSarif } from "./report/index.js";
import { catalogText, exploitedText } from "./report/util.js";
import { runScan, ScanInputError } from "./scan.js";
import { VERSION } from "./version.js";
import { AcceptError, buildIgnoreRule } from "./mcp/accept.js";
import { lookupRule } from "./mcp/catalog.js";
import { AGENT_TARGETS, HarnessUnavailableError, isInputError, loadHarness, type AgentTarget, type HarnessApi, type HookDecision } from "./mcp/harness-bridge.js";
import { lastScanPath, loadLastScan, readScanFile, saveLastScan, ScanFileError } from "./mcp/lastscan.js";
import { allowedRootsFromEnv, RootError } from "./mcp/roots.js";

// ---------------------------------------------------------------------------
// Argument parsing

export class UsageError extends Error {}

export interface FlagDef {
  type: "boolean" | "string";
  /** String flags only: may be given more than once (and comma-separated). */
  multiple?: boolean;
  short?: string;
}

export type FlagSpec = Record<string, FlagDef>;

export interface ParsedArgs {
  positionals: string[];
  flags: Record<string, string | boolean | string[]>;
}

/**
 * Parses `--name value`, `--name=value`, `-x value`, boolean `--name`, and
 * `--` (everything after is positional). Unknown flags are a UsageError.
 */
export function parseArgs(argv: readonly string[], spec: FlagSpec): ParsedArgs {
  const out: ParsedArgs = { positionals: [], flags: {} };
  const byShort = new Map<string, string>();
  for (const [name, d] of Object.entries(spec)) if (d.short) byShort.set(d.short, name);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--") {
      out.positionals.push(...argv.slice(i + 1));
      break;
    }
    let name: string | undefined;
    let inline: string | undefined;
    if (a.startsWith("--") && a.length > 2) {
      const eq = a.indexOf("=");
      name = eq >= 0 ? a.slice(2, eq) : a.slice(2);
      if (eq >= 0) inline = a.slice(eq + 1);
    } else if (a.startsWith("-") && a.length === 2 && a !== "-") {
      name = byShort.get(a.slice(1));
      if (!name) throw new UsageError(`unknown option ${a}`);
    } else {
      out.positionals.push(a);
      continue;
    }
    const def = spec[name];
    if (!def) throw new UsageError(`unknown option --${name}`);
    if (def.type === "boolean") {
      if (inline !== undefined) throw new UsageError(`--${name} does not take a value`);
      out.flags[name] = true;
      continue;
    }
    let value = inline;
    if (value === undefined) {
      const next = argv[i + 1];
      if (next === undefined || (next.startsWith("-") && next !== "-")) throw new UsageError(`--${name} needs a value`);
      value = next;
      i++;
    }
    if (def.multiple) {
      const prev = out.flags[name];
      const list = Array.isArray(prev) ? prev : [];
      list.push(...value.split(",").map((s) => s.trim()).filter((s) => s.length > 0));
      out.flags[name] = list;
    } else {
      if (out.flags[name] !== undefined) throw new UsageError(`--${name} given more than once`);
      out.flags[name] = value;
    }
  }
  return out;
}

function flagStr(p: ParsedArgs, name: string): string | undefined {
  const v = p.flags[name];
  return typeof v === "string" ? v : undefined;
}

function flagBool(p: ParsedArgs, name: string): boolean {
  return p.flags[name] === true;
}

function flagList(p: ParsedArgs, name: string): string[] | undefined {
  const v = p.flags[name];
  return Array.isArray(v) ? v : undefined;
}

const SEVERITIES = Object.keys(SEVERITY_ORDER) as Severity[];

export function parseSeverity(v: string | undefined, flag: string): Severity | undefined {
  if (v === undefined) return undefined;
  const s = v.toLowerCase();
  if (!(SEVERITIES as string[]).includes(s)) throw new UsageError(`${flag} must be one of ${SEVERITIES.join(", ")}`);
  return s as Severity;
}

function maxPositionals(p: ParsedArgs, n: number, cmd: string): void {
  if (p.positionals.length > n) throw new UsageError(`too many arguments for ${cmd}: ${p.positionals.slice(n).join(" ")}`);
}

// ---------------------------------------------------------------------------
// IO

export interface CliIo {
  stdout: { write(s: string): unknown };
  stderr: { write(s: string): unknown };
  readStdin(): Promise<string>;
  env: NodeJS.ProcessEnv;
  cwd: string;
}

/** Replaces control and bidirectional-override characters so scanned text cannot drive the terminal. */
export function safeText(s: string): string {
  return s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "?");
}

const MAX_STDIN_BYTES = 4 * 1024 * 1024;

function readProcessStdin(): Promise<string> {
  return new Promise((res, rej) => {
    const chunks: Buffer[] = [];
    let size = 0;
    process.stdin.on("data", (c: Buffer) => {
      size += c.length;
      if (size > MAX_STDIN_BYTES) {
        process.stdin.destroy();
        rej(new UsageError("standard input is larger than 4 MiB"));
        return;
      }
      chunks.push(c);
    });
    process.stdin.on("end", () => res(Buffer.concat(chunks).toString("utf8")));
    process.stdin.on("error", rej);
  });
}

// ---------------------------------------------------------------------------
// Scanning

export type OutputFormat = "json" | "sarif" | "cyclonedx" | "markdown" | "agent";
const FORMATS: OutputFormat[] = ["json", "sarif", "cyclonedx", "markdown", "agent"];

export function formatResult(r: ScanResult, format: OutputFormat): string {
  switch (format) {
    case "json":
      return JSON.stringify(r, null, 2) + "\n";
    case "sarif":
      return JSON.stringify(toSarif(r), null, 2) + "\n";
    case "cyclonedx":
      return JSON.stringify(toCycloneDx(r), null, 2) + "\n";
    case "markdown":
      return toMarkdown(r);
    case "agent":
      return JSON.stringify(toJsonForAgents(r), null, 2) + "\n";
  }
}

/** 0 pass; 1 fail; 1 hold unless allowPartial. */
export function exitCodeFor(verdict: ScanResult["verdict"], allowPartial: boolean): number {
  if (verdict === "pass") return 0;
  if (verdict === "hold") return allowPartial ? 0 : 1;
  return 1;
}

export function summaryLine(r: ScanResult): string {
  const s = r.summary;
  const sev = SEVERITIES.filter((k) => s.bySeverity[k] > 0).map((k) => `${s.bySeverity[k]} ${k}`);
  const gaps = r.coverage.filter((c) => c.status === "partial" || c.status === "failed").map((c) => {
    const files = c.notRead ?? [];
    const names = files.slice(0, 3).map((g) => g.path).join(", ") + (files.length > 3 ? ` and ${files.length - 3} more` : "");
    return `${c.scanner} ${c.status}${files.length > 0 ? ` (not checked: ${names})` : ""}`;
  });
  let line = `verdict ${r.verdict} (fail on ${r.failOn}): ${s.active} active finding${s.active === 1 ? "" : "s"}`;
  if (sev.length) line += ` (${sev.join(", ")})`;
  if (s.suppressed) line += `, ${s.suppressed} suppressed`;
  const exploited = r.findings.filter((f) => f.exploited && !f.suppressed).length;
  if (exploited) line += `; ${exploited} known to be exploited`;
  const list = r.inputs.prioritization?.exploited.status;
  if (list === "unavailable") line += "; known exploitation not checked";
  if (list === "stale") line += "; known exploitation checked against an old list";
  if (gaps.length) line += `; incomplete coverage: ${gaps.join(", ")}`;
  return safeText(line);
}

const SCAN_FLAGS: FlagSpec = {
  format: { type: "string", short: "f" },
  output: { type: "string", short: "o" },
  "fail-on": { type: "string" },
  offline: { type: "boolean" },
  "no-network": { type: "boolean" },
  external: { type: "boolean" },
  "allow-partial": { type: "boolean" },
  baseline: { type: "string" },
  scanners: { type: "string", multiple: true },
  "no-save": { type: "boolean" },
  quiet: { type: "boolean", short: "q" },
};

interface ScanRun {
  root: string;
  result: ScanResult;
}

async function scanFromArgs(p: ParsedArgs, io: CliIo, cmd: string): Promise<ScanRun> {
  maxPositionals(p, 1, cmd);
  const root = resolve(io.cwd, p.positionals[0] ?? ".");
  const opts: Partial<ScanOptions> = {};
  const failOn = parseSeverity(flagStr(p, "fail-on"), "--fail-on");
  if (failOn) opts.failOn = failOn;
  if (flagBool(p, "offline") || flagBool(p, "no-network")) opts.offline = true;
  if (flagBool(p, "external")) opts.useExternal = true;
  const scanners = flagList(p, "scanners");
  if (scanners) opts.scanners = scanners;
  const baselineFile = flagStr(p, "baseline");
  const previous = baselineFile ? readScanFile(resolve(io.cwd, baselineFile)) : undefined;
  const debug = io.env["BF_DEBUG"] === "1";
  let result = await runScan(root, opts, { log: (m) => (debug ? io.stderr.write(`bf: ${safeText(m)}\n`) : undefined) });
  if (previous) result = markStatus(result, previous);
  const realRoot = result.inputs.root;
  if (!flagBool(p, "no-save")) {
    try {
      saveLastScan(realRoot, result);
    } catch (e) {
      io.stderr.write(`bf: warning: could not save ${lastScanPath(realRoot)}: ${(e as Error).message}\n`);
    }
  }
  return { root: realRoot, result };
}

function parseFormat(v: string | undefined, allowed: readonly OutputFormat[], fallback: OutputFormat): OutputFormat {
  if (v === undefined) return fallback;
  if (!(allowed as string[]).includes(v)) throw new UsageError(`--format must be one of ${allowed.join(", ")}`);
  return v as OutputFormat;
}

function emit(text: string, outFile: string | undefined, io: CliIo): void {
  if (outFile) writeFileSync(resolve(io.cwd, outFile), text);
  else io.stdout.write(text);
}

async function cmdScan(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, SCAN_FLAGS);
  const format = parseFormat(flagStr(p, "format"), FORMATS, "json");
  const { result } = await scanFromArgs(p, io, "scan");
  const outFile = flagStr(p, "output");
  emit(formatResult(result, format), outFile, io);
  if (!flagBool(p, "quiet") && (outFile || format !== "markdown")) io.stderr.write(`bf: ${summaryLine(result)}\n`);
  return exitCodeFor(result.verdict, flagBool(p, "allow-partial"));
}

async function cmdCheck(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, SCAN_FLAGS);
  const format = parseFormat(flagStr(p, "format"), FORMATS, "json");
  const { result } = await scanFromArgs(p, io, "check");
  const outFile = flagStr(p, "output");
  if (outFile) emit(formatResult(result, format), outFile, io);
  if (!flagBool(p, "quiet")) io.stderr.write(safeText(toMarkdown(result, { maxFindings: 20 })));
  io.stderr.write(`bf: ${summaryLine(result)}\n`);
  return exitCodeFor(result.verdict, flagBool(p, "allow-partial"));
}

async function cmdSbom(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, {
    format: { type: "string", short: "f" },
    output: { type: "string", short: "o" },
    offline: { type: "boolean" },
    "no-network": { type: "boolean" },
  });
  maxPositionals(p, 1, "sbom");
  parseFormat(flagStr(p, "format"), ["cyclonedx"], "cyclonedx");
  const root = resolve(io.cwd, p.positionals[0] ?? ".");
  const opts: Partial<ScanOptions> = { scanners: ["sca", "license"] };
  if (flagBool(p, "offline") || flagBool(p, "no-network")) opts.offline = true;
  const result = await runScan(root, opts);
  emit(JSON.stringify(toCycloneDx(result), null, 2) + "\n", flagStr(p, "output"), io);
  const sca = result.coverage.find((c) => c.scanner === "sca");
  if (sca?.status === "failed") {
    io.stderr.write(`bf: dependency inventory failed: ${safeText(sca.detail ?? "unknown error")}\n`);
    return 1;
  }
  if (sca?.status === "skipped") io.stderr.write("bf: no lockfiles found; the SBOM lists no components\n");
  return 0;
}

// ---------------------------------------------------------------------------
// explain

function loadScanFor(p: ParsedArgs, io: CliIo): { root: string; result: ScanResult | null; source: string } {
  const root = resolve(io.cwd, flagStr(p, "path") ?? ".");
  const from = flagStr(p, "from");
  if (from) {
    const file = resolve(io.cwd, from);
    return { root, result: readScanFile(file), source: file };
  }
  return { root, result: loadLastScan(root), source: lastScanPath(root) };
}

export function describeFinding(f: Finding): string {
  const lines: string[] = [];
  lines.push(`${f.ruleId}  [${f.severity}, ${f.kind}, confidence ${f.confidence}]`);
  lines.push(`fingerprint: ${f.fingerprint}`);
  lines.push(`title: ${f.title}`);
  if (f.location) lines.push(`location: ${f.location.path}${f.location.startLine ? ":" + f.location.startLine : ""}`);
  if (f.location?.snippet) lines.push(`snippet: ${f.location.snippet}`);
  for (const l of f.otherLocations ?? []) lines.push(`also at: ${l.path}${l.startLine ? ":" + l.startLine : ""}`);
  for (const v of f.package ? affectedVersions(f.package) : []) {
    lines.push(`package: ${f.package!.ecosystem} ${f.package!.name}@${v.version} (${f.package!.manifest}${v.direct === undefined ? "" : v.direct ? ", direct" : ", transitive"})${v.targetVersion ? `, fixed in ${v.targetVersion}` : ""}`);
    if (v.path) lines.push(`dependency path: ${v.path}`);
  }
  if (f.cvss) lines.push(`cvss ${f.cvss.version}: ${f.cvss.score} ${f.cvss.vector}`);
  const exploited = exploitedText(f);
  if (exploited) lines.push(`known to be exploited: ${exploited}`);
  if (f.exposure) lines.push(`dependency scope: ${f.exposure.scope} (from the lockfile)`);
  if (f.cwe?.length) lines.push(`cwe: ${f.cwe.join(", ")}`);
  if (f.references?.length) lines.push(`references: ${f.references.join(", ")}`);
  lines.push(`source: ${f.source}`);
  if (f.status) lines.push(`status: ${f.status}`);
  if (f.suppressed) lines.push(`suppressed (${f.suppressed.by}): ${f.suppressed.reason}${f.suppressed.expires ? " until " + f.suppressed.expires : ""}`);
  lines.push("", f.description);
  if (f.fix) {
    lines.push("", `fix (${f.fix.type}${f.fix.automatable ? ", automatable" : ""}): ${f.fix.summary}`);
    if (f.fix.targetVersion) lines.push(`target version: ${f.fix.targetVersion}`);
    for (const c of f.fix.commands ?? []) lines.push(`  $ ${c}`);
  }
  return lines.map(safeText).join("\n") + "\n";
}

async function cmdExplain(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, { from: { type: "string" }, path: { type: "string" }, format: { type: "string", short: "f" } });
  maxPositionals(p, 1, "explain");
  const id = p.positionals[0];
  if (!id) throw new UsageError("explain needs a fingerprint or rule id");
  const format = flagStr(p, "format") ?? "text";
  if (format !== "text" && format !== "json") throw new UsageError("--format must be text or json");
  const { result, source } = loadScanFor(p, io);
  const matches = (result?.findings ?? []).filter((f) => f.fingerprint === id || f.ruleId === id || (f.references ?? []).includes(id));
  const rule = lookupRule(id);
  if (matches.length === 0 && !rule) {
    const where = result ? `in ${source}` : `(no scan found at ${source}; run bf scan first or pass --from)`;
    throw new UsageError(`no finding or rule matches ${id} ${where}`);
  }
  if (format === "json") {
    io.stdout.write(JSON.stringify({ id, rule: rule ?? null, findings: matches }, null, 2) + "\n");
    return 0;
  }
  const parts: string[] = [];
  if (rule) {
    const r = [`${rule.id}  [${rule.severity}, ${rule.scanner}]`, rule.title, "", rule.description];
    if (rule.cwe?.length) r.push("", `cwe: ${rule.cwe.join(", ")}`);
    if (rule.remediation) r.push(`remediation: ${rule.remediation}`);
    parts.push(r.join("\n") + "\n");
  }
  for (const f of matches.slice(0, 50)) parts.push(describeFinding(f));
  if (matches.length > 50) parts.push(`... and ${matches.length - 50} more findings\n`);
  io.stdout.write(parts.join("\n---\n\n"));
  return 0;
}

// ---------------------------------------------------------------------------
// Harness commands

function printJson(io: CliIo, value: unknown): void {
  io.stdout.write(JSON.stringify(value, null, 2) + "\n");
}

/** A short stand-in for a full scan inside harness reports (the full scan is in the evidence file). */
function scanBrief(r: ScanResult): Record<string, unknown> {
  return { verdict: r.verdict, failOn: r.failOn, summary: r.summary, coverage: r.coverage.map((c) => ({ scanner: c.scanner, status: c.status })), resultSha256: r.resultSha256 };
}

async function cmdFixPlan(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, { from: { type: "string" }, fingerprint: { type: "string", multiple: true }, offline: { type: "boolean" }, "no-network": { type: "boolean" } });
  maxPositionals(p, 1, "fix-plan");
  const root = realRoot(resolve(io.cwd, p.positionals[0] ?? "."));
  let result: ScanResult | null;
  const from = flagStr(p, "from");
  if (from) result = readScanFile(resolve(io.cwd, from));
  else {
    result = loadLastScan(root);
    if (!result) {
      const opts: Partial<ScanOptions> = {};
      if (flagBool(p, "offline") || flagBool(p, "no-network")) opts.offline = true;
      result = await runScan(root, opts);
      saveLastScan(result.inputs.root, result);
    }
  }
  const fps = flagList(p, "fingerprint");
  if (fps) {
    const all = result.findings;
    const missing = fps.filter((fp) => !all.some((f) => f.fingerprint === fp));
    if (missing.length) throw new UsageError(`no finding with fingerprint ${missing.join(", ")}`);
    result = { ...result, findings: all.filter((f) => fps.includes(f.fingerprint)) };
  }
  const harness = await loadHarness();
  printJson(io, harness.planFixes(result, root));
  const listed = result.inputs.prioritization?.exploited;
  if (listed?.status === "unavailable" || listed?.status === "stale") io.stderr.write(`bf: ${safeText(catalogText(listed))} The order of the plans depends on that list.\n`);
  return 0;
}

function realRoot(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    throw new UsageError(`path does not exist: ${path}`);
  }
}

async function cmdVerify(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, {
    baseline: { type: "string" },
    target: { type: "string", multiple: true },
    fingerprint: { type: "string", multiple: true },
    pin: { type: "string" },
    "base-ref": { type: "string" },
    "fail-on": { type: "string" },
    "run-commands": { type: "boolean" },
    offline: { type: "boolean" },
    "no-network": { type: "boolean" },
  });
  maxPositionals(p, 1, "verify");
  const root = realRoot(resolve(io.cwd, p.positionals[0] ?? "."));
  const baseline = flagStr(p, "baseline");
  const opts: Parameters<HarnessApi["verifyFix"]>[0] = { root, baseline: baseline ? resolve(io.cwd, baseline) : lastScanPath(root), runCommands: flagBool(p, "run-commands") };
  const targets = [...(flagList(p, "target") ?? []), ...(flagList(p, "fingerprint") ?? [])];
  if (targets.length) opts.targets = targets;
  const pin = flagStr(p, "pin");
  if (pin) opts.baselineSha256 = pin;
  const baseRef = flagStr(p, "base-ref");
  if (baseRef) opts.baseRef = baseRef;
  const failOn = parseSeverity(flagStr(p, "fail-on"), "--fail-on");
  if (failOn) opts.failOn = failOn;
  if (flagBool(p, "offline") || flagBool(p, "no-network")) opts.scanOptions = { offline: true };
  const harness = await loadHarness();
  const report = await harness.verifyFix(opts);
  printJson(io, { ...report, after: scanBrief(report.after) });
  const gone = report.targets.filter((t) => t.outcome === "no-longer-reported").length;
  io.stderr.write(`bf: verify ${report.verdict}${gone > 0 ? `; ${gone} of ${report.targets.length} no longer reported, which is no proof of a repair` : ""}; evidence ${safeText(report.evidencePath)} sha256 ${report.evidenceSha256}\n`);
  for (const r of report.reasons) io.stderr.write(`bf:   ${safeText(r)}\n`);
  return report.verdict === "verified" ? 0 : 1;
}

async function cmdFix(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, {
    fingerprint: { type: "string", multiple: true },
    package: { type: "string", multiple: true },
    severity: { type: "string" },
    max: { type: "string" },
    group: { type: "string" },
    "allow-major": { type: "boolean" },
    base: { type: "string" },
    "dry-run": { type: "boolean" },
    "run-commands": { type: "boolean" },
    "fail-on": { type: "string" },
    offline: { type: "boolean" },
    "no-network": { type: "boolean" },
    "open-pr": { type: "boolean" },
    remote: { type: "string" },
    "base-branch": { type: "string" },
    repo: { type: "string" },
    quiet: { type: "boolean", short: "q" },
  });
  maxPositionals(p, 1, "fix");
  const { cleared, runFix, newVersions, largeJumps, FixAbortedError } = await import("./fix/index.js");
  const controller = new AbortController();
  const opts: Parameters<typeof runFix>[0] = { root: realRoot(resolve(io.cwd, p.positionals[0] ?? ".")), env: io.env, signal: controller.signal };
  const debug = io.env["BF_DEBUG"] === "1";
  opts.log = (m) => (debug ? io.stderr.write(`bf: ${safeText(m)}\n`) : undefined);
  const fingerprints = flagList(p, "fingerprint");
  if (fingerprints) opts.fingerprints = fingerprints;
  const packages = flagList(p, "package");
  if (packages) opts.packages = packages;
  const severity = parseSeverity(flagStr(p, "severity"), "--severity");
  if (severity) opts.severity = severity;
  const max = flagStr(p, "max");
  if (max !== undefined) {
    if (!/^[1-9]\d{0,3}$/.test(max)) throw new UsageError("--max must be a positive number");
    opts.max = Number(max);
  }
  const group = flagStr(p, "group");
  if (group !== undefined) {
    if (group !== "lockfile") throw new UsageError("--group must be lockfile");
    opts.group = group;
  }
  const base = flagStr(p, "base");
  if (base !== undefined) opts.base = base;
  const failOn = parseSeverity(flagStr(p, "fail-on"), "--fail-on");
  if (failOn) opts.failOn = failOn;
  opts.allowMajor = flagBool(p, "allow-major");
  opts.dryRun = flagBool(p, "dry-run");
  opts.runCommands = flagBool(p, "run-commands");
  if (flagBool(p, "offline") || flagBool(p, "no-network")) opts.scanOptions = { offline: true };
  const pr = { remote: flagStr(p, "remote"), baseBranch: flagStr(p, "base-branch"), repo: flagStr(p, "repo") };
  if (flagBool(p, "open-pr")) {
    if (opts.dryRun) throw new UsageError("--open-pr and --dry-run cannot be combined");
    opts.pullRequest = Object.fromEntries(Object.entries(pr).filter(([, v]) => v !== undefined));
  } else if (Object.values(pr).some((v) => v !== undefined)) throw new UsageError("--remote, --base-branch and --repo need --open-pr");

  // Ctrl-C stops the running tool and still removes the temporary work trees.
  const stop = (): void => controller.abort();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    const report = await runFix(opts);
    printJson(io, report);
    if (!flagBool(p, "quiet")) {
      const say = (line: string): unknown => io.stderr.write(`bf: ${safeText(line)}\n`);
      const sayPullRequest = (g: (typeof report.groups)[number]): void => {
        if (g.pullRequest?.url) say(`  pull request${g.pullRequest.reused ? " (already there)" : ""}: ${g.pullRequest.url}`);
        if (g.pullRequest?.error && !g.reasons.includes(g.pullRequest.error)) say(`  pull request: ${g.pullRequest.error}`);
      };
      for (const n of report.notes) say(n);
      for (const g of report.groups) {
        if (g.members) {
          const done = g.members.filter((m) => m.status === g.status || (cleared(g) && cleared(m))).length;
          say(`${g.status}: ${g.package}, ${done} of ${g.members.length} updates${g.branch && !report.dryRun ? ` on ${g.branch}` : ""}${cleared(g) ? (g.testsRun ? "; tests passed" : "; TESTS NOT RUN") : ""}`);
          for (const r of g.reasons) say(`  ${r}`);
          for (const m of g.members) {
            const to = cleared(m) ? `${[...new Set(m.moves.map((v) => v.from))].join(", ")} to ${newVersions(m) || "removed"}` : [...new Set(m.moves.map((v) => `${v.from}${v.target ? " to " + v.target : ""}`))].join(", ");
            const jumps = cleared(m) ? largeJumps(m) : [];
            say(`  ${m.status}: ${m.package} ${to}${jumps.length > 0 ? " (large version jump)" : ""}`);
            for (const r of m.reasons) say(`    ${r}`);
          }
          sayPullRequest(g);
          continue;
        }
        const planned = [...new Set(g.moves.map((m) => `${m.from}${m.target ? " to " + m.target : ""}`))].join(", ");
        const moves = cleared(g) ? `${[...new Set(g.moves.map((m) => m.from))].join(", ")} to ${newVersions(g) || "removed"}` : planned;
        say(`${g.status}: ${g.package} ${moves}${g.branch && !report.dryRun ? ` on ${g.branch}` : ""}${cleared(g) ? (g.testsRun ? "; tests passed" : "; tests not run") : ""}`);
        for (const r of g.reasons) say(`  ${r}`);
        sayPullRequest(g);
      }
      if (report.notAttempted.length > 0) say(`not attempted because of --max: ${report.notAttempted.join(", ")}`);
      if (report.reportPath) say(`report ${report.reportPath} sha256 ${report.sha256}`);
    }
    return report.exitCode;
  } catch (e) {
    if (e instanceof FixAbortedError) throw new UsageError("fix interrupted; temporary work trees were removed");
    throw e;
  } finally {
    process.removeListener("SIGINT", stop);
    process.removeListener("SIGTERM", stop);
  }
}

async function cmdRoutine(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, { "fail-on": { type: "string" }, offline: { type: "boolean" }, "no-network": { type: "boolean" } });
  maxPositionals(p, 1, "routine");
  const root = realRoot(resolve(io.cwd, p.positionals[0] ?? "."));
  const scanOptions: Partial<ScanOptions> = {};
  const failOn = parseSeverity(flagStr(p, "fail-on"), "--fail-on");
  if (failOn) scanOptions.failOn = failOn;
  if (flagBool(p, "offline") || flagBool(p, "no-network")) scanOptions.offline = true;
  const harness = await loadHarness();
  const report = await harness.runRoutine({ root, scanOptions });
  printJson(io, { ...report, scan: scanBrief(report.scan) });
  io.stderr.write(`bf: routine ${summaryLine(report.scan)}\n`);
  return report.exitCode;
}

async function cmdFleet(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, { state: { type: "string" }, "dry-run": { type: "boolean" }, offline: { type: "boolean" }, "no-network": { type: "boolean" }, quiet: { type: "boolean", short: "q" } });
  if (p.positionals[0] !== "run") throw new UsageError("usage: bf fleet run --state OWNER/NAME");
  maxPositionals(p, 1, "fleet run");
  const state = flagStr(p, "state");
  if (state === undefined) throw new UsageError("fleet run needs --state OWNER/NAME, the private repository that holds fleet.json");
  const { runFleet } = await import("./fleet/index.js");
  const { FixAbortedError } = await import("./fix/index.js");
  const controller = new AbortController();
  const say = (line: string): unknown => (flagBool(p, "quiet") ? undefined : io.stderr.write(`bf: ${safeText(line)}\n`));
  const stop = (): void => controller.abort();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    const report = await runFleet({ state, env: io.env, dryRun: flagBool(p, "dry-run"), offline: flagBool(p, "offline") || flagBool(p, "no-network"), signal: controller.signal, log: say });
    printJson(io, report);
    for (const n of report.notes) say(n);
    say(`${report.repos.filter((r) => r.scanned).length} of ${report.repos.length} repositories scanned, ${report.alerts.length} change${report.alerts.length === 1 ? "" : "s"}, digest ${report.digest.status}`);
    return report.exitCode;
  } catch (e) {
    if (e instanceof FixAbortedError) throw new UsageError("fleet run interrupted; the clones were removed");
    throw e;
  } finally {
    process.removeListener("SIGINT", stop);
    process.removeListener("SIGTERM", stop);
  }
}

async function cmdInstallAgent(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, { target: { type: "string", multiple: true }, hooks: { type: "boolean" }, mode: { type: "string" } });
  maxPositionals(p, 1, "install-agent");
  const root = realRoot(resolve(io.cwd, p.positionals[0] ?? "."));
  const targets = flagList(p, "target") ?? ["claude"];
  for (const t of targets) if (!(AGENT_TARGETS as readonly string[]).includes(t)) throw new UsageError(`--target must be one of ${AGENT_TARGETS.join(", ")}`);
  const mode = flagStr(p, "mode");
  if (mode !== undefined && mode !== "auto" && mode !== "npx" && mode !== "local") throw new UsageError("--mode must be auto, npx or local");
  const opts: Parameters<HarnessApi["installAgent"]>[0] = { root, agents: [...new Set(targets)] as AgentTarget[], hooks: flagBool(p, "hooks") };
  if (mode) opts.mode = mode;
  const harness = await loadHarness();
  printJson(io, harness.installAgent(opts));
  return 0;
}

async function cmdIgnore(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, { reason: { type: "string" }, expires: { type: "string" }, owner: { type: "string" }, path: { type: "string" } });
  maxPositionals(p, 1, "ignore");
  const target = p.positionals[0];
  if (!target) throw new UsageError("ignore needs a fingerprint or rule id");
  const reason = flagStr(p, "reason");
  const expires = flagStr(p, "expires");
  if (!reason) throw new UsageError("ignore needs --reason");
  if (!expires) throw new UsageError("ignore needs --expires YYYY-MM-DD");
  const input: Parameters<typeof buildIgnoreRule>[0] = { target, reason, expires };
  const owner = flagStr(p, "owner");
  if (owner !== undefined) input.owner = owner;
  const rule = buildIgnoreRule(input);
  const root = realRoot(resolve(io.cwd, flagStr(p, "path") ?? "."));
  const harness = await loadHarness();
  const res = harness.addIgnore(root, rule);
  io.stderr.write(`bf: recorded ignore for ${safeText(target)} until ${expires} in ${safeText(res.path)}\n`);
  return 0;
}

/**
 * Claude Code PreToolUse output. "allow" is deliberately not passed through as
 * permissionDecision "allow", which would skip the user's own permission
 * prompt; it becomes an empty object so normal permission handling continues.
 */
export function hookOutput(d: { decision: HookDecision["decision"]; reason?: string }): Record<string, unknown> {
  if (d.decision === "allow") return {};
  const out: Record<string, unknown> = { hookEventName: "PreToolUse", permissionDecision: d.decision };
  if (d.reason) out["permissionDecisionReason"] = d.reason;
  return { hookSpecificOutput: out };
}

async function cmdHook(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, {});
  maxPositionals(p, 0, "hook");
  let decision: HookDecision;
  try {
    const input = await io.readStdin();
    const harness = await loadHarness();
    decision = harness.hookCheck(input);
  } catch (e) {
    // Fail safe: ask the person rather than silently allowing.
    decision = { decision: "ask", reason: `BlackFortress hook error: ${(e as Error).message}`, findings: [] };
    io.stderr.write(`bf: hook error: ${(e as Error).message}\n`);
  }
  io.stdout.write(JSON.stringify(hookOutput(decision)) + "\n");
  return 0;
}

async function cmdMcp(argv: string[], io: CliIo): Promise<number> {
  const p = parseArgs(argv, {});
  maxPositionals(p, 0, "mcp");
  const roots = allowedRootsFromEnv(io.env, io.cwd);
  const { startStdioServer } = await import("./mcp/server.js");
  await startStdioServer({ roots });
  return 0;
}

// ---------------------------------------------------------------------------
// help and dispatch

export const HELP = `bf ${VERSION}: BlackFortress security scanner

Usage: bf <command> [options]

Commands:
  scan [path]       Scan and print the result.
      --format json|sarif|cyclonedx|markdown|agent   (default json)
      --output, -o FILE   write the report to FILE instead of stdout
      --fail-on SEV       critical, high, medium, low or info (default: policy)
      --offline, --no-network   no advisory lookup at OSV, no download of the CISA list
      --external          also run osv-scanner, gitleaks, opengrep when on PATH
      --allow-partial     exit 0 on a hold verdict (incomplete coverage)
      --baseline FILE     mark findings new, existing or regressed against FILE
      --scanners LIST     run only these scanners (sca,secrets,sast,config,license)
      --no-save           do not write .blackfortress/last-scan.json
      --quiet, -q         no summary on stderr
  check [path]      Scan, print a Markdown summary to stderr, exit by verdict.
                    Takes the scan options; --output writes the --format report.
  sbom [path]       CycloneDX 1.6 SBOM. --format cyclonedx, --output FILE, --offline
  explain ID        Explain a finding (fingerprint) or rule id.
      --from FILE   scan result to read (default .blackfortress/last-scan.json)
      --path DIR    repository root (default .)   --format text|json
  fix-plan [path]   Propose fixes as JSON. --from FILE, --fingerprint FP (repeatable), --offline
  fix [path]        Fix vulnerable npm and pnpm dependencies, one local branch per package, each
                    verified by a re-scan. Starts from a commit; the checkout is not touched.
      --package NAME, --fingerprint FP (repeatable), --severity SEV (default: failOn), --max N
      --group lockfile    one branch per lockfile with every update that holds up
      --dry-run           print the plan and create nothing
      --allow-major       allow upgrades across a breaking release line
      --base REF          commit to start from (default HEAD)
      --run-commands      install and run the policy's verify.commands (runs repository code)
      --open-pr           push the branch and open a draft pull request on GitHub
          --remote NAME (default origin), --base-branch NAME, --repo OWNER/NAME
      --fail-on SEV, --offline, --quiet, -q
                    Exit 0 everything selected is fixed or no longer reported, and verified,
                    1 something is not.
  verify [path]     Re-scan and check fixes; writes evidence under .blackfortress/evidence.
      --baseline FILE (default .blackfortress/last-scan.json), --target FP (repeatable),
      --pin SHA256 (expected baseline resultSha256), --fail-on SEV, --run-commands, --offline
      --base-ref REF      commit before the change (default HEAD), for the checks on tests and policy;
                          reported lines are compared with the commit of the baseline scan
                    Exit 0 verified (fixed, or changed and no longer reported), 1 rejected or hold.
  routine [path]    Scan, compare with history in .blackfortress/history. --fail-on SEV, --offline
  fleet run         Scan every repository in fleet.json of a private state repository, store the
                    result there and post what changed as one issue comment. Reports only.
      --state OWNER/NAME   the state repository; the token comes from the environment
      --dry-run            store and post nothing    --offline, --quiet, -q
                    Exit 0 every repository was scanned, 1 one was not or the digest is not out.
  install-agent [path]   Install agent instructions and MCP config.
      --target claude|cursor|codex|generic (repeatable, default claude), --hooks, --mode auto|npx|local
  ignore ID --reason TEXT --expires YYYY-MM-DD [--owner NAME] [--path DIR]
                    Accept a risk for at most 365 days.
  hook              Claude Code PreToolUse hook: reads the event on stdin.
  mcp               Start the MCP server on stdio. Allowed roots: BF_ALLOWED_ROOTS or the cwd.
  version           Print the version.
  help              Print this help.

Exit codes: 0 pass, 1 fail or hold, 2 invalid input or error.
`;

type Command = (argv: string[], io: CliIo) => Promise<number>;

const COMMANDS: Record<string, Command> = {
  scan: cmdScan,
  check: cmdCheck,
  sbom: cmdSbom,
  explain: cmdExplain,
  "fix-plan": cmdFixPlan,
  fix: cmdFix,
  verify: cmdVerify,
  routine: cmdRoutine,
  fleet: cmdFleet,
  "install-agent": cmdInstallAgent,
  ignore: cmdIgnore,
  hook: cmdHook,
  mcp: cmdMcp,
};

const INPUT_ERRORS = [UsageError, ScanInputError, PolicyError, ScanFileError, AcceptError, RootError, HarnessUnavailableError];

/** Runs the CLI and returns the exit code. Never throws. */
export async function main(argv: readonly string[], io: CliIo): Promise<number> {
  const [cmd, ...rest] = argv;
  try {
    if (cmd === undefined || cmd === "help" || cmd === "--help" || cmd === "-h") {
      io.stdout.write(HELP);
      return 0;
    }
    if (cmd === "version" || cmd === "--version" || cmd === "-v") {
      io.stdout.write(`${VERSION}\n`);
      return 0;
    }
    const run = COMMANDS[cmd];
    if (!run) throw new UsageError(`unknown command "${cmd}"; run bf help`);
    if (rest.includes("--help") || rest.includes("-h")) {
      io.stdout.write(HELP);
      return 0;
    }
    return await run(rest, io);
  } catch (e) {
    const err = e instanceof Error ? e : new Error(String(e));
    const known = isInputError(err) || INPUT_ERRORS.some((k) => err instanceof k);
    io.stderr.write(`bf: ${known ? "" : "error: "}${safeText(err.message.split("\n")[0] ?? "")}\n`);
    if (io.env["BF_DEBUG"] === "1" && err.stack) io.stderr.write(err.stack + "\n");
    return 2;
  }
}

function isMain(): boolean {
  const arg = process.argv[1];
  if (!arg) return false;
  try {
    return realpathSync(arg) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMain()) {
  const io: CliIo = { stdout: process.stdout, stderr: process.stderr, readStdin: readProcessStdin, env: process.env, cwd: process.cwd() };
  void main(process.argv.slice(2), io).then((code) => {
    process.exitCode = code;
  });
}
