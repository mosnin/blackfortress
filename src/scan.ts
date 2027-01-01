// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The orchestrator. Loads the policy, discovers files, runs the selected
// scanners side by side, merges duplicate findings, applies the policy and
// computes the verdict plus the evidence hashes.

import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { computeResultSha256 } from "./baseline.js";
import { discoverFiles, emptyNotScanned, gitHead } from "./discover.js";
import { sha256 } from "./hash.js";
import {
  SCHEMA_VERSION,
  SEVERITY_ORDER,
  affectedVersions,
  severityAtLeast,
  type AffectedVersion,
  type Finding,
  type FindingKind,
  type Location,
  type PackageRef,
  type ScanContext,
  type ScanInputs,
  type ScanOptions,
  type ScanResult,
  type Scanner,
  type ScannerCoverage,
  type ScannerId,
  type ScannerOutput,
  type Severity,
  type SourceFile,
  type UnreadFile,
  type Verdict,
  type WithheldFile,
} from "./model.js";
import { applyPolicy, loadPolicy, PolicyError, type Policy } from "./policy.js";
import { VERSION } from "./version.js";
import { defaultCacheDir, isInside } from "./safefs.js";
import { combinedFix, compareVersions, normalizePyPIName, scaScanner } from "./sca/index.js";
import { markExposure } from "./sca/exposure.js";
import { loadKev, markExploited, type KevOptions } from "./sca/kev.js";
import { applyMaliciousRemedy } from "./sca/malicious.js";
import { describeFixed, describeInstalled } from "./sca/fix.js";
import { redactSecretsInText, secretsScanner } from "./secrets/index.js";
import { sastScanner } from "./sast/index.js";
import { configScanner } from "./config/index.js";
import { licenseScan } from "./license/index.js";
import { detectExternalScanners } from "./external/index.js";

export type ScanErrorCode = "BF_INVALID_INPUT" | "BF_INVALID_POLICY";

/** Thrown for invalid input (bad root, bad options). The CLI maps it to exit code 2. */
export class ScanInputError extends Error {
  readonly code: ScanErrorCode;
  constructor(code: ScanErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "ScanInputError";
    this.code = code;
  }
}

export type LicenseScanFn = (root: string, packages: PackageRef[], policy: Policy) => ScannerOutput | Promise<ScannerOutput>;

/** Test and embedding hooks. Not part of ScanOptions because they are not serializable. */
export interface ScanHooks {
  /** Clock; defaults to the real one. A fixed clock makes resultSha256 reproducible. */
  now?: () => Date;
  log?: (message: string) => void;
  /** Replaces the built-in and external scanner list entirely. */
  scanners?: Scanner[];
  /** Replaces the license step. */
  licenseScan?: LicenseScanFn;
  /** Overrides for reading the list of exploited vulnerabilities. */
  kev?: KevOptions;
}

const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];
const KINDS: readonly FindingKind[] = ["dependency", "secret", "code", "config", "license", "policy"];
const BUILTIN_IDS: ReadonlySet<string> = new Set(["sca", "secrets", "sast", "config", "license"]);
const LICENSE_ID = "license";

/** Built-in content scanners in run order. License runs separately after SCA. */
export function builtinScanners(): Scanner[] {
  return [scaScanner, secretsScanner, sastScanner, configScanner];
}

// ---------------------------------------------------------------------------
// Options

export function resolveOptions(root: string, opts: Partial<ScanOptions>, policy: Policy): ScanOptions {
  if (opts.failOn !== undefined && !SEVERITIES.includes(opts.failOn)) {
    throw new ScanInputError("BF_INVALID_INPUT", `failOn must be one of ${SEVERITIES.join(", ")}`);
  }
  if (opts.scanners !== undefined && (!Array.isArray(opts.scanners) || !opts.scanners.every((s) => typeof s === "string"))) {
    throw new ScanInputError("BF_INVALID_INPUT", "scanners must be an array of scanner ids");
  }
  // The advisory cache decides what counts as vulnerable, so it must never
  // default to a path the scanned repository controls.
  const out: ScanOptions = {
    offline: opts.offline ?? false,
    cacheDir: opts.cacheDir ?? defaultCacheDir(),
    useExternal: opts.useExternal ?? false,
    failOn: opts.failOn ?? policy.failOn,
  };
  if (opts.scanners !== undefined) out.scanners = [...opts.scanners];
  return out;
}

/** Why a scanner id should not run, or null when it should. */
export function disabledReason(id: ScannerId, policy: Policy, options: ScanOptions): string | null {
  if (policy.scanners.disable.includes(id)) return "disabled by policy";
  if (options.scanners && !options.scanners.includes(id)) return "not selected";
  return null;
}

// ---------------------------------------------------------------------------
// Running scanners

export interface ScannerRun {
  scanner: Scanner;
  output: ScannerOutput;
  external: boolean;
}

/**
 * Runs scanners side by side. A scanner that throws (or rejects) gets coverage
 * status "failed" with the error message and no findings; it never takes the
 * others down with it.
 */
export async function runScanners(ctx: ScanContext, scanners: readonly Scanner[], now: () => Date = () => new Date()): Promise<ScannerRun[]> {
  const settled = await Promise.allSettled(
    scanners.map(async (s) => {
      const t0 = now().getTime();
      const out = await s.run(ctx);
      return { out, ms: now().getTime() - t0 };
    }),
  );
  return scanners.map((scanner, i): ScannerRun => {
    const r = settled[i]!;
    const external = !BUILTIN_IDS.has(scanner.id);
    if (r.status === "rejected") {
      ctx.log(`scanner ${scanner.id} failed: ${errorMessage(r.reason)}`);
      return { scanner, external, output: { findings: [], coverage: { scanner: scanner.id, status: "failed", detail: errorMessage(r.reason) } } };
    }
    return { scanner, external, output: normalizeOutput(scanner.id, r.value.out, r.value.ms) };
  });
}

/** Scanners that also get the files discovery kept from skipped directories: a committed secret or lockfile counts wherever it is. */
const WIDE_SCANNERS: ReadonlySet<string> = new Set(["secrets", "sca"]);

/**
 * Like runScanners, but files that discovery only kept because git tracks them
 * inside a skipped directory (inSkipDir) go to the secrets and sca scanners alone.
 */
async function runScannersSplit(ctx: ScanContext, scanners: readonly Scanner[], now: () => Date): Promise<ScannerRun[]> {
  if (!ctx.files.some((f) => f.inSkipDir)) return runScanners(ctx, scanners, now);
  const narrow: ScanContext = { ...ctx, files: ctx.files.filter((f) => !f.inSkipDir) };
  const wide = scanners.filter((s) => WIDE_SCANNERS.has(s.id));
  const rest = scanners.filter((s) => !WIDE_SCANNERS.has(s.id));
  const [a, b] = await Promise.all([runScanners(ctx, wide, now), runScanners(narrow, rest, now)]);
  const byScanner = new Map<Scanner, ScannerRun>([...a, ...b].map((r) => [r.scanner, r]));
  return scanners.map((s) => byScanner.get(s)!);
}

function normalizeOutput(id: ScannerId, out: ScannerOutput | undefined, ms: number): ScannerOutput {
  if (!out || typeof out !== "object" || !Array.isArray(out.findings)) {
    return { findings: [], coverage: { scanner: id, status: "failed", detail: "scanner returned no output" } };
  }
  const cov: ScannerCoverage = { ...(out.coverage ?? { status: "ran" }), scanner: id };
  if (!["ran", "skipped", "failed", "partial"].includes(cov.status)) cov.status = "failed";
  if (cov.durationMs === undefined) cov.durationMs = ms;
  return { ...out, coverage: cov };
}

function errorMessage(e: unknown): string {
  if (e instanceof Error) return e.message || e.name;
  return String(e);
}

// ---------------------------------------------------------------------------
// Dedupe

interface Tagged {
  finding: Finding;
  external: boolean;
}

/**
 * Merges duplicates without losing what made them distinct. Findings sharing
 * a fingerprint merge: highest severity wins, references and CWEs are
 * unioned, sources joined, every installed version kept in package.affected
 * and every further location in otherLocations. Then an external dependency
 * finding for the same package and manifest whose advisory id or any alias
 * matches a built-in dependency finding merges into it, whichever installed
 * versions each tool saw. When a built-in and an external finding merge, the
 * built-in identity, text and per-version fix targets are kept.
 */
export function dedupeFindings(items: readonly Tagged[]): Finding[] {
  const byFp = new Map<string, Tagged>();
  const order: string[] = [];
  for (const it of items) {
    const prev = byFp.get(it.finding.fingerprint);
    if (!prev) {
      byFp.set(it.finding.fingerprint, { finding: { ...it.finding }, external: it.external });
      order.push(it.finding.fingerprint);
    } else {
      const [first, second] = prev.external && !it.external ? [it, prev] : [prev, it];
      const finding = mergeTwo(first.finding, second.finding, !first.external && second.external);
      byFp.set(it.finding.fingerprint, { finding, external: prev.external && it.external });
    }
  }
  const merged = order.map((fp) => byFp.get(fp)!);
  const builtinDeps = merged.filter((t) => !t.external && t.finding.kind === "dependency" && t.finding.package);
  // Ids as the scanners reported them: merging must not widen what matches next.
  const idsOf = new Map(builtinDeps.map((t) => [t, advisoryIds(t.finding)]));
  const out: Tagged[] = [];
  for (const t of merged) {
    if (t.external && t.finding.kind === "dependency" && t.finding.package) {
      const ids = advisoryIds(t.finding);
      const target = builtinDeps.find((b) => samePackageInManifest(b.finding.package!, t.finding.package!) && intersects(idsOf.get(b)!, ids));
      if (target) {
        target.finding = mergeTwo(target.finding, t.finding, true);
        continue;
      }
    }
    out.push(t);
  }
  // Last, so that no merge can lower a malicious package or give it an upgrade.
  return applyMaliciousRemedy(out.map((t) => t.finding));
}

/**
 * The advisory ids of a finding: its rule id and aliases. CWE ids and URLs
 * also live in `references`, but two different advisories routinely share
 * those, so matching on them would swallow one of the two.
 */
function advisoryIds(f: Finding): Set<string> {
  const ids = new Set<string>([f.ruleId.toUpperCase()]);
  for (const r of f.references ?? []) {
    if (/^[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9._:-]+$/.test(r) && !/^CWE-/i.test(r)) ids.add(r.toUpperCase());
  }
  return ids;
}

function intersects(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  for (const x of b) if (a.has(x)) return true;
  return false;
}

function samePackageInManifest(a: PackageRef, b: PackageRef): boolean {
  if (a.ecosystem.toLowerCase() !== b.ecosystem.toLowerCase() || a.manifest !== b.manifest) return false;
  return a.ecosystem === "PyPI" ? normalizePyPIName(a.name) === normalizePyPIName(b.name) : a.name === b.name;
}

/** True when two tools name the same installed version: Go tools disagree on the "v", Python ones on trailing zeros. */
function sameVersion(ecosystem: string, a: string, b: string): boolean {
  if (a === b) return true;
  if (ecosystem === "Go") return a.replace(/^v/, "") === b.replace(/^v/, "");
  return ecosystem === "PyPI" && compareVersions(ecosystem, a, b) === 0;
}

/**
 * Union of two package references for the same package and manifest, lowest
 * version first. `a` wins on every conflict. With `trustA`, a version `a`
 * reports without a target stays without one; otherwise `b` may supply it.
 */
function mergePackageRefs(a: PackageRef, b: PackageRef, trustA: boolean): PackageRef {
  if (!samePackageInManifest(a, b)) return a;
  const versions: AffectedVersion[] = affectedVersions(a).map((v) => ({ ...v }));
  for (const vb of affectedVersions(b)) {
    const va = versions.find((v) => sameVersion(a.ecosystem, v.version, vb.version));
    if (!va) {
      versions.push({ ...vb });
      continue;
    }
    if (va.path === undefined && va.direct !== true && vb.path !== undefined) va.path = vb.path;
    if (va.direct === undefined && vb.direct !== undefined) va.direct = vb.direct;
    if (va.targetVersion === undefined && !trustA && vb.targetVersion !== undefined) va.targetVersion = vb.targetVersion;
  }
  versions.sort((x, y) => compareVersions(a.ecosystem, x.version, y.version));
  const lowest = versions[0]!;
  const out: PackageRef = { ecosystem: a.ecosystem, name: a.name, version: lowest.version, manifest: a.manifest };
  if (lowest.direct !== undefined) out.direct = lowest.direct;
  const same = [a, b].filter((p) => sameVersion(a.ecosystem, p.version, lowest.version));
  const license = same.find((p) => p.license !== undefined)?.license;
  if (license !== undefined) out.license = license;
  const path = same.find((p) => p.path !== undefined)?.path;
  if (path !== undefined && lowest.direct !== true) out.path = path;
  if (a.affected || b.affected || versions.length > 1) out.affected = versions;
  return out;
}

const versionNames = (p: PackageRef): string => affectedVersions(p).map((v) => v.version).join(", ");

/** True when both references cover the same versions with the same fix targets. */
function sameCoverage(a: PackageRef, b: PackageRef): boolean {
  const key = (p: PackageRef): string => affectedVersions(p).map((v) => `${v.version}>${v.targetVersion ?? ""}`).join(",");
  return key(a) === key(b);
}

/** After a merge added installed versions or fix targets to `before`, makes title, description and fix say so. */
function refreshVersions(f: Finding, before: PackageRef): void {
  const pkg = f.package!;
  const oldPrefix = `${before.name}@${versionNames(before)}: `;
  const newPrefix = `${pkg.name}@${versionNames(pkg)}: `;
  if (newPrefix !== oldPrefix) f.title = newPrefix + (f.title.startsWith(oldPrefix) ? f.title.slice(oldPrefix.length) : f.title);
  const installed = describeInstalled(before);
  const fixed = describeFixed(before);
  const paragraphs = f.description.split("\n\n");
  const kept = paragraphs.filter((p) => p !== installed && p !== fixed);
  const at = paragraphs.indexOf(installed);
  const lines = [describeInstalled(pkg), ...(f.kind === "dependency" ? [describeFixed(pkg)] : [])];
  kept.splice(at < 0 ? kept.length : at, 0, ...lines);
  f.description = kept.join("\n\n");
  if (f.kind === "dependency" && affectedVersions(pkg).length > 1) {
    // The lockfile text is not at hand here; the earlier commands tell yarn berry from classic.
    const berry = f.fix?.commands?.some((c) => c.startsWith("yarn up "));
    f.fix = combinedFix(pkg, berry ? "yarn-berry" : undefined);
  }
}

/** Every place either finding reports, except the first, without snippets. */
function mergeLocations(a: Finding, b: Finding): { location?: Location; otherLocations?: Location[] } {
  const all = [a.location, ...(a.otherLocations ?? []), b.location, ...(b.otherLocations ?? [])].filter((l): l is Location => l !== undefined);
  const first = all[0];
  if (!first) return {};
  const key = (l: Location): string => `${l.path}\u0000${l.startLine ?? 0}\u0000${l.startColumn ?? 0}`;
  const covered = new Set([key(first)]);
  const rest: Location[] = [];
  for (const l of all.slice(1)) {
    // A location without a line says no more than one in the same file.
    if (covered.has(key(l)) || (l.startLine === undefined && l.path === first.path)) continue;
    covered.add(key(l));
    const { snippet: _snippet, ...bare } = l;
    rest.push(bare);
  }
  return rest.length > 0 ? { location: first, otherLocations: rest } : { location: first };
}

/** Merges `b` into `a`. With `keepIdentity`, `a`'s fingerprint, ruleId, text and fix are kept even if `b` is more severe. */
function mergeTwo(a: Finding, b: Finding, keepIdentity = false): Finding {
  const bWins = SEVERITY_ORDER[b.severity] > SEVERITY_ORDER[a.severity];
  const textFromB = bWins && !keepIdentity;
  const base: Finding = textFromB ? { ...b } : { ...a };
  if (bWins) {
    base.severity = b.severity;
    if (b.cvss) base.cvss = b.cvss;
  }
  base.confidence = Math.max(a.confidence, b.confidence);
  const refs = unionList(a.references, b.references, keepIdentity && b.ruleId !== a.ruleId ? [b.ruleId] : []);
  if (refs.length > 0) base.references = refs;
  const cwe = unionList(a.cwe, b.cwe, []);
  if (cwe.length > 0) base.cwe = cwe;
  base.source = unionList(a.source.split(","), b.source.split(","), []).join(",");
  const fix = (textFromB ? b.fix : a.fix) ?? a.fix ?? b.fix;
  if (fix) base.fix = fix;
  // One occurrence accepted inline does not accept the others.
  if (a.suppressed && b.suppressed) base.suppressed = (textFromB ? b : a).suppressed;
  else delete base.suppressed;
  const lead = !!a.suppressed === !!b.suppressed ? textFromB : !!a.suppressed;
  Object.assign(base, lead ? mergeLocations(b, a) : mergeLocations(a, b));
  const own = textFromB ? b.package : a.package;
  if (a.package && b.package) {
    base.package = mergePackageRefs(a.package, b.package, keepIdentity);
    if (!sameCoverage(base.package, own!)) {
      const fixed = [a.fix, b.fix].find((x) => x?.targetVersion !== undefined);
      if (base.fix?.targetVersion === undefined && fixed) base.fix = fixed;
      refreshVersions(base, own!);
    }
  } else if (a.package ?? b.package) base.package = (a.package ?? b.package)!;
  return base;
}

function unionList(a: readonly string[] | undefined, b: readonly string[] | undefined, extra: readonly string[]): string[] {
  const out: string[] = [];
  for (const x of [...(a ?? []), ...(b ?? []), ...extra]) {
    if (x && !out.includes(x)) out.push(x);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Redaction

/**
 * One shared redaction pass over every finding's text after all scanners ran:
 * a code or config snippet can hold a secret just as well as a secret
 * finding's snippet can, and every output format (JSON, SARIF, agent, MCP,
 * evidence) is built from these fields. Fingerprints are left untouched.
 */
export function redactFinding(f: Finding): Finding {
  const out: Finding = { ...f, title: redactSecretsInText(f.title), description: redactSecretsInText(f.description) };
  if (f.location?.snippet !== undefined) out.location = { ...f.location, snippet: redactSecretsInText(f.location.snippet) };
  if (out.location?.restsOn) out.location = { ...out.location, restsOn: out.location.restsOn.map((l) => redactSecretsInText(l)) };
  if (f.fix) {
    out.fix = { ...f.fix, summary: redactSecretsInText(f.fix.summary) };
    if (f.fix.commands) out.fix.commands = f.fix.commands.map((c) => redactSecretsInText(c));
  }
  return out;
}

// ---------------------------------------------------------------------------
// Summary, verdict, ordering

export function summarize(findings: readonly Finding[]): ScanResult["summary"] {
  const bySeverity = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  const byKind = Object.fromEntries(KINDS.map((k) => [k, 0])) as Record<FindingKind, number>;
  let suppressed = 0;
  for (const f of findings) {
    if (f.suppressed) {
      suppressed++;
      continue;
    }
    bySeverity[f.severity]++;
    byKind[f.kind]++;
  }
  return { total: findings.length, active: findings.length - suppressed, suppressed, bySeverity, byKind };
}

/** Skip reasons that mean the scanner was never attempted. */
export const NOT_ATTEMPTED: ReadonlySet<string> = new Set(["disabled by policy", "not selected"]);

/**
 * fail: an active finding at or above failOn. hold: otherwise, when a scanner
 * failed or ran partially, when no scanner was attempted at all (every one
 * disabled by policy or not selected), or when no file was examined. A
 * scanner that ran and found nothing to do ("no lockfiles found") does not
 * hold; the sca scanner reports partial when a lockfile or a manifest with
 * dependencies was there but went unchecked. pass: everything else.
 */
export function computeVerdict(findings: readonly Finding[], coverage: readonly ScannerCoverage[], failOn: Severity, filesExamined?: number): Verdict {
  if (findings.some((f) => !f.suppressed && severityAtLeast(f.severity, failOn))) return "fail";
  if (coverage.some((c) => c.status === "failed" || c.status === "partial")) return "hold";
  if (!coverage.some((c) => !(c.status === "skipped" && NOT_ATTEMPTED.has(c.detail ?? "")))) return "hold";
  if (filesExamined === 0) return "hold";
  return "pass";
}

function findingPath(f: Finding): string {
  return f.location?.path ?? f.package?.manifest ?? "";
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Severity descending, then kind, path, ruleId, fingerprint. */
export function compareFindings(a: Finding, b: Finding): number {
  return (
    SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
    cmp(a.kind, b.kind) ||
    cmp(findingPath(a), findingPath(b)) ||
    cmp(a.ruleId, b.ruleId) ||
    (a.location?.startLine ?? 0) - (b.location?.startLine ?? 0) ||
    cmp(a.fingerprint, b.fingerprint)
  );
}

function packageKey(p: PackageRef): string {
  return [p.ecosystem, p.name, p.version, p.manifest].join("\u0000");
}

function mergePackages(lists: readonly (PackageRef[] | undefined)[]): PackageRef[] {
  const map = new Map<string, PackageRef>();
  for (const list of lists) {
    for (const p of list ?? []) {
      const k = packageKey(p);
      const prev = map.get(k);
      if (!prev) map.set(k, { ...p });
      else {
        if (prev.license === undefined && p.license !== undefined) prev.license = p.license;
        if (prev.direct === undefined && p.direct !== undefined) prev.direct = p.direct;
        if (prev.path === undefined && p.path !== undefined) prev.path = p.path;
        if (!p.conditional) delete prev.conditional;
      }
    }
  }
  return [...map.entries()].sort((a, b) => cmp(a[0], b[0])).map((e) => e[1]);
}

function combineAdvisorySource(values: readonly (ScanInputs["advisorySource"] | undefined)[]): ScanInputs["advisorySource"] {
  const set = new Set(values.filter((v): v is ScanInputs["advisorySource"] => v !== undefined));
  if (set.size === 0) return "offline";
  if (set.size === 1) return [...set][0]!;
  return "mixed";
}

// ---------------------------------------------------------------------------
// Input hash

/**
 * sha256 over sorted "path\0sha256(content)" lines for every discovered file,
 * then the raw policy text, then the tool version and "id@version" of every
 * scanner that was selected to run.
 */
export function computeInputSha256(files: readonly SourceFile[], policyRaw: string, scannerIds: readonly string[]): string {
  const lines = files.map((f) => f.path + "\u0000" + sha256(readBytes(f))).sort(cmp);
  const parts = [
    "files",
    ...lines,
    "policy",
    sha256(policyRaw),
    "tool",
    "blackfortress@" + VERSION,
    "scanners",
    ...[...scannerIds].sort(cmp),
  ];
  return sha256(parts.join("\n"));
}

function readBytes(f: SourceFile): Buffer | string {
  try {
    return readFileSync(f.absPath);
  } catch {
    return f.read();
  }
}

// ---------------------------------------------------------------------------
// runScan

function validateRoot(root: string): string {
  if (typeof root !== "string" || root.length === 0) throw new ScanInputError("BF_INVALID_INPUT", "scan root must be a non-empty path");
  const abs = resolve(root);
  let isDir = false;
  try {
    isDir = statSync(abs).isDirectory();
  } catch (e) {
    throw new ScanInputError("BF_INVALID_INPUT", `scan root ${root} does not exist or cannot be read`, { cause: e });
  }
  if (!isDir) throw new ScanInputError("BF_INVALID_INPUT", `scan root ${root} is not a directory`);
  return abs;
}

function loadPolicyOrThrow(root: string): { policy: Policy; raw: string } {
  try {
    const { policy, raw } = loadPolicy(root);
    return { policy, raw };
  } catch (e) {
    if (e instanceof PolicyError) {
      Object.assign(e, { code: "BF_INVALID_POLICY" });
      throw e;
    }
    throw new ScanInputError("BF_INVALID_POLICY", `cannot read policy: ${errorMessage(e)}`, { cause: e });
  }
}

export async function runScan(root: string, opts: Partial<ScanOptions> = {}, hooks: ScanHooks = {}): Promise<ScanResult> {
  const now = hooks.now ?? (() => new Date());
  const log = hooks.log ?? (() => {});
  const startedAt = now().toISOString();
  const absRoot = validateRoot(root);
  const { policy, raw } = loadPolicyOrThrow(absRoot);
  const options = resolveOptions(absRoot, opts, policy);
  if (isInside(absRoot, options.cacheDir)) {
    log(`warning: the advisory cache ${options.cacheDir} is inside the scanned tree, so repository content can influence dependency results`);
  }
  const notScanned = emptyNotScanned();
  const unreadLockfiles: UnreadFile[] = [];
  const withheldManifests: WithheldFile[] = [];
  const head = gitHead(absRoot);
  const files = discoverFiles(absRoot, policy, { log, stats: notScanned, unread: unreadLockfiles, withheld: withheldManifests });
  const ctx: ScanContext = { root: absRoot, files, policy, options, unreadLockfiles, withheldManifests, now, log };

  let candidates = hooks.scanners ?? builtinScanners();
  if (!hooks.scanners && options.useExternal) {
    try {
      candidates = [...candidates, ...(await detectExternalScanners())];
    } catch (e) {
      log(`external scanner detection failed: ${errorMessage(e)}`);
    }
  }

  const skipped: ScannerCoverage[] = [];
  const selected: Scanner[] = [];
  for (const s of candidates) {
    const why = disabledReason(s.id, policy, options);
    if (why) skipped.push({ scanner: s.id, status: "skipped", detail: why });
    else selected.push(s);
  }

  const runs = await runScannersSplit(ctx, selected, now);

  const tagged: Tagged[] = [];
  const coverage: ScannerCoverage[] = [];
  const advisorySources: (ScanInputs["advisorySource"] | undefined)[] = [];
  const scannerIds = selected.map((s) => `${s.id}@${s.version}`);
  for (const r of runs) {
    coverage.push(r.output.coverage);
    for (const f of r.output.findings) tagged.push({ finding: f, external: r.external });
    if (r.output.advisorySource !== undefined) advisorySources.push(r.output.advisorySource);
  }

  let packages = mergePackages(runs.map((r) => r.output.packages));

  // License policy runs after SCA, over SCA's package inventory.
  const licenseFn = hooks.licenseScan ?? licenseScan;
  const scaRun = runs.find((r) => r.scanner.id === "sca");
  const licenseWhy = disabledReason(LICENSE_ID, policy, options);
  if (licenseWhy) {
    skipped.push({ scanner: LICENSE_ID, status: "skipped", detail: licenseWhy });
  } else if (!scaRun && !candidates.some((c) => c.id === "sca")) {
    skipped.push({ scanner: LICENSE_ID, status: "skipped", detail: "no sca scanner in this run" });
  } else if (!scaRun) {
    // Selected but unable to run: that is missing coverage, not a pass.
    skipped.push({ scanner: LICENSE_ID, status: "failed", detail: "needs the sca package inventory, and sca did not run (select sca as well)" });
  } else if (scaRun.output.coverage.status === "failed") {
    skipped.push({ scanner: LICENSE_ID, status: "failed", detail: "sca failed, so there is no package inventory" });
  } else {
    scannerIds.push(`${LICENSE_ID}@${VERSION}`);
    const t0 = now().getTime();
    try {
      const out = normalizeOutput(LICENSE_ID, await licenseFn(absRoot, packages, policy), now().getTime() - t0);
      coverage.push(out.coverage);
      for (const f of out.findings) tagged.push({ finding: f, external: false });
      if (out.packages) packages = mergePackages([out.packages, packages]);
    } catch (e) {
      log(`scanner license failed: ${errorMessage(e)}`);
      coverage.push({ scanner: LICENSE_ID, status: "failed", detail: errorMessage(e), durationMs: now().getTime() - t0 });
    }
  }

  const judged = applyPolicy(dedupeFindings(tagged), policy, now()).map(redactFinding).sort(compareFindings);
  // Signals for the order in which readers list findings (priority.ts). They come last: nothing above may depend on them.
  const kev = (): ReturnType<typeof loadKev> => loadKev({ cacheDir: options.cacheDir, offline: options.offline, now: () => now().getTime(), log, ...(hooks.kev ?? {}) });
  const { findings, catalog } = await markExploited(markExposure(judged, files), kev);
  const allCoverage = [...coverage, ...skipped];
  const inputs: ScanInputs = {
    root: absRoot,
    inputSha256: computeInputSha256(files, raw, scannerIds),
    filesExamined: files.length,
    packages: packages.length,
    advisorySource: combineAdvisorySource(advisorySources),
    notScanned,
    prioritization: { exploited: catalog },
  };
  if (head !== null) inputs.gitHead = head;
  const result: ScanResult = {
    schema: SCHEMA_VERSION,
    tool: { name: "blackfortress", version: VERSION },
    startedAt,
    finishedAt: now().toISOString(),
    inputs,
    coverage: allCoverage,
    findings,
    packages,
    summary: summarize(findings),
    verdict: computeVerdict(findings, allCoverage, options.failOn, files.length),
    failOn: options.failOn,
    resultSha256: "",
  };
  result.resultSha256 = computeResultSha256(result);
  return result;
}
