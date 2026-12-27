// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The ledger of one repository: what was found, since when, and what has been
// announced. Pure functions; no disk, no network. It holds findings only. Who
// works on one and by when is not recorded here.

import { judgeGone, type GoneOutcome } from "../harness/gone.js";
import { leftOut, scannerForKind, settled } from "../harness/util.js";
import { affectedVersions, SEVERITY_ORDER, type Exploited, type ExploitedCatalog, type Exposure, type Finding, type FindingKind, type PackageRef, type ScannerCoverage, type ScanResult, type Severity } from "../model.js";
import { NOT_ATTEMPTED } from "../scan.js";
import { redactSecretsInText } from "../secrets/index.js";
import type { FleetScan } from "./scan-child.js";

export const FLEET_REPO_SCHEMA = "blackfortress.fleet-repo.v1" as const;
/** A repository or scanner that fails this many runs in a row is announced, once. One failure is usually the network. */
export const BLIND_AFTER = 2;
const MAX_NAMED_FILES = 50;

export interface LedgerFinding {
  /** unconfirmed: not seen any more, but the place was not examined in full either, so it still counts as open. */
  state: "open" | "unconfirmed" | "fixed";
  kind: FindingKind;
  rule: string;
  severity: Severity;
  title: string;
  confidence: number;
  source: string;
  path?: string;
  package?: PackageRef;
  /** Advisory ids and aliases. */
  references?: string[];
  /** Ranking signals, copied from the scan. */
  exploited?: Exploited;
  exposure?: Pick<Exposure, "scope" | "basis">;
  suppressed?: true;
  /** Stands for what no scanner took in full of the file when the finding was last seen. Absent: nothing. */
  leftOut?: string;
  firstSeen: string;
  /** The highest severity a digest has named. Null while none has. */
  alerted: Severity | null;
  fixedAt?: string;
  /** With "fixed" only: a scan that did look does not report it any more, and nothing shows that it is fixed. */
  unproven?: true;
}

export interface LedgerScan {
  at: string;
  commit: string;
  verdict: ScanResult["verdict"];
  resultSha256: string;
  tool: string;
  coverage: { scanner: string; status: ScannerCoverage["status"] }[];
  suppressed: number;
  excludes: number;
  excludedFiles: number;
  tooLarge: number;
  /** Whether findings could be checked against the list of exploited vulnerabilities. */
  exploitedCatalog?: ExploitedCatalog["status"];
}

export interface RepoLedger {
  schema: typeof FLEET_REPO_SCHEMA;
  repo: string;
  /** The last scan that finished. Null when there never was one. */
  lastScan: LedgerScan | null;
  /** Set while the repository cannot be scanned. */
  failing: { runs: number; since: string; reason: string } | null;
  /** Runs in a row that left something out, per scanner or per scanner and file. */
  gaps: Record<string, number>;
  /** Scanners that have finished here at least once, except for files they named. What one finds the first time is not new. */
  finished: string[];
  findings: Record<string, LedgerFinding>;
}

export type AlertWhy = "first scan" | "new" | "regressed" | "severity raised" | "suppression ended" | "not fully scanned" | "not scanned";

export interface Alert {
  repo: string;
  why: AlertWhy;
  /** The finding, for the four reasons that are about one. */
  finding?: Finding;
  /** For the others: what happened, in words. May hold repository text. */
  detail?: string;
}

/** Cf holds the invisible characters: bidirectional overrides, joiners, tags. */
const UNSEEN = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]|\p{Cf}/gu;

/** One line of text from a repository or an advisory, fit to be stored: nothing invisible, no secret, bounded. */
export function plain(s: string, max = 200): string {
  const one = redactSecretsInText(s.slice(0, 4 * max).replace(/\s+/g, " ").replace(UNSEEN, "?").trim());
  return one.length > max ? one.slice(0, max - 3) + "..." : one;
}

/** A package name as the ledger stores it. */
export const packageName = (s: string): string => plain(s, 214);

const ADVISORY = /^[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9._:-]{1,80}$/;

const pathOf = (r: Pick<LedgerFinding, "path" | "package">): string | undefined => r.path ?? r.package?.manifest;

function row(f: Finding, prev: LedgerFinding | undefined, now: string, scan: FleetScan): LedgerFinding {
  const out: LedgerFinding = { state: "open", kind: f.kind, rule: plain(f.ruleId, 100), severity: f.severity, title: plain(f.title, 160), confidence: f.confidence, source: plain(f.source, 80), firstSeen: prev?.firstSeen ?? now, alerted: prev?.alerted ?? null };
  if (f.location) out.path = plain(f.location.path);
  if (f.package) {
    const versions = affectedVersions(f.package).slice(0, 20);
    out.package = { ecosystem: f.package.ecosystem, name: packageName(f.package.name), version: plain(f.package.version, 80), manifest: plain(f.package.manifest), affected: versions.map((v) => ({ version: plain(v.version, 80), ...(v.direct === undefined ? {} : { direct: v.direct }) })) };
  }
  const refs = (f.references ?? []).filter((r) => ADVISORY.test(r) && !/^CWE-/i.test(r)).sort((a, b) => Number(/^MAL-/i.test(b)) - Number(/^MAL-/i.test(a))).slice(0, 10);
  if (refs.length > 0) out.references = refs;
  // Not being able to read the list does not take anything off it.
  const exploited = f.exploited ?? (scan.exploitedCatalog === "unavailable" ? prev?.exploited : undefined);
  if (exploited) out.exploited = exploited;
  if (f.exposure) out.exposure = { scope: f.exposure.scope, basis: f.exposure.basis };
  if (f.suppressed) out.suppressed = true;
  const left = leftOut(f.kind, pathOf(out), scan.coverage);
  if (typeof left === "string") out.leftOut = left;
  return out;
}

/** A stored finding in the shape sortFindings takes. */
export function toFinding(fingerprint: string, r: LedgerFinding): Finding {
  const f: Finding = { fingerprint, kind: r.kind, ruleId: r.rule, title: r.title, description: "", severity: r.severity, confidence: r.confidence, source: r.source };
  if (r.path !== undefined) f.location = { path: r.path };
  if (r.package) f.package = r.package;
  if (r.references) f.references = r.references;
  if (r.exploited) f.exploited = r.exploited;
  if (r.exposure) f.exposure = r.exposure;
  return f;
}

const rank = (s: Severity): number => SEVERITY_ORDER[s];

/** What the scan says about a finding it does not report. The ledger keeps no line of code, so one that still stands is not noticed here. */
function whatBecame(r: LedgerFinding, scan: FleetScan): GoneOutcome {
  const path = pathOf(r);
  if (path !== undefined && scan.unexamined.includes(path)) return "unconfirmed";
  if (!settled(r.kind, path, scan.coverage, { gone: path !== undefined && scan.gone.includes(path), before: r.leftOut })) return "unconfirmed";
  return judgeGone(toFinding("", r), { packages: scan.packages ?? [], findings: scan.findings, coverage: scan.coverage }).outcome;
}

/** Whether a scanner did its job, apart from single files it could not read. An outage of the advisory service is neither. */
const finishedNow = (c: ScannerCoverage): boolean => c.status === "ran" || (c.status === "partial" && c.notRead !== undefined && c.notRead.length > 0) || (c.status === "skipped" && !NOT_ATTEMPTED.has(c.detail ?? ""));

/** Everything this scan left out: one entry per scanner, or per file where the scanner names the files. */
function gapsOf(scan: FleetScan): Map<string, string> {
  const out = new Map<string, string>();
  for (const c of scan.coverage) {
    const scanner = plain(c.scanner, 60);
    if (c.status === "partial" && c.notRead && c.notRead.length > 0) {
      for (const f of c.notRead.slice(0, MAX_NAMED_FILES)) out.set(`${scanner} ${plain(f.path)}`, `${scanner} did not read ${plain(f.path)}`);
    } else if (c.status === "partial" || c.status === "failed") {
      out.set(scanner, `${scanner} ${c.status === "failed" ? "failed" : "ran with gaps"}`);
    } else if (c.status === "skipped" && c.detail === "disabled by policy") {
      out.set(scanner, `${scanner} is disabled by the repository's policy`);
    }
  }
  return out;
}

export interface ScanMeta {
  repo: string;
  now: string;
  commit: string;
  alertAt: Severity;
}

export interface Step {
  ledger: RepoLedger;
  alerts: Alert[];
  /** Findings this scan showed to be fixed. */
  fixed: string[];
  /** Findings it does not report any more, without a proof. */
  noLongerReported: string[];
}

export function emptyLedger(repo: string): RepoLedger {
  return { schema: FLEET_REPO_SCHEMA, repo, lastScan: null, failing: null, gaps: {}, finished: [], findings: {} };
}

/** The ledger after a scan that finished, and what is worth telling. */
export function afterScan(old: RepoLedger | null, scan: FleetScan, meta: ScanMeta): Step {
  const before = old ?? emptyLedger(meta.repo);
  const first = before.lastScan === null;
  const findings: Record<string, LedgerFinding> = {};
  const alerts: Alert[] = [];
  const fixed: string[] = [];
  const noLongerReported: string[] = [];
  const finished = new Set([...before.finished, ...scan.coverage.filter(finishedNow).map((c) => plain(c.scanner, 60))]);
  /** Scanners that finish here for the first time, and the unknown findings they bring. */
  const debut = new Map([...finished].filter((s) => !before.finished.includes(s)).map((s): [string, LedgerFinding[]] => [s, []]));
  const worth = (s: Severity): boolean => rank(s) >= rank(meta.alertAt);
  for (const f of scan.findings) {
    const prev = before.findings[f.fingerprint];
    const now = row(f, prev, meta.now, scan);
    if (!now.suppressed && worth(now.severity)) {
      const why = ((): AlertWhy | null => {
        if (!prev) return "new";
        if (prev.state === "fixed") return "regressed";
        // Never named: it was below the threshold or suppressed. A lower alertAt alone is not news.
        if (prev.alerted === null) return prev.suppressed ? "suppression ended" : rank(now.severity) > rank(prev.severity) ? "severity raised" : null;
        if (rank(now.severity) > rank(prev.alerted)) return "severity raised";
        return prev.suppressed ? "suppression ended" : null;
      })();
      if (why !== null) {
        now.alerted = now.severity;
        const old = why === "new" ? debut.get(scannerForKind(f.kind) ?? "") : undefined;
        if (old) old.push(now);
        else alerts.push({ repo: meta.repo, why, finding: toFinding(f.fingerprint, now) });
      }
    }
    findings[f.fingerprint] = now;
  }
  for (const [fp, r] of Object.entries(before.findings)) {
    if (Object.hasOwn(findings, fp)) continue;
    const outcome = r.state === "fixed" ? null : whatBecame(r, scan);
    if (outcome === null) findings[fp] = r;
    else if (outcome === "unconfirmed") findings[fp] = { ...r, state: "unconfirmed" };
    else {
      findings[fp] = { ...r, state: "fixed", fixedAt: meta.now, ...(outcome === "fixed" ? {} : { unproven: true as const }) };
      (outcome === "fixed" ? fixed : noLongerReported).push(fp);
    }
  }

  const gaps: Record<string, number> = {};
  const texts = gapsOf(scan);
  // While a scanner fails as a whole, the files it could not read before are not known to be read now.
  for (const [k, n] of Object.entries(before.gaps)) if (k.includes(" ") && texts.has(k.split(" ")[0]!)) gaps[k] = n;
  for (const [k, text] of texts) {
    // The line about a first scan names its gaps, so they are known from then on.
    gaps[k] = first ? BLIND_AFTER : (before.gaps[k] ?? 0) + 1;
    if (!first && gaps[k] === BLIND_AFTER) alerts.push({ repo: meta.repo, why: "not fully scanned", detail: text });
  }

  const lastScan: LedgerScan = {
    at: meta.now,
    commit: meta.commit,
    verdict: scan.verdict,
    resultSha256: scan.resultSha256,
    tool: scan.tool,
    coverage: scan.coverage.map((c) => ({ scanner: plain(c.scanner, 60), status: c.status })),
    suppressed: scan.findings.filter((f) => f.suppressed).length,
    excludes: scan.excludes,
    excludedFiles: scan.excludedFiles,
    tooLarge: scan.tooLarge,
  };
  if (scan.exploitedCatalog !== undefined) lastScan.exploitedCatalog = scan.exploitedCatalog;
  const ledger: RepoLedger = { schema: FLEET_REPO_SCHEMA, repo: meta.repo, lastScan, failing: null, gaps, finished: [...finished].sort(), findings };
  if (!first) {
    for (const [scanner, rows] of debut) {
      if (rows.length === 0) continue;
      const exploited = rows.filter((r) => r.exploited).length;
      alerts.push({ repo: meta.repo, why: "first scan", detail: `${scanner} finished here for the first time and found ${listed(tally(rows), meta.alertAt)}${exploited > 0 ? `; ${exploited} exploited in the wild` : ""}` });
    }
    return { ledger, alerts, fixed, noLongerReported };
  }

  // First sight of a repository is one line, not one alert per old finding.
  const found = listed(counts(ledger), meta.alertAt);
  const parts = [found !== "" ? `${found} open` : `nothing open at ${meta.alertAt} or above`];
  const exploited = openFindings(ledger).filter(([, r]) => r.exploited).length;
  if (exploited > 0) parts.push(`${exploited} exploited in the wild`);
  if (lastScan.suppressed > 0) parts.push(`${lastScan.suppressed} suppressed`);
  const missing = [...texts.values()];
  if (missing.length > 0) parts.push(`not fully scanned: ${missing.slice(0, 3).join(", ")}${missing.length > 3 ? ` and ${missing.length - 3} more` : ""}`);
  return { ledger, alerts: [{ repo: meta.repo, why: "first scan", detail: parts.join("; ") }], fixed, noLongerReported };
}

/** The ledger after an attempt that produced no scan. Findings stay as they were: nothing was learned about them. */
export function afterFailure(old: RepoLedger | null, repo: string, reason: string, now: string): Step {
  const before = old ?? emptyLedger(repo);
  const failing = { runs: (before.failing?.runs ?? 0) + 1, since: before.failing?.since ?? now, reason: plain(reason, 300) };
  const alerts: Alert[] = failing.runs === BLIND_AFTER ? [{ repo, why: "not scanned", detail: failing.reason }] : [];
  return { ledger: { ...before, repo, failing }, alerts, fixed: [], noLongerReported: [] };
}

export function tally(rows: readonly { severity: Severity }[]): Record<Severity, number> {
  const out: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const r of rows) out[r.severity]++;
  return out;
}

/** "2 critical, 1 high", from a severity up. */
export const listed = (n: Record<Severity, number>, from: Severity): string => (["critical", "high", "medium", "low"] as const).filter((s) => rank(s) >= rank(from) && n[s] > 0).map((s) => `${n[s]} ${s}`).join(", ");

/** Findings that are open or unconfirmed and not suppressed, per severity. */
export function counts(l: RepoLedger): Record<Severity, number> {
  return tally(openFindings(l).map(([, r]) => r));
}

export function openFindings(l: RepoLedger): [string, LedgerFinding][] {
  return Object.entries(l.findings).filter(([, r]) => r.state !== "fixed" && !r.suppressed);
}

/** What the last scan left out, by scanner. */
export function gapScanners(l: RepoLedger): string[] {
  return [...new Set(Object.keys(l.gaps).map((k) => k.split(" ")[0]!))].sort();
}

type Check = (v: unknown) => boolean;
const text: Check = (v) => typeof v === "string";
const count: Check = (v) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const flag: Check = (v) => typeof v === "boolean";
const oneOf = (...values: unknown[]): Check => (v) => values.includes(v);
const maybe = (c: Check): Check => (v) => v === undefined || c(v);
const orNull = (c: Check): Check => (v) => v === null || c(v);
const list = (c: Check): Check => (v) => Array.isArray(v) && v.every(c);
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const values = (c: Check): Check => (v) => isObj(v) && Object.values(v).every(c);
const shape = (fields: Record<string, Check>): Check => (v) => isObj(v) && Object.entries(fields).every(([k, c]) => c(Object.hasOwn(v, k) ? v[k] : undefined));

const severity = oneOf(...Object.keys(SEVERITY_ORDER));
/** Every field that is compared or shown. One wrong type further on would end the run for all repositories. */
const LEDGER = shape({
  schema: oneOf(FLEET_REPO_SCHEMA),
  repo: text,
  lastScan: orNull(
    shape({
      at: text,
      commit: text,
      verdict: oneOf("pass", "fail", "hold"),
      resultSha256: text,
      tool: text,
      coverage: list(shape({ scanner: text, status: text })),
      suppressed: count,
      excludes: count,
      excludedFiles: count,
      tooLarge: count,
      exploitedCatalog: maybe(text),
    }),
  ),
  failing: orNull(shape({ runs: count, since: text, reason: text })),
  gaps: values(count),
  finished: list(text),
  findings: values(
    shape({
      state: oneOf("open", "unconfirmed", "fixed"),
      kind: text,
      rule: text,
      severity,
      title: text,
      confidence: (v) => typeof v === "number",
      source: text,
      path: maybe(text),
      package: maybe(shape({ ecosystem: text, name: text, version: text, manifest: text, affected: maybe(list(shape({ version: text, direct: maybe(flag) }))) })),
      references: maybe(list(text)),
      exploited: maybe(shape({ source: text, cves: list(text), dateAdded: text, ransomware: flag })),
      exposure: maybe(shape({ scope: oneOf("runtime", "dev", "unknown"), basis: text })),
      suppressed: maybe(oneOf(true)),
      leftOut: maybe(text),
      firstSeen: text,
      alerted: orNull(severity),
      fixedAt: maybe(text),
      unproven: maybe(oneOf(true)),
    }),
  ),
});

/** Reads a stored ledger. Null when it is not one: guessing would turn old findings into new ones, or into fixed ones. */
export function readLedger(v: unknown): RepoLedger | null {
  return LEDGER(v) ? (v as RepoLedger) : null;
}
