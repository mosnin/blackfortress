// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Turns the dependency findings of a baseline scan into fix groups: one per
// package, covering every lockfile this tool can update. What it cannot fix
// becomes a skipped group with the reason, never a silent omission.

import { posixDirname } from "../harness/util.js";
import { canonicalJson, sha256 } from "../hash.js";
import { affectedVersions, SEVERITY_ORDER, severityAtLeast, type Finding, type ScanResult, type Severity } from "../model.js";
import { comparePriority, priorityOf } from "../priority.js";
import { isAdvisory } from "../sca/download.js";
import { managerFor } from "../sca/fix.js";
import { isMaliciousAdvisory, maliciousFix } from "../sca/malicious.js";
import { compareSemver, sameLine } from "../sca/version.js";
import { isExactVersion, isPackageName } from "./range.js";
import { BRANCH_PREFIX, type AdvisoryRef, type FixOptions, type FixReasonCode, type NodeManager, type VersionMove } from "./types.js";

export interface Target {
  manifest: string;
  manager: NodeManager;
  /** Affected version -> smallest fixed version. */
  versions: Map<string, string>;
  fingerprints: string[];
}

export interface Group {
  package: string;
  ecosystem: string;
  severity: Severity;
  findings: Finding[];
  moves: VersionMove[];
  targets: Target[];
  /** Set when nothing will be attempted. */
  skip?: string;
  code?: FixReasonCode;
}

export class SelectionError extends Error {
  readonly code = "BF_INVALID_INPUT";
}

export function maxSeverity(fs: readonly Finding[]): Severity {
  return fs.reduce<Severity>((a, f) => (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[a] ? f.severity : a), "info");
}

export function movesOf(fs: readonly Finding[]): VersionMove[] {
  const out = new Map<string, VersionMove>();
  for (const f of fs) {
    for (const v of affectedVersions(f.package!)) {
      // Results that predate per-version targets carry the target on the finding.
      const target = v.targetVersion ?? (f.package!.affected === undefined ? f.fix?.targetVersion : undefined);
      const key = f.package!.manifest + "\0" + v.version;
      const prev = out.get(key);
      const m: VersionMove = prev ?? { manifest: f.package!.manifest, from: v.version };
      if (target !== undefined && (m.target === undefined || compareSemver(target, m.target) > 0)) m.target = target;
      if (v.direct !== undefined) m.direct = v.direct;
      out.set(key, m);
    }
  }
  return [...out.values()].sort((a, b) => a.manifest.localeCompare(b.manifest) || compareSemver(a.from, b.from));
}

/**
 * The refusal for a package with a known malicious release, or null. The whole
 * package is refused: an update for one of its other advisories would take the
 * malware out of the lockfile and make the case look closed.
 */
function malware(fs: readonly Finding[]): string | null {
  const bad = fs.filter((f) => isMaliciousAdvisory(f));
  if (bad.length === 0) return null;
  const versions = [...new Set(bad.flatMap((f) => affectedVersions(f.package!).map((v) => v.version)))].sort(compareSemver);
  return `${maliciousFix({ name: bad[0]!.package!.name, version: versions.join(", ") }).summary} bf fix does not do this for you (${[...new Set(bad.map((f) => f.ruleId))].join(", ")}).`;
}

/** The advisories behind some findings, most urgent first. */
export function advisoryRefs(fs: readonly Finding[]): AdvisoryRef[] {
  return [...fs]
    .sort((a, b) => comparePriority(priorityOf(a), priorityOf(b)) || a.ruleId.localeCompare(b.ruleId))
    .map((f) => ({ id: f.ruleId, severity: f.severity, title: f.title, fingerprint: f.fingerprint }));
}

/** Why one finding cannot be fixed by this tool, or null. */
function obstacle(f: Finding, allowMajor: boolean): string | null {
  const p = f.package!;
  if (!isAdvisory(f)) return `${p.manifest}: the entry for ${p.name} ${p.version} downloads something else, and a person has to find out what; no update answers that (${f.ruleId})`;
  const manager = managerFor(p.manifest);
  if (p.ecosystem !== "npm" || (manager !== "npm" && manager !== "pnpm")) return `${p.manifest}: bf fix updates npm and pnpm lockfiles only; see bf fix-plan for the commands to run`;
  if (!isPackageName(p.name)) return `${p.manifest}: the package name has characters npm does not allow`;
  const moves = movesOf([f]);
  const unfixed = moves.filter((m) => m.target === undefined).map((m) => m.from);
  if (unfixed.length > 0) return `no fixed version is published for ${unfixed.join(", ")} (${f.ruleId})`;
  if (moves.some((m) => !isExactVersion(m.from) || !isExactVersion(m.target!))) return `${p.manifest}: a version is not a plain semantic version`;
  const major = moves.filter((m) => !sameLine(m.from, m.target!));
  if (major.length > 0 && !allowMajor) return `the fix crosses a breaking release line (${major.map((m) => `${m.from} to ${m.target}`).join(", ")}); pass --allow-major to try it`;
  return null;
}

export function selectGroups(baseline: ScanResult, opts: Pick<FixOptions, "fingerprints" | "packages" | "severity" | "allowMajor">, manifest?: string): Group[] {
  const everywhere = baseline.findings.filter((f) => f.kind === "dependency" && f.package !== undefined && !f.suppressed);
  const fps = opts.fingerprints && opts.fingerprints.length > 0 ? new Set(opts.fingerprints) : null;
  if (fps) {
    const missing = [...fps].filter((fp) => !everywhere.some((f) => f.fingerprint === fp));
    if (missing.length > 0) throw new SelectionError(`no active dependency finding at the base commit has fingerprint ${missing.join(", ")}`);
  }
  const active = manifest === undefined ? everywhere : everywhere.filter((f) => f.package!.manifest === manifest);
  const names = opts.packages && opts.packages.length > 0 ? new Set(opts.packages) : null;
  const threshold = opts.severity ?? (fps || names ? "info" : baseline.failOn);
  const selected = active.filter((f) => (!fps || fps.has(f.fingerprint)) && (!names || names.has(f.package!.name)) && severityAtLeast(f.severity, threshold));

  // A selected package is handled whole, so one branch clears all its advisories.
  const keys = [...new Set(selected.map((f) => f.package!.ecosystem + "\0" + f.package!.name))];
  const groups: Group[] = [];
  for (const key of keys) {
    const all = active.filter((f) => f.package!.ecosystem + "\0" + f.package!.name === key);
    const refusal = malware(all);
    if (refusal !== null) {
      groups.push({ ...groupOf(all, refusal), code: "malicious" });
      continue;
    }
    const fixable: Finding[] = [];
    const blocked = new Map<string, Finding[]>();
    for (const f of all) {
      const why = obstacle(f, opts.allowMajor === true);
      if (why === null) fixable.push(f);
      // Advisories that were not selected do not count against the run.
      else if (selected.includes(f)) blocked.set(why, [...(blocked.get(why) ?? []), f]);
    }
    if (fixable.some((f) => selected.includes(f))) groups.push(groupOf(fixable));
    for (const [why, fs] of blocked) groups.push(groupOf(fs, why));
  }
  return groups.sort(compareGroups);
}

/** The order groups are attempted in, which decides what a limit on their number leaves out. */
export function compareGroups(a: Group, b: Group): number {
  return comparePriority(priorityOf(a.findings), priorityOf(b.findings)) || a.package.localeCompare(b.package) || Number(a.skip !== undefined) - Number(b.skip !== undefined);
}

function groupOf(fs: Finding[], skip?: string): Group {
  const first = fs[0]!.package!;
  return { package: first.name, ecosystem: first.ecosystem, severity: maxSeverity(fs), findings: fs, moves: movesOf(fs), targets: skip === undefined ? targetsOf(fs) : [], ...(skip === undefined ? {} : { skip }) };
}

function targetsOf(fs: readonly Finding[]): Target[] {
  const out = new Map<string, Target>();
  for (const m of movesOf(fs)) {
    const t = out.get(m.manifest) ?? { manifest: m.manifest, manager: managerFor(m.manifest) as NodeManager, versions: new Map<string, string>(), fingerprints: [] };
    t.versions.set(m.from, m.target!);
    out.set(m.manifest, t);
  }
  for (const f of fs) out.get(f.package!.manifest)!.fingerprints.push(f.fingerprint);
  return [...out.values()];
}

export function lockDirOf(t: Target): string {
  return posixDirname(t.manifest);
}

/** Stable for the same package, scan root and set of advisories, so a rerun finds its own branch. */
export function branchName(g: Group, scanPrefix: string): string {
  const slug = slugOf(g.package, 60);
  const id = sha256([g.package, scanPrefix, ...g.findings.map((f) => f.fingerprint).sort()].join("\n")).slice(0, 8);
  return `${BRANCH_PREFIX}${slug}-${id}`;
}

function slugOf(text: string, max: number): string {
  return text.replace(/^@/, "").replace(/[^A-Za-z0-9.-]+/g, "-").replace(/\.{2,}/g, ".").replace(/^[.-]+|(?:\.lock|[.-])+$/g, "").slice(0, max) || "package";
}

/**
 * The name of a lockfile group's branch, in parts. `scope` stands for the
 * lockfile, `set` for the lockfile and the advisories. Together with the base
 * commit they let a later run tell the pull request it replaces (same scope,
 * older base) and one a person turned down (same set).
 */
export interface LockBranch {
  name: string;
  scope: string;
  set: string;
}

const LOCK_BRANCH = /^blackfortress\/fix-lock-.+-([0-9a-f]{8})-([0-9a-f]{8})-[0-9a-f]{8}$/;

export function lockBranch(lockPath: string, groups: readonly Group[], asked: Pick<FixOptions, "allowMajor">, base: string): LockBranch {
  const scope = sha256(lockPath).slice(0, 8);
  const set = sha256([lockPath, ...new Set(groups.flatMap((g) => g.findings.map((f) => f.fingerprint)).sort())].join("\n")).slice(0, 8);
  // The same advisories are cleared in another way when new major versions are allowed.
  return { name: `${BRANCH_PREFIX}lock-${slugOf(lockPath, 40)}${asked.allowMajor ? "-major" : ""}-${scope}-${set}-${base.slice(0, 8)}`, scope, set };
}

/** True for two branches of a lockfile group that differ in the base commit alone. */
export function sameButBase(a: string, b: string): boolean {
  return a.slice(0, -8) === b.slice(0, -8);
}

/** Stands for the options that decide what a lockfile group covers. */
export function askedFor(asked: Pick<FixOptions, "fingerprints" | "packages" | "severity" | "failOn" | "max" | "allowMajor">): string {
  const sorted = (l: readonly string[] | undefined): string[] | null => (l && l.length > 0 ? [...new Set(l)].sort() : null);
  return sha256(canonicalJson([sorted(asked.fingerprints), sorted(asked.packages), asked.severity ?? null, asked.failOn ?? null, asked.max ?? null, asked.allowMajor === true])).slice(0, 8);
}

export function parseLockBranch(name: string): LockBranch | null {
  const m = LOCK_BRANCH.exec(name);
  return m ? { name, scope: m[1]!, set: m[2]! } : null;
}
