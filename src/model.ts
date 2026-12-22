// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The BlackFortress finding model. Every scanner, report writer, the MCP
// server and the meta-harness speak this one shape. Keep it stable: the
// Symbolic adapter and the Admetos manifest depend on these field names.

export const SCHEMA_VERSION = "blackfortress.scan.v1" as const;

export type FindingKind = "dependency" | "secret" | "code" | "config" | "license" | "policy";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export function severityAtLeast(s: Severity, threshold: Severity): boolean {
  return SEVERITY_ORDER[s] >= SEVERITY_ORDER[threshold];
}

/** Ecosystem names follow the OSV schema spelling. */
export type Ecosystem =
  | "npm"
  | "PyPI"
  | "Go"
  | "crates.io"
  | "RubyGems"
  | "Packagist"
  | "Maven"
  | "NuGet"
  | "Pub"
  | "Hex";

/** One installed version of a package that a finding covers. */
export interface AffectedVersion {
  version: string;
  /** Dependency path from a direct dependency, when known: "express > body-parser > qs". */
  path?: string;
  /** True when this version is declared directly by the project. Undefined when unknown. */
  direct?: boolean;
  /**
   * The smallest published version that clears every known advisory on this
   * installed version. When only another advisory pushes that off the release
   * line, the smallest version on the line that clears this one and all others
   * fixed there. Absent when this advisory has no fix.
   */
  targetVersion?: string;
}

export interface PackageRef {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** Lockfile or manifest that declares it, relative to the scan root, POSIX separators. */
  manifest: string;
  /** True when declared directly by the project rather than pulled in transitively. Undefined when unknown. */
  direct?: boolean;
  /** SPDX expression when known. */
  license?: string;
  /** Dependency path from a direct dependency, when known: ["express", "body-parser", "qs"]. */
  path?: string[];
  /**
   * On findings only: every installed version of this package in this manifest
   * that the finding covers, lowest first. `version` above is the first of
   * them. Additive and optional: results written before it existed lack it,
   * so read it through `affectedVersions`.
   */
  affected?: AffectedVersion[];
}

/** Every installed version a finding's package covers, including results that predate `affected`. */
export function affectedVersions(p: PackageRef): AffectedVersion[] {
  if (p.affected && p.affected.length > 0) return p.affected;
  const one: AffectedVersion = { version: p.version };
  if (p.path && p.path.length > 0) one.path = p.path.join(" > ");
  if (p.direct !== undefined) one.direct = p.direct;
  return [one];
}

export interface Location {
  /** Relative to the scan root, POSIX separators. */
  path: string;
  /** 1-based. */
  startLine?: number;
  endLine?: number;
  startColumn?: number;
  /** A short excerpt. Secrets are always redacted before they reach this field. */
  snippet?: string;
}

export interface FixSuggestion {
  /** "upgrade" for dependencies, "rotate" for secrets, "edit" for code and config, "replace" for license. */
  type: "upgrade" | "rotate" | "edit" | "replace" | "remove";
  summary: string;
  /** For upgrades: the smallest version that resolves every advisory on this package. */
  targetVersion?: string;
  /** Shell commands an agent may propose. Never executed by BlackFortress itself. */
  commands?: string[];
  /** True when an automated, verifiable fix exists. */
  automatable: boolean;
}

export interface Finding {
  /** Stable across scans; see fingerprint.ts. */
  fingerprint: string;
  kind: FindingKind;
  /** Rule identifier: "BF-SECRET-AWS-KEY", "BF-CODE-EVAL", or the advisory id for dependencies ("GHSA-..."). */
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  /** 0-1, how sure the scanner is that this is a true positive. */
  confidence: number;
  location?: Location;
  /**
   * Further places in the scan where the same problem (same fingerprint)
   * occurs, without snippets. The finding is only gone once all of them are.
   */
  otherLocations?: Location[];
  package?: PackageRef;
  /** Advisory ids, CVE aliases, CWE ids. */
  references?: string[];
  cwe?: string[];
  cvss?: { version: string; vector: string; score: number };
  fix?: FixSuggestion;
  /** Which scanner produced it: "bf-sca", "bf-secrets", "osv-scanner", ... */
  source: string;
  /** Set by the policy engine. */
  suppressed?: { reason: string; owner?: string; expires?: string; by: "policy" | "inline" };
  /** Set by the baseline comparison. */
  status?: "new" | "existing" | "regressed";
}

export type ScannerId = "sca" | "secrets" | "sast" | "config" | "license" | string;

export interface ScannerCoverage {
  scanner: ScannerId;
  /** ran: completed; skipped: not applicable or disabled; failed: errored; partial: ran with gaps. */
  status: "ran" | "skipped" | "failed" | "partial";
  detail?: string;
  /**
   * With "partial" only: the files that were not checked, when they are the
   * only gap. Everything else this scanner covers was then examined in full.
   * Absent when there are other gaps. Additive, optional.
   */
  notRead?: UnreadFile[];
  filesExamined?: number;
  durationMs?: number;
}

export interface ScanInputs {
  root: string;
  /** sha256 over every examined file path and content, the policy file, and the scanner versions. */
  inputSha256: string;
  filesExamined: number;
  packages: number;
  /** "network" when OSV was queried live, "cache" when served from cache, "offline" when not consulted. */
  advisorySource: "network" | "cache" | "offline" | "mixed";
  /** What discovery left out, so a clean result is not mistaken for full coverage. Additive, optional. */
  notScanned?: NotScannedCounts;
}

/** Counts of paths discovery did not hand to scanners, by reason. */
export interface NotScannedCounts {
  /** Directories skipped by name (node_modules, vendor, dist, build, ...), counting only untracked content. */
  skipDirs: number;
  /** Paths matched by a policy exclude glob. */
  excluded: number;
  /** Paths matched by .gitignore. */
  gitignored: number;
  /** Files over the size limit. */
  tooLarge: number;
  /** Binary files. */
  binary: number;
  /** Symlinks (never followed). */
  symlinks: number;
}

export type Verdict = "pass" | "fail" | "hold";

export interface ScanResult {
  schema: typeof SCHEMA_VERSION;
  tool: { name: "blackfortress"; version: string };
  startedAt: string;
  finishedAt: string;
  inputs: ScanInputs;
  coverage: ScannerCoverage[];
  findings: Finding[];
  /** Packages discovered, for SBOM export. */
  packages: PackageRef[];
  summary: {
    total: number;
    active: number;
    suppressed: number;
    bySeverity: Record<Severity, number>;
    byKind: Record<FindingKind, number>;
  };
  /**
   * pass: no active finding at or above the threshold and full coverage.
   * fail: at least one active finding at or above the threshold.
   * hold: coverage was incomplete, so the absence of findings proves nothing.
   */
  verdict: Verdict;
  failOn: Severity;
  /** sha256 of this document's canonical JSON with this field set to "". */
  resultSha256: string;
}

/** A file handed to content scanners. */
export interface SourceFile {
  /** Relative, POSIX separators. */
  path: string;
  absPath: string;
  size: number;
  /** Lazily read; scanners must call this rather than reading the disk themselves. */
  read(): string;
  /**
   * True for a git-tracked file inside a directory that is normally skipped
   * (build, dist, vendor, target, node_modules, .blackfortress). Committed
   * there, it can still leak a secret, so the secrets scanner reads it, and
   * the sca scanner reads the lockfiles among them; the other built-in
   * scanners do not. Additive, optional.
   */
  inSkipDir?: boolean;
}

/** A file that should have been read, and why it was not. */
export interface UnreadFile {
  /** Relative to the scan root, POSIX separators. */
  path: string;
  reason: string;
  /** Of its text, when it could be read at all, so that a later scan can tell whether it changed. */
  sha256?: string;
}

/** A file that is not scanned, but whose text says whether something went unchecked because of that. */
export interface WithheldFile {
  file: SourceFile;
  /** Why it is not scanned. */
  reason: string;
}

export interface ScanContext {
  root: string;
  files: SourceFile[];
  policy: import("./policy.js").Policy;
  options: ScanOptions;
  /** Lockfiles discovery found but did not hand out. The sca scanner names them and reports partial coverage. */
  unreadLockfiles?: UnreadFile[];
  /** Manifests discovery found but keeps from every other scanner. The sca scanner looks at what they declare. */
  withheldManifests?: WithheldFile[];
  /** Clock for expiry dates; defaults to the real one. */
  now?: () => Date;
  log(message: string): void;
}

export interface ScanOptions {
  /** Do not contact any advisory service. Dependency vulnerability matching is then marked partial unless the cache covers every package. */
  offline: boolean;
  cacheDir: string;
  /** Use external tools (osv-scanner, gitleaks, opengrep) when they are on PATH. */
  useExternal: boolean;
  failOn: Severity;
  scanners?: ScannerId[];
}

export interface ScannerOutput {
  findings: Finding[];
  coverage: ScannerCoverage;
  packages?: PackageRef[];
  advisorySource?: ScanInputs["advisorySource"];
}

export interface Scanner {
  id: ScannerId;
  version: string;
  run(ctx: ScanContext): Promise<ScannerOutput>;
}
