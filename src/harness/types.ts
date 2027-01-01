// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Public types of the meta-harness: fix plans, fix verification, routine
// runs, agent installation and the pre-write hook.

import type { AffectedVersion, Ecosystem, Location, ScanOptions, ScanResult, Severity } from "../model.js";
import type { IgnoreRule, Policy } from "../policy.js";
import type { ScanHooks } from "../scan.js";
import type { GoneOutcome } from "./gone.js";

export type FixPlanKind = "upgrade" | "remove" | "rotate-secret" | "edit" | "replace-license" | "policy";

export interface FixPlan {
  /** Stable id derived from the grouped fingerprints: "fp-" plus 12 hex characters. */
  id: string;
  kind: FixPlanKind;
  title: string;
  /** Highest severity among the grouped findings. */
  severity: Severity;
  /** Fingerprints this plan resolves. `bf verify --target` takes these. */
  fingerprints: string[];
  ruleIds: string[];
  /** Upgrade plans only. `versions` gives every installed version its own target; `targetVersion` is the highest of them. */
  package?: { ecosystem: Ecosystem; name: string; manifest: string; currentVersions: string[]; targetVersion?: string; direct?: boolean; versions?: AffectedVersion[] };
  /** Where the problem is (no snippets: secrets never leave the scan). */
  locations: Location[];
  /** Ordered instructions for an agent or a person. */
  steps: string[];
  /** Shell commands an agent may propose. BlackFortress never runs them itself. */
  commands: string[];
  /** Directory the commands run in, relative to the repository root ("." for the root). */
  workingDirectory: string;
  /** Files the fix is expected to touch. A diff outside this list deserves a second look. */
  filesExpectedToChange: string[];
  /** How to prove the fix. */
  verification: string[];
  /** True when an agent can apply and verify the fix without a person. */
  automatable: boolean;
  /** True when part of the fix happens outside the repository (rotation at a provider, a license decision). */
  requiresHuman: boolean;
  notes: string[];
}

export type HarnessVerdict = "verified" | "rejected" | "hold";

export interface VerifyOptions {
  root: string;
  /** Path to the baseline scan JSON (absolute, or relative to root). */
  baseline: string;
  /** Out-of-band pin: the baseline's resultSha256 as recorded when it was taken. */
  baselineSha256?: string;
  /** Fingerprints that must be gone. Default: every active baseline finding at or above failOn. */
  targets?: string[];
  /** Default: the baseline's failOn. The current policy cannot lower the bar. */
  failOn?: Severity;
  /** Run policy.verify.commands after the security checks pass. Commands are only ever read from the policy file. */
  runCommands?: boolean;
  /** Per command. Default 10 minutes. */
  commandTimeoutMs?: number;
  /** Git ref to compare against for deleted protected files. Default HEAD. */
  baseRef?: string;
  /** Where .blackfortress/evidence is written. Default root. `bf fix` verifies a temporary work tree and keeps the evidence in the repository. */
  evidenceRoot?: string;
  /** Runs once the security checks pass, right before the verify commands. A returned text rejects the fix. */
  beforeCommands?: () => Promise<string | null>;
  scanOptions?: Partial<ScanOptions>;
  scanHooks?: ScanHooks;
  now?: () => Date;
  log?: (message: string) => void;
}

export interface CommandRecord {
  command: string;
  exitCode: number | null;
  signal: string | null;
  timedOut: boolean;
  durationMs: number;
  stdoutSha256: string;
  stderrSha256: string;
  /** Last lines of combined output; lines that look like secrets are replaced. */
  outputTail: string;
}

/** "fixed" is shown by the lockfile. "no-longer-reported" passes too, but is no proof; see gone.ts. */
export type TargetOutcome = GoneOutcome | "present" | "suppressed" | "hidden";

export interface TargetRecord {
  fingerprint: string;
  ruleId: string;
  kind: string;
  severity: Severity;
  path?: string;
  outcome: TargetOutcome;
}

export interface VerifyResult {
  verdict: HarnessVerdict;
  /** Why the verdict is not "verified" (empty when it is). */
  reasons: string[];
  /** Informational notes that do not change the verdict. */
  notes: string[];
  evidencePath: string;
  evidenceSha256: string;
  targets: TargetRecord[];
  commands: CommandRecord[];
  after: ScanResult;
}

export interface RoutineOptions {
  root: string;
  scanOptions?: Partial<ScanOptions>;
  scanHooks?: ScanHooks;
  now?: () => Date;
  log?: (message: string) => void;
}

export interface RoutineFindingRef {
  fingerprint: string;
  ruleId: string;
  kind: string;
  severity: Severity;
  path?: string;
  package?: string;
  /** On the list of exploited vulnerabilities. */
  exploited?: true;
}

/** A finding present in both runs whose affected installed versions changed. */
export interface RoutineVersionChange extends RoutineFindingRef {
  /** Affected versions that are gone since the previous run. */
  resolved: string[];
  /** Affected versions the previous run did not have. */
  introduced: string[];
}

export interface RoutineReport {
  startedAt: string;
  finishedAt: string;
  gitHead: string | null;
  verdict: ScanResult["verdict"];
  /** 0 when the scan passed with full coverage, 1 otherwise. A suggestion: the caller decides. */
  exitCode: 0 | 1;
  entryPath: string;
  markdownPath: string;
  previousEntry: string | null;
  added: RoutineFindingRef[];
  /** Shown to be gone: the lockfile has the package in a version that is not reported. */
  fixed: RoutineFindingRef[];
  /** Gone from a scan that did look, which is no proof of a repair. Additive, optional. */
  noLongerReported?: RoutineFindingRef[];
  regressed: RoutineFindingRef[];
  /** Gone from the scan, but the scanner that owns them did not run fully, or the reported line still stands. They count as open. */
  unconfirmed: RoutineFindingRef[];
  /** New dependency findings on packages whose version did not change: newly published advisories. */
  newAdvisories: RoutineFindingRef[];
  versionChanges: RoutineVersionChange[];
  unchanged: number;
  scan: ScanResult;
  notes: string[];
}

export type AgentKind = "claude" | "codex" | "cursor" | "generic";

export interface InstallAgentOptions {
  root: string;
  agents: AgentKind[];
  /** Merge a PreToolUse hook into .claude/settings.json. */
  hooks?: boolean;
  /** "npx" uses the published package; "local" runs this checkout's dist/cli.js; "auto" picks local when run from a git checkout. */
  mode?: "auto" | "npx" | "local";
  /** Where the BlackFortress package lives (holds skills/ and dist/). Default: derived from this module's location. */
  packageRoot?: string;
}

export interface InstallAgentResult {
  /** Files created or modified, relative to root, sorted. Empty when everything was already in place. */
  changed: string[];
  mcpServer: { command: string; args: string[] };
  hookCommand?: string;
}

export interface AddIgnoreOptions {
  now?: Date;
}

export interface AddIgnoreResult {
  path: string;
  rule: IgnoreRule;
  policy: Policy;
}

export interface HookFindingRef {
  ruleId: string;
  severity: Severity;
  /** 1-based line within the new text. */
  line: number;
}

export interface HookDecision {
  decision: "allow" | "deny" | "ask";
  /** Always set by hookCheck; optional so callers can build their own decisions (for example on an internal error). */
  reason?: string;
  /** Always set by hookCheck. */
  findings?: HookFindingRef[];
}
