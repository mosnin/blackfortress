// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Public types of `bf fix`: options, per-group results and the sealed report.

import type { HarnessVerdict } from "../harness/types.js";
import type { ScanOptions, Severity } from "../model.js";
import type { ScanHooks } from "../scan.js";

export const FIX_SCHEMA = "blackfortress.fix.v1" as const;
export const BRANCH_PREFIX = "blackfortress/fix-";

export type NodeManager = "npm" | "pnpm";

/**
 * "fixed": the lockfile has the package in a version that is not reported.
 * "no-longer-reported": the package left the lockfile, and nothing says what
 * took its place. "planned" appears only in dry runs.
 */
export type FixStatus = "fixed" | "no-longer-reported" | "proposed-unverified" | "skipped" | "rejected" | "planned";

/** Whether the update did what it was asked to: none of the advisories is reported any more. */
export const cleared = (r: { status: FixStatus }): boolean => r.status === "fixed" || r.status === "no-longer-reported";

/**
 * Why something was not done, for callers that act on it:
 * "stale-base": the branch or pull request starts from another base commit.
 * "branch-taken": the branch exists with content this run did not produce.
 * "pr-modified": the open pull request holds commits this tool did not push.
 * "pr-open": an open pull request for the lockfile covers another selection.
 * "declined": a person closed the pull request for the same advisories.
 * "malicious": the package is known malware, which no upgrade remedies.
 */
export type FixReasonCode = "stale-base" | "branch-taken" | "pr-modified" | "pr-open" | "declined" | "malicious";

export interface PullRequestOptions {
  /** Git remote to push to. Default "origin". */
  remote?: string;
  /** Pull request base branch. Default: the repository's default branch. */
  baseBranch?: string;
  /** "owner/name". Default: read from the remote URL. */
  repo?: string;
}

export interface FixOptions {
  /** A directory inside a git repository. */
  root: string;
  fingerprints?: string[];
  packages?: string[];
  /** Lowest severity that selects a package. Default: the baseline's failOn. */
  severity?: Severity;
  /** One branch per lockfile with every fix that verifies, instead of one per package. */
  group?: "lockfile";
  /** Attempt at most this many packages, most severe first. */
  max?: number;
  allowMajor?: boolean;
  /** Commit the fix starts from. Default HEAD. */
  base?: string;
  dryRun?: boolean;
  /** Install (scripts off) and run policy.verify.commands. Runs repository code. */
  runCommands?: boolean;
  /** Push the branch and open a draft pull request. Off unless given. */
  pullRequest?: PullRequestOptions;
  failOn?: Severity;
  scanOptions?: Partial<ScanOptions>;
  scanHooks?: ScanHooks;
  /** When set, the git work tree and git directory must be inside one of these. */
  allowedRoots?: readonly string[];
  signal?: AbortSignal;
  log?: (message: string) => void;
  now?: () => Date;
  env?: NodeJS.ProcessEnv;
}

export interface VersionMove {
  manifest: string;
  from: string;
  /** Smallest fixed version for that line; absent when none is published. */
  target?: string;
  /** What the packages that used this copy use now. Empty: the copy is gone. Only on branches that exist, and only when the lockfile tells. */
  to?: string[];
  direct?: boolean;
}

export interface ManifestEdit {
  file: string;
  /** Where in the file: "dependencies > lodash", "overrides > qs@>=6.0.0 <6.7.3". */
  at: string;
  from: string | null;
  to: string;
}

export interface AdvisoryRef {
  id: string;
  severity: Severity;
  title: string;
  fingerprint: string;
}

export interface FixPullRequest {
  url?: string;
  number?: number;
  draft?: boolean;
  /** True when an open pull request for the branch already existed. */
  reused?: boolean;
  /** Why no pull request was opened. */
  error?: string;
}

/** One package of a lockfile group. Its fields mean what they mean on a result for a single package. */
export interface FixMember {
  package: string;
  /** "fixed" or "no-longer-reported" when none of `advisories` is left on the group's branch. */
  status: FixStatus;
  reasons: string[];
  reasonCode?: FixReasonCode;
  notes: string[];
  severity: Severity;
  advisories: AdvisoryRef[];
  moves: VersionMove[];
  /** Installed versions after the fix, per manifest. Only on branches that exist. */
  versionsAfter?: Record<string, string[]>;
}

export interface FixGroupResult {
  /** The package; for a lockfile group, the lockfile. */
  package: string;
  ecosystem: "npm" | string;
  status: FixStatus;
  /** Why the status is not "fixed". */
  reasons: string[];
  /** Set for the refusals a caller may want to act on. */
  reasonCode?: FixReasonCode;
  /** Set when the result covers a whole lockfile. */
  group?: "lockfile";
  /** Every selected package of the lockfile, fixed or not. Only with `group`; its status is about the ones that were fixed. */
  members?: FixMember[];
  /** Selected packages of the lockfile that --max left out. Only with `group`. */
  notAttempted?: FixMember[];
  notes: string[];
  severity: Severity;
  manifests: string[];
  planIds: string[];
  advisories: AdvisoryRef[];
  moves: VersionMove[];
  /** Installed versions of the package after the fix, per manifest. */
  versionsAfter?: Record<string, string[]>;
  edits: ManifestEdit[];
  /** Other packages the lockfile update added or removed ("name@version"). */
  lockfileAdded?: string[];
  lockfileRemoved?: string[];
  filesChanged: string[];
  branch?: string;
  commit?: string;
  /** True when the branch of an earlier run was verified again instead of rebuilt. */
  branchReused?: boolean;
  verification?: { verdict: HarnessVerdict; reasons: string[]; notes: string[]; evidencePath: string; evidenceSha256: string };
  /** True only when at least one verify command ran and all of them passed. */
  testsRun: boolean;
  /** Relative to the scan root. */
  patchPath?: string;
  patchSha256?: string;
  pullRequest?: FixPullRequest;
}

export interface FixReport {
  schema: typeof FIX_SCHEMA;
  tool: { name: "blackfortress"; version: string };
  startedAt: string;
  finishedAt: string;
  root: string;
  dryRun: boolean;
  base: { ref: string; commit: string };
  baseline: { resultSha256: string; verdict: string; failOn: Severity; path: string | null; dependencyCoverage: string };
  /** True when the checkout has changes that the fix does not include. */
  uncommittedChanges: boolean;
  groups: FixGroupResult[];
  /** Packages selected but left out by --max. */
  notAttempted: string[];
  notes: string[];
  exitCode: 0 | 1;
  reportPath: string | null;
  /** sha256 of the canonical JSON of this document with this field set to "". */
  sha256: string;
}
