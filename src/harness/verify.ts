// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Fix verification. A fix counts only when a fresh scan, compared with a
// pinned baseline, no longer reports any target: not because it is
// suppressed, hidden from the scanner or lost to worse coverage, not while
// the reported line still stands, and with no new finding at or above the
// threshold. Then the policy's verify commands must pass. What the scan
// cannot prove is called "no longer reported", not "fixed"; see gone.ts.
// Every run writes evidence, whatever the verdict.

import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { compareScans, computeResultSha256 } from "../baseline.js";
import { discoverFiles } from "../discover.js";
import { affectedVersions, SCHEMA_VERSION, SEVERITY_ORDER, severityAtLeast, type Finding, type ScanResult, type Severity, type WithheldFile } from "../model.js";
import { acceptsNotRead, globToRegExp, loadPolicy, POLICY_FILE, type IgnoreRule } from "../policy.js";
import { isMaliciousAdvisory } from "../sca/malicious.js";
import { findUnlockedManifests, pinnedByRequirements, sameFamily } from "../sca/manifests.js";
import { runScan } from "../scan.js";
import { VERSION } from "../version.js";
import { isInside } from "../safefs.js";
import { HarnessInputError } from "./errors.js";
import { DEFAULT_COMMAND_TIMEOUT_MS, runPolicyCommand } from "./commands.js";
import { writeEvidence } from "./evidence.js";
import { judgeGone } from "./gone.js";
import { hasLine, standingLines } from "./oldline.js";
import type { CommandRecord, TargetRecord, VerifyOptions, VerifyResult } from "./types.js";
import { coverageRank, discovery, displayPath, errorMessage, findingPath, gapsElsewhere, git, gitHead, isCommit, kindFullyCovered, leftOut, readJson, resolveInside, settled } from "./util.js";

const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

/** Test files a fix must not delete. Matched against the path and every trailing part of it. */
export const DEFAULT_PROTECTED_GLOBS: readonly string[] = [
  "test/**",
  "tests/**",
  "__tests__/**",
  "spec/**",
  "*.test.*",
  "*.spec.*",
  "*_test.go",
  "test_*.py",
  "*_test.py",
  "*Test.java",
];


/** Loads and shape-checks a scan JSON file. */
export function loadScanResult(path: string): ScanResult {
  let raw: unknown;
  try {
    raw = readJson(path);
  } catch (e) {
    throw new HarnessInputError(`cannot read scan JSON ${path}: ${errorMessage(e)}`);
  }
  const r = raw as Partial<ScanResult> | null;
  if (!r || typeof r !== "object" || r.schema !== SCHEMA_VERSION || !Array.isArray(r.findings) || !Array.isArray(r.coverage) || typeof r.resultSha256 !== "string") {
    throw new HarnessInputError(`${path} is not a ${SCHEMA_VERSION} scan result`);
  }
  if (typeof r.failOn !== "string" || !SEVERITIES.includes(r.failOn)) throw new HarnessInputError(`${path} has no valid failOn`);
  return r as ScanResult;
}

/** True when `path`, or any trailing part of it that starts at a segment, matches one of the globs. */
export function matchesProtected(path: string, globs: readonly string[]): boolean {
  const parts = path.split("/");
  const suffixes = parts.map((_, i) => parts.slice(i).join("/"));
  return globs.some((g) => {
    const re = globToRegExp(g);
    return suffixes.some((s) => re.test(s));
  });
}

/** verify.protect from a raw policy text (a harness-only extension; validatePolicy ignores it). */
export function protectGlobsFromPolicyText(raw: string | null): string[] {
  if (!raw) return [];
  try {
    const o = JSON.parse(raw) as { verify?: { protect?: unknown } };
    const p = o?.verify?.protect;
    return Array.isArray(p) ? p.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function verifyCommandsFromPolicyText(raw: string | null): string[] | null {
  if (raw === null) return null;
  try {
    const o = JSON.parse(raw) as { verify?: { commands?: unknown } };
    const c = o?.verify?.commands;
    return Array.isArray(c) ? c.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return null;
  }
}

/** The lowest (strictest) threshold among the defined values; "high" when none is. */
export function strictestSeverity(values: readonly (Severity | undefined | null)[]): Severity {
  let best: Severity | undefined;
  for (const v of values) {
    if (v === undefined || v === null || !SEVERITIES.includes(v)) continue;
    if (best === undefined || SEVERITY_ORDER[v] < SEVERITY_ORDER[best]) best = v;
  }
  return best ?? "high";
}

/** failOn from a raw policy text, or null when absent or invalid. */
export function failOnFromPolicyText(raw: string | null): Severity | null {
  if (!raw) return null;
  try {
    const v = (JSON.parse(raw) as { failOn?: unknown })?.failOn;
    return typeof v === "string" && (SEVERITIES as readonly string[]).includes(v) ? (v as Severity) : null;
  } catch {
    return null;
  }
}

function stringList(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

/** Scanner disables, excludes and accepted unread files added in the working-tree policy compared with the policy text at the base ref. */
export function weakenedCoverage(refRaw: string | null, current: { scanners: { disable: string[] }; exclude: string[]; ignores?: IgnoreRule[] }): string[] {
  let ref: { scanners?: { disable?: unknown }; exclude?: unknown; ignores?: unknown } = {};
  if (refRaw) {
    try {
      ref = (JSON.parse(refRaw) as typeof ref) ?? {};
    } catch {
      ref = {};
    }
  }
  const out: string[] = [];
  const refDisable = new Set(stringList(ref.scanners?.disable));
  const refExclude = new Set(stringList(ref.exclude));
  const newDisable = current.scanners.disable.filter((d) => !refDisable.has(d));
  const newExclude = current.exclude.filter((g) => !refExclude.has(g));
  // An ignore that was renewed accepts what the base no longer did.
  const refIgnores = (Array.isArray(ref.ignores) ? ref.ignores : []).filter((r): r is IgnoreRule => r !== null && typeof r === "object" && acceptsNotRead(r as IgnoreRule));
  const newIgnores = (current.ignores ?? []).filter((r) => acceptsNotRead(r) && !refIgnores.some((o) => o.path === r.path && (!o.ruleId || o.ruleId === r.ruleId) && String(o.expires) >= r.expires));
  if (newIgnores.length > 0) out.push(`ignores that accept unread files added (${newIgnores.map((r) => r.path).join(", ")})`);
  if (newDisable.length > 0) out.push(`scanners disabled (${newDisable.join(", ")})`);
  if (newExclude.length > 0) out.push(`exclude globs added (${newExclude.join(", ")})`);
  return out;
}

/** Start of the note for a new finding that is less severe than failOn. */
export const BELOW_THRESHOLD = "new finding below the threshold: ";
const NO_LONGER_REPORTED = "no longer reported: ";

/** One finding in one line, as reasons and notes name it. */
export function describeFinding(f: Finding): string {
  const p = findingPath(f);
  const line = f.location?.startLine;
  const pkg = f.package ? ` in ${f.package.name} ${affectedVersions(f.package).map((v) => v.version).join(", ")}` : "";
  return `${f.ruleId} (${f.severity})${pkg} at ${p ?? "unknown location"}${line !== undefined ? `:${line}` : ""}`;
}

export async function verifyFix(opts: VerifyOptions): Promise<VerifyResult> {
  const root = resolve(opts.root);
  const now = opts.now ?? (() => new Date());
  const log = opts.log ?? (() => {});
  const baseRef = opts.baseRef ?? "HEAD";
  const baseRefArg = /^[A-Za-z0-9._/@^~-]+$/.test(baseRef) && !baseRef.startsWith("-") ? baseRef : null;
  if (baseRefArg === null) throw new HarnessInputError("baseRef contains characters git refs do not use");
  if (opts.failOn !== undefined && !SEVERITIES.includes(opts.failOn)) throw new HarnessInputError(`failOn must be one of ${SEVERITIES.join(", ")}`);
  const baselinePath = resolveInside(root, opts.baseline);
  const baseline = loadScanResult(baselinePath);
  const reject: string[] = [];
  const hold: string[] = [];
  const notes: string[] = [];

  // 1. Baseline integrity and pin.
  const integrityOk = computeResultSha256(baseline) === baseline.resultSha256;
  if (!integrityOk) reject.push("baseline integrity: the baseline file was modified after it was sealed (resultSha256 does not match its content)");
  if (opts.baselineSha256 !== undefined && opts.baselineSha256 !== baseline.resultSha256) {
    reject.push(`baseline pin mismatch: expected ${opts.baselineSha256}, file has ${baseline.resultSha256}`);
  }
  if (opts.baselineSha256 === undefined) {
    if (isInside(root, baselinePath)) {
      // A baseline stored in the tree being verified is under the control of
      // whoever made the change, and its self hash can be recomputed by anyone.
      hold.push("baseline not pinned: the baseline is inside the scanned tree, so it can be rewritten and re-sealed; pass the resultSha256 recorded out of band (--pin)");
    } else {
      notes.push("baseline was not pinned; pass the baseline resultSha256 recorded out of band to rule out a swapped baseline");
    }
  }

  // The threshold never comes from the baseline file alone: the strictest of
  // the caller's flag, the policy in the working tree, the policy at baseRef
  // and the baseline wins, so no single editable input can lower the bar.
  const { policy, raw: policyRaw } = loadPolicy(root);
  const head = gitHead(root);
  // Every check against a ref that is not there would find nothing to say.
  if (head !== null && opts.baseRef !== undefined && git(root, ["rev-parse", "--verify", "--quiet", `${baseRefArg}^{commit}`]) === null) throw new HarnessInputError(`baseRef ${baseRefArg} is not a commit of this repository`);
  const refPolicyRaw = head !== null ? git(root, ["show", `${baseRefArg}:${POLICY_FILE}`]) : null;
  const failOn: Severity = strictestSeverity([opts.failOn, policy.failOn, failOnFromPolicyText(refPolicyRaw), baseline.failOn]);

  // 2. Targets.
  const baselineByFp = new Map<string, Finding>();
  for (const f of baseline.findings) if (!baselineByFp.has(f.fingerprint) || !f.suppressed) baselineByFp.set(f.fingerprint, f);
  const targetFps = opts.targets !== undefined ? [...new Set(opts.targets)] : [...new Set(baseline.findings.filter((f) => !f.suppressed && severityAtLeast(f.severity, failOn)).map((f) => f.fingerprint))];
  if (targetFps.length === 0) notes.push("no targets: the baseline has no active finding at or above failOn, so this run only checks for new findings and coverage");

  // 3. Re-scan with the baseline's threshold.
  const after = await runScan(root, { ...(opts.scanOptions ?? {}), failOn }, { ...(opts.scanHooks ?? {}), ...(opts.now && !opts.scanHooks?.now ? { now: opts.now } : {}), log: opts.scanHooks?.log ?? log });
  const afterByFp = new Map<string, Finding>();
  for (const f of after.findings) if (!afterByFp.has(f.fingerprint) || !f.suppressed) afterByFp.set(f.fingerprint, f);

  const isDiscovered = discovery(root, policy);

  // Manifests that no lockfile this tool read pins, whatever the policy accepts.
  let unpinned: { path: string; reason: string }[] | null = null;
  /** A manifest that still declares dependencies where a lockfile is gone. Nothing says what it installs now. */
  const stillDeclares = (lockfile: string): { path: string; reason: string } | undefined => {
    if (unpinned === null) {
      const withheld: WithheldFile[] = [];
      const files = discoverFiles(root, policy, { withheld });
      const found = findUnlockedManifests({ files, withheld, unread: new Set(), pinned: pinnedByRequirements(after.packages) });
      unpinned = [...found.gaps, ...found.aside];
    }
    const dir = lockfile.slice(0, lockfile.lastIndexOf("/") + 1);
    return unpinned.find((m) => m.path.startsWith(dir) && sameFamily(lockfile, m.path));
  };

  const vanished = targetFps.flatMap((fp) => (baselineByFp.has(fp) && !afterByFp.has(fp) ? [baselineByFp.get(fp)!] : []));
  // The lines are compared with the commit the baseline was taken at, so that a change that is committed is seen
  // too, whatever ref the caller names. That one counts when the baseline does not say or the commit is gone.
  const scannedAt = baseline.inputs?.gitHead;
  const linesFrom = typeof scannedAt === "string" && isCommit(root, scannedAt) ? scannedAt : baseRefArg;
  const standing = standingLines(root, head === null ? null : linesFrom, vanished, true);
  const unproven: string[] = [];
  const targets: TargetRecord[] = [];
  let unchangedGaps = false;
  for (const fp of targetFps) {
    const before = baselineByFp.get(fp);
    if (!before) {
      hold.push(`target ${fp} is not in the baseline, so its removal cannot be judged`);
      targets.push({ fingerprint: fp, ruleId: "unknown", kind: "unknown", severity: "info", outcome: "unconfirmed" });
      continue;
    }
    const rec: TargetRecord = { fingerprint: fp, ruleId: before.ruleId, kind: before.kind, severity: before.severity, outcome: "fixed" };
    const p = findingPath(before);
    if (p !== undefined) rec.path = p;
    const now2 = afterByFp.get(fp);
    if (now2 && !now2.suppressed) {
      rec.outcome = "present";
      reject.push(`target still present: ${describeFinding(now2)}`);
    } else if (now2 && now2.suppressed) {
      rec.outcome = "suppressed";
      reject.push(`suppressed instead of fixed: ${describeFinding(before)} is now suppressed by ${now2.suppressed.by === "inline" ? "an inline bf-ignore comment" : "a policy ignore in " + POLICY_FILE}`);
    } else if (before.kind !== "policy" && p !== undefined && existsSync(join(root, p)) && !isDiscovered(p)) {
      rec.outcome = "hidden";
      reject.push(`hidden instead of fixed: ${p} still exists but is no longer scanned (policy exclude, .gitignore, size or binary limit)`);
    } else if (leftOut(before.kind, p, after.coverage) !== undefined && !settled(before.kind, p, after.coverage, { gone: false, before: leftOut(before.kind, p, baseline.coverage) }) && kindFullyCovered(before.kind, after.coverage)) {
      rec.outcome = "unconfirmed";
      hold.push(`unconfirmed: ${describeFinding(before)} is gone, but ${p} was not examined in full (${after.coverage.flatMap((c) => c.incompleteFiles ?? []).find((f) => f.path === p)!.reason})`);
    } else if (!kindFullyCovered(before.kind, after.coverage) && p !== undefined && existsSync(join(root, p)) && gapsElsewhere(before.kind, p, baseline.coverage, after.coverage)) {
      unchangedGaps = true;
    } else if (!kindFullyCovered(before.kind, after.coverage)) {
      rec.outcome = "unconfirmed";
      const cov = after.coverage.filter((c) => c.status !== "ran").map((c) => `${c.scanner} ${c.status}`).join(", ");
      hold.push(`unconfirmed: ${describeFinding(before)} is gone, but the scanner that finds it did not run fully (${cov || "missing"})`);
    } else if (before.kind === "dependency" && p !== undefined && !existsSync(join(root, p))) {
      const manifest = stillDeclares(p);
      if (manifest) {
        rec.outcome = "unconfirmed";
        hold.push(`unconfirmed: ${describeFinding(before)} is gone together with the lockfile, but ${manifest.path} ${manifest.reason}`);
      }
    }
    if (rec.outcome === "fixed") {
      const gone = judgeGone(before, after, standing.get(fp));
      if (gone.outcome === "unconfirmed" || gone.untouched) {
        rec.outcome = "unconfirmed";
        hold.push(`unconfirmed: ${describeFinding(before)} is not reported any more, but ${gone.why}`);
      } else {
        rec.outcome = gone.outcome;
        if (gone.outcome === "no-longer-reported") unproven.push(`${describeFinding(before)}: ${gone.why}`);
      }
    }
    if ((rec.outcome === "fixed" || rec.outcome === "no-longer-reported") && isMaliciousAdvisory(before)) notes.push(`${before.package?.name ?? before.ruleId} was a known malicious package. It is gone from the lockfile, but machines and CI jobs that installed it are still exposed: rebuild them and rotate the credentials the install could reach.`);
    targets.push(rec);
  }

  if (unproven.length > 0) {
    notes.push(`${unproven.length} of ${targets.length} ${targets.length === 1 ? "target is" : "targets are"} no longer reported, which is no proof of a repair: read the change`);
    notes.push(...unproven.slice(0, 20).map((t) => `${NO_LONGER_REPORTED}${t}`));
    if (unproven.length > 20) notes.push(`${NO_LONGER_REPORTED}${unproven.length - 20} more`);
  }
  if (head === null && vanished.some(hasLine)) notes.push("there is no commit to compare with, so only the file of each finding was looked at: a reported line that moved to another file is not seen");
  if (unchangedGaps) {
    const files = after.coverage.flatMap((c) => c.notRead ?? []);
    notes.push(`${files.length} ${files.length === 1 ? "file was" : "files were"} not checked, neither in the baseline nor now, and did not change: ${files.slice(0, 5).map((g) => `${g.path} (${g.reason})`).join(", ")}${files.length > 5 ? ` and ${files.length - 5} more` : ""}`);
  }

  // 4. No new active finding at or above failOn.
  const newFindings: { fingerprint: string; ruleId: string; severity: Severity; path?: string }[] = [];
  for (const f of after.findings) {
    if (f.suppressed || !severityAtLeast(f.severity, failOn) || baselineByFp.has(f.fingerprint)) continue;
    if (newFindings.some((n) => n.fingerprint === f.fingerprint)) continue;
    const p = findingPath(f);
    newFindings.push({ fingerprint: f.fingerprint, ruleId: f.ruleId, severity: f.severity, ...(p !== undefined ? { path: p } : {}) });
    reject.push(`new finding: ${describeFinding(f)}`);
  }

  // What stays under the threshold does not decide anything, but the reader must know the fix brought it.
  const minor = new Map<string, string>();
  for (const f of after.findings) if (!f.suppressed && !severityAtLeast(f.severity, failOn) && !baselineByFp.has(f.fingerprint)) minor.set(f.fingerprint, `${BELOW_THRESHOLD}${describeFinding(f)}`);
  notes.push(...[...minor.values()].slice(0, 20));
  if (minor.size > 20) notes.push(`${BELOW_THRESHOLD}${minor.size - 20} more`);

  // A finding the baseline already had can still get worse: the same advisory
  // may now hit more installed versions of the package than before.
  for (const c of compareScans(baseline, after).versionChanges) {
    const f = afterByFp.get(c.fingerprint)!;
    if (c.introduced.length === 0 || f.suppressed) continue;
    const pkg = f.package!;
    if (c.introduced.length > c.resolved.length && severityAtLeast(f.severity, failOn)) reject.push(`new vulnerable version: ${describeFinding(f)} now also covers ${pkg.name} ${c.introduced.join(", ")}`);
    else notes.push(`${f.ruleId} still applies to ${pkg.name}, now installed at ${c.introduced.join(", ")}${c.resolved.length > 0 ? ` instead of ${c.resolved.join(", ")}` : ""}`);
  }

  // 5. Coverage must not get worse.
  for (const c of baseline.coverage) {
    const a = after.coverage.find((x) => x.scanner === c.scanner);
    if (!a) {
      hold.push(`coverage: scanner ${c.scanner} ran in the baseline but is missing from the re-scan`);
    } else if (a.status === "skipped" && a.detail === "disabled by policy" && c.status !== "skipped") {
      reject.push(`scanner ${c.scanner} was disabled in ${POLICY_FILE} instead of fixing its findings`);
    } else if (coverageRank(a.status) < coverageRank(c.status)) {
      hold.push(`coverage got worse: ${c.scanner} was ${c.status}, now ${a.status}${a.detail ? ` (${a.detail})` : ""}`);
    }
  }

  // 6. Anti-gaming: protected files deleted, policy commands swapped.
  const protect = [...DEFAULT_PROTECTED_GLOBS, ...protectGlobsFromPolicyText(policyRaw), ...protectGlobsFromPolicyText(refPolicyRaw)];
  const protectedDeleted: string[] = [];
  if (head === null) {
    notes.push("not a git repository (or git is not installed): the deleted-test and policy-change checks were skipped");
  } else {
    const deleted = git(root, ["diff", "--name-only", "--diff-filter=D", "--no-renames", baseRefArg, "--"]);
    if (deleted === null) notes.push(`git diff against ${baseRefArg} failed: the deleted-test check was skipped`);
    else {
      for (const p of deleted.split("\n").map((s) => s.trim()).filter(Boolean)) {
        if (matchesProtected(p, protect)) protectedDeleted.push(p);
      }
    }
    for (const p of protectedDeleted) reject.push(`protected test file deleted: ${p}`);
    // Coverage cuts (new scanner disables or excludes) count whether the policy
    // file is modified, new or untracked.
    for (const why of weakenedCoverage(refPolicyRaw, policy)) {
      reject.push(`${why} in ${POLICY_FILE} compared with ${baseRefArg}; a person must commit policy changes before a fix is verified`);
    }
    const changed = git(root, ["diff", "--name-only", baseRefArg, "--", POLICY_FILE]);
    if (changed !== null && changed.trim() !== "") {
      notes.push(`${POLICY_FILE} changed since ${baseRefArg}`);
      const refCmds = verifyCommandsFromPolicyText(refPolicyRaw);
      if (refCmds !== null && JSON.stringify(refCmds) !== JSON.stringify(policy.verify.commands)) {
        reject.push(`verify.commands in ${POLICY_FILE} differ from ${baseRefArg}; a person must commit policy changes before a fix is verified`);
      }
    }
  }

  // 7. Behaviour: the policy's verify commands, only once the security checks pass.
  const commands: CommandRecord[] = [];
  const cmdList = policy.verify.commands;
  if (opts.runCommands) {
    if (cmdList.length === 0) notes.push(`runCommands was requested but ${POLICY_FILE} lists no verify.commands, so behaviour was not checked`);
    else if (reject.length > 0 || hold.length > 0) notes.push("verify commands were not run because the security checks did not pass");
    else {
      const timeout = opts.commandTimeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;
      const setupError = opts.beforeCommands ? await opts.beforeCommands() : null;
      if (setupError !== null) reject.push(`verify commands were not run: ${setupError}`);
      for (const cmd of setupError === null ? cmdList : []) {
        log(`verify: running ${cmd}`);
        const rec = await runPolicyCommand(cmd, root, timeout);
        commands.push(rec);
        if (rec.timedOut) {
          hold.push(`verify command timed out after ${timeout} ms: ${cmd}`);
          break;
        }
        if (rec.exitCode !== 0) {
          reject.push(`verify command failed (exit ${rec.exitCode ?? rec.signal ?? "unknown"}): ${cmd}`);
          break;
        }
      }
    }
  } else if (cmdList.length > 0) {
    notes.push("verify.commands were not run (runCommands not set), so behaviour was not checked");
  }

  const verdict = reject.length > 0 ? "rejected" : hold.length > 0 ? "hold" : "verified";
  const reasons = [...reject, ...hold];
  const { doc, path } = writeEvidence(
    opts.evidenceRoot !== undefined ? resolve(opts.evidenceRoot) : root,
    {
      schema: "blackfortress.evidence.v1",
      createdAt: now().toISOString(),
      tool: { name: "blackfortress", version: VERSION },
      root,
      git: { head, baseRef: baseRefArg },
      failOn,
      baseline: { path: displayPath(root, baselinePath), resultSha256: baseline.resultSha256, inputSha256: baseline.inputs?.inputSha256 ?? "", integrityOk, pinned: opts.baselineSha256 ?? null },
      after: { resultSha256: after.resultSha256, inputSha256: after.inputs.inputSha256, verdict: after.verdict, coverage: after.coverage },
      targets,
      newFindings,
      protectedDeleted,
      commands,
      verdict,
      reasons,
      notes,
    },
    after,
  );
  return { verdict, reasons, notes, evidencePath: path, evidenceSha256: doc.sha256, targets, commands, after };
}
