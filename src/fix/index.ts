// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// `bf fix`: autonomous dependency remediation for npm and pnpm. Every fix is
// built in a temporary git work tree from a committed base, checked file by
// file, verified against a pinned baseline scan and committed to a new local
// branch. The caller's checkout and index are never touched, and nothing
// leaves the machine unless pullRequest is set.

import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, sep } from "node:path";
import { which } from "../external/which.js";
import { HarnessInputError } from "../harness/errors.js";
import { planFixes } from "../harness/plan.js";
import { sealDocument } from "../harness/util.js";
import { BELOW_THRESHOLD, verifyFix } from "../harness/verify.js";
import { canonicalJson, sha256 } from "../hash.js";
import type { ScanOptions, ScanResult } from "../model.js";
import { catalogText } from "../report/util.js";
import { isInside, writeFileNoFollow } from "../safefs.js";
import { runScan } from "../scan.js";
import { VERSION } from "../version.js";
import { applyTarget, type Aim } from "./apply.js";
import { commitMessage, pullRequestBody, pullRequestTitle } from "./body.js";
import { FixAbortedError, pickEnv, scrub } from "./exec.js";
import { changedPaths, Git, GitError, type GitContext } from "./git.js";
import { GithubError, Publisher } from "./github.js";
import { fixLockfile, leftOutMembers, memberOf, nextAim, nothingToUpdate, sortMembers, withMoves, type LockfileGroup } from "./group.js";
import { EditError } from "./jsonedit.js";
import { ManifestError, planDeclarations, planExistingOverrides, type ProjectFiles } from "./manifests.js";
import { findTool, pinnedVersion, type PmContext } from "./pm.js";
import { checkTree, commitTree, findEarlier, FIXES_DIR, inPrefix, installAll, installedMalware, installedVersions, managerOf, NO_COMMANDS, openProject, refused, remainingVersions, staleLocks, stopped, takeBranch, takeEarlier, unreachable, versionProblems, type AddTree, type Project, type Run, type Tree } from "./project.js";
import { advisoryRefs, branchName, compareGroups, lockBranch, lockDirOf, selectGroups, type Group } from "./select.js";
import { cleared, FIX_SCHEMA, type FixGroupResult, type FixOptions, type FixReport, type ManifestEdit } from "./types.js";

export { cleared, FIX_SCHEMA, BRANCH_PREFIX } from "./types.js";
export type * from "./types.js";
export { largeJumps, newVersions } from "./body.js";
export { PublishError } from "./github.js";
export { SelectionError } from "./select.js";
export { FixAbortedError } from "./exec.js";

export async function runFix(opts: FixOptions): Promise<FixReport> {
  const env = opts.env ?? process.env;
  const now = opts.now ?? (() => new Date());
  const log = opts.log ?? (() => {});
  const startedAt = now().toISOString();
  let root: string;
  try {
    root = realpathSync(opts.root);
    if (!statSync(root).isDirectory()) throw new Error("not a directory");
  } catch {
    throw new HarnessInputError(`path does not exist or is not a directory: ${opts.root}`);
  }
  if (opts.max !== undefined && (!Number.isInteger(opts.max) || opts.max < 1)) throw new HarnessInputError("max must be a positive integer");

  // Mode 0700: nobody else can plant a package.json or pnpm-workspace.yaml next to the work trees.
  const scratch = realpathSync(mkdtempSync(join(tmpdir(), "bf-fix-")));
  const trees: string[] = [];
  let git: Git | undefined;
  try {
    const emptyDir = join(scratch, "no-hooks");
    const neutral = join(scratch, "cwd");
    mkdirSync(emptyDir);
    mkdirSync(neutral);
    mkdirSync(join(scratch, "npm-logs"));

    const early = which("git", pickEnv(env, [], [root]));
    if (!early) throw new HarnessInputError("git is not installed");
    const ctx = (untrusted: string[]): GitContext => ({ git: early, env, emptyDir, untrusted, ...(opts.signal ? { signal: opts.signal } : {}) });
    let top: string;
    let common: string;
    try {
      const probe = await Git.open(ctx([root]), root);
      if ((await probe.out(["rev-parse", "--is-inside-work-tree"])).trim() !== "true") throw new GitError("not a work tree");
      top = realpathSync((await probe.out(["rev-parse", "--show-toplevel"])).replace(/\n$/, ""));
      common = realpathSync((await probe.out(["rev-parse", "--path-format=absolute", "--git-common-dir"])).replace(/\n$/, ""));
    } catch (e) {
      if (e instanceof FixAbortedError) throw e;
      throw new HarnessInputError(`${opts.root} is not inside a git work tree that git can read; bf fix needs one to work on a branch (${(e as Error).message})`);
    }
    if (!isInside(top, root)) throw new HarnessInputError(`git reports a work tree (${top}) that does not contain ${root}`);
    if (opts.allowedRoots && ![top, common].every((d) => opts.allowedRoots!.some((r) => isInside(r, d)))) throw new HarnessInputError("the git repository that holds this path is not inside the allowed roots");
    if (isInside(top, early)) throw new HarnessInputError("the git executable on PATH is inside the repository");
    git = (await Git.open(ctx([top]), top)) as Git;
    const main = git;

    const baseRef = opts.base ?? "HEAD";
    if (!/^[A-Za-z0-9._/@^~{}-]+$/.test(baseRef) || baseRef.startsWith("-")) throw new HarnessInputError("base contains characters git refs do not use");
    const rev = await main.try(["rev-parse", "--verify", "--quiet", "--end-of-options", `${baseRef}^{commit}`]);
    const base = rev.stdout.trim();
    if (rev.code !== 0 || !/^[0-9a-f]{40,64}$/.test(base)) throw new HarnessInputError(`${baseRef} does not name a commit`);

    const notes: string[] = [];
    const uncommittedChanges = (await changedPaths(main)).some((p) => p !== ".blackfortress" && !p.includes(".blackfortress/"));
    if (uncommittedChanges) notes.push(`The checkout has uncommitted changes. They are not included: every fix starts from commit ${base.slice(0, 12)}.`);

    const publisher = opts.pullRequest && !opts.dryRun ? await Publisher.prepare(main, opts.pullRequest, base, neutral) : null;

    const addTree = async (commit: string, name: string): Promise<Tree> => {
      const dir = join(scratch, name);
      trees.push(dir);
      await main.out(["worktree", "add", "--no-checkout", "--detach", "--quiet", dir, commit]);
      // includeIf can give the new work tree filters that the checkout does not have, so its own configuration is read before any file is written.
      const own = await Git.open(ctx([top]), dir);
      await own.out(["reset", "--hard", "--quiet"], { timeoutMs: 10 * 60_000 });
      return { dir, git: own };
    };

    // The baseline is a scan of the committed base, so before and after compare like with like.
    const prefix = relative(top, root).split(sep).join("/");
    const { dir: baseTree } = await addTree(base, "base");
    const baseRoot = join(baseTree, prefix);
    if (!existsSync(baseRoot)) throw new HarnessInputError(`${prefix} does not exist in commit ${base.slice(0, 12)}`);
    const scanOptions: Partial<ScanOptions> = { ...(opts.scanOptions ?? {}), ...(opts.failOn ? { failOn: opts.failOn } : {}) };
    log("fix: baseline scan");
    const baseline = await runScan(baseRoot, scanOptions, { ...(opts.scanHooks ?? {}), log });
    const dependency = baseline.coverage.find((c) => c.scanner === "sca");
    const dependencyCoverage = dependency?.status ?? "missing";
    if (dependencyCoverage !== "ran" && dependencyCoverage !== "skipped") notes.push(`Dependency scanning was incomplete (${dependencyCoverage}${dependency?.detail ? ": " + dependency.detail : ""}), so there can be vulnerable packages this run does not know about.`);

    const listed = baseline.inputs.prioritization?.exploited;
    if (listed?.status === "unavailable" || listed?.status === "stale") notes.push(`${catalogText(listed)} That list is part of the order fixes are tried in, and so of what --max leaves out.`);

    let baselineRel: string | null = null;
    let baselinePath = join(scratch, "baseline.json");
    const baselineText = JSON.stringify(baseline, null, 2) + "\n";
    writeFileNoFollow(baselinePath, baselineText);

    const byPackage = selectGroups(baseline, opts);
    // In lockfile mode the same package in two lockfiles is two groups.
    const lockfiles = opts.group === "lockfile" ? [...new Set(byPackage.flatMap((g) => g.moves.map((m) => m.manifest)))].sort() : [];
    const perLockfile: LockfileGroup[] = lockfiles.map((manifest) => ({ manifest, groups: selectGroups(baseline, opts, manifest), leftOut: [] })).filter((l) => l.groups.length > 0);
    const groups = opts.group === "lockfile" ? perLockfile.flatMap((l) => l.groups).sort(compareGroups) : byPackage;
    const attempt = groups.filter((g) => g.skip === undefined);
    const chosen = new Set(opts.max !== undefined ? attempt.slice(0, opts.max) : attempt);
    const notAttempted = attempt.filter((g) => !chosen.has(g)).map((g) => (opts.group === "lockfile" ? `${g.package} (${g.targets[0]!.manifest})` : g.package));
    if (groups.length === 0) notes.push(opts.packages || opts.fingerprints ? "No active dependency finding matches the selection." : "No active dependency finding at or above the threshold.");

    if (!opts.dryRun && chosen.size > 0) {
      baselineRel = join(FIXES_DIR, `baseline-${baseline.resultSha256.slice(0, 12)}.json`);
      baselinePath = join(root, baselineRel);
      writeFileNoFollow(baselinePath, baselineText, { root });
    }

    const runState: Run = {
      opts, root, prefix, git: main, base, baseline, baselinePath, scratch, tools: {}, publisher, env, now, log,
      pm: { env, untrusted: [top, scratch], git: early, scratch, offline: opts.scanOptions?.offline === true, log, ...(opts.signal ? { signal: opts.signal } : {}) },
    };
    const wanted = [...chosen].flatMap((g) => g.targets);
    for (const m of new Set(wanted.map((t) => t.manager))) {
      const pins = new Set(wanted.filter((t) => t.manager === m).map((t) => pinnedVersion(join(baseRoot, lockDirOf(t)), baseTree, m)));
      runState.tools[m] = await findTool(m, runState.pm, neutral, pins.size === 1 ? [...pins][0] : undefined);
    }

    const results: FixGroupResult[] = [];
    let n = 0;
    const newTree = (commit: string): Promise<Tree> => addTree(commit, `fix-${++n}`);
    for (const l of perLockfile) {
      // What --max leaves out is in notAttempted and not a member.
      const stays = (g: Group): boolean => g.skip !== undefined || chosen.has(g);
      const mine: LockfileGroup = { ...l, groups: l.groups.filter(stays), leftOut: l.groups.filter((g) => !stays(g)) };
      if (mine.groups.length === 0) continue;
      log(`fix: ${l.manifest}`);
      const result = { ...emptyResult({ package: l.manifest, ecosystem: mine.groups[0]!.ecosystem, severity: mine.groups[0]!.severity, findings: mine.groups.flatMap((g) => g.findings), moves: mine.groups.flatMap((g) => g.moves), targets: [] }, baseline, root), group: "lockfile" as const, ...leftOutMembers(mine) };
      results.push(opts.dryRun ? planLockfile(runState, mine, result, baseTree) : await fixLockfile(runState, mine, result, newTree, main.withoutSignal()));
    }
    for (const g of opts.group === "lockfile" ? [] : groups) {
      const result = emptyResult(g, baseline, root);
      if (g.skip !== undefined) results.push({ ...result, status: "skipped", reasons: [g.skip], ...(g.code ? { reasonCode: g.code } : {}) });
      else if (chosen.has(g)) {
        log(`fix: ${g.package}`);
        results.push(opts.dryRun ? planGroup(runState, g, result, baseTree) : await fixGroup(runState, g, result, newTree, main.withoutSignal()));
      }
    }

    const allFixed = results.every((r) => cleared(r) && r.pullRequest?.error === undefined && (r.members ?? []).every(cleared));
    const covered = dependencyCoverage === "ran" || dependencyCoverage === "skipped";
    const exitCode = opts.dryRun || (allFixed && notAttempted.length === 0 && covered) ? 0 : 1;
    const reportRel = opts.dryRun || results.length === 0 ? null : join(FIXES_DIR, `${startedAt.replace(/[-:]|\.\d+/g, "")}-${base.slice(0, 8)}.json`);
    const report = sealDocument<FixReport>({
      schema: FIX_SCHEMA,
      tool: { name: "blackfortress", version: VERSION },
      startedAt,
      finishedAt: now().toISOString(),
      root,
      dryRun: opts.dryRun === true,
      base: { ref: baseRef, commit: base },
      baseline: { resultSha256: baseline.resultSha256, verdict: baseline.verdict, failOn: baseline.failOn, path: baselineRel, dependencyCoverage },
      uncommittedChanges,
      groups: results,
      notAttempted,
      notes,
      exitCode,
      reportPath: reportRel,
      sha256: "",
    });
    if (reportRel !== null) writeFileNoFollow(join(root, reportRel), canonicalJson(report) + "\n", { root });
    return report;
  } finally {
    const cleaner = git?.withoutSignal();
    for (const t of trees) if (cleaner) await cleaner.try(["worktree", "remove", "--force", t]).catch(() => undefined);
    rmSync(scratch, { recursive: true, force: true });
    if (cleaner && trees.some((t) => existsSync(t))) log(`fix: could not remove ${scratch}`);
  }
}

function emptyResult(g: Group, baseline: ScanResult, root: string): FixGroupResult {
  const plans = planFixes({ ...baseline, findings: g.findings }, root);
  return {
    package: g.package,
    ecosystem: g.ecosystem,
    status: "rejected",
    reasons: [],
    notes: [],
    severity: g.severity,
    manifests: [...new Set(g.moves.map((m) => m.manifest))],
    planIds: plans.map((p) => p.id),
    advisories: advisoryRefs(g.findings),
    moves: g.moves,
    edits: [],
    filesChanged: [],
    testsRun: false,
  };
}

function planGroup(run: Run, g: Group, result: FixGroupResult, baseTree: string): FixGroupResult {
  const edits: ManifestEdit[] = [];
  const locks = new Set(g.targets.map((t) => inPrefix(run.prefix, t.manifest)));
  let files: ProjectFiles | undefined;
  for (const t of g.targets) {
    const p = openProject(run, baseTree, t, result.notes);
    if (typeof p === "string") return { ...result, status: "skipped", reasons: [p] };
    files = p.files;
    try {
      const declared = planDeclarations(p.files, p.before, g.package, (locked) => (locked === undefined ? undefined : t.versions.get(locked)));
      const existing = planExistingOverrides(p.files, t.manager, g.package, t.versions);
      const problems = [...declared.problems, ...existing.problems];
      if (problems.length > 0) return { ...result, status: "skipped", reasons: problems };
      edits.push(...declared.edits, ...existing.edits);
    } catch (e) {
      if (e instanceof EditError || e instanceof ManifestError) return { ...result, status: "skipped", reasons: [`${p.lockPath}: ${e.message}`] };
      throw e;
    }
  }
  const stale = files ? staleLocks(files, edits, locks) : [];
  if (stale.length > 0) return { ...result, status: "skipped", reasons: stale };
  const notes = [...result.notes, "Copies that no listed edit reaches move with a lockfile refresh or, when the packages that depend on them forbid that, a version-scoped override."];
  return { ...result, status: "planned", edits, notes, filesChanged: [...new Set([...edits.map((e) => e.file), ...g.targets.map((t) => inPrefix(run.prefix, t.manifest))])].sort(), branch: branchName(g, run.prefix) };
}

/** The dry run of a lockfile group: the plan of each package, side by side. */
function planLockfile(run: Run, l: LockfileGroup, result: FixGroupResult, baseTree: string): FixGroupResult {
  const plans = l.groups.map((g) => ({ g, plan: g.skip !== undefined ? { ...result, status: "skipped" as const, reasons: [g.skip], edits: [], filesChanged: [] } : planGroup(run, g, { ...result, notes: [] }, baseTree) }));
  const planned = plans.filter((p) => p.plan.status === "planned");
  const members = sortMembers(plans.map(({ g, plan }) => memberOf(g, plan.status, plan.reasons, g.code ? { reasonCode: g.code } : {})), l.groups);
  if (planned.length === 0) return { ...result, status: "skipped", reasons: [nothingToUpdate(l)], members };
  return {
    ...result,
    status: "planned",
    notes: [...new Set(planned.flatMap((p) => p.plan.notes))],
    edits: planned.flatMap((p) => p.plan.edits),
    filesChanged: [...new Set(planned.flatMap((p) => p.plan.filesChanged))].sort(),
    branch: lockBranch(inPrefix(run.prefix, l.manifest), l.groups, run.opts, run.base).name,
    members,
  };
}

/**
 * Fixes one group with the smallest fixed version. When that release only
 * fails because it pulls in other vulnerable packages, the newest release on
 * the same line gets one try: old releases often pin old dependencies.
 */
async function fixGroup(run: Run, g: Group, result: FixGroupResult, addTree: AddTree, cleaner: Git): Promise<FixGroupResult> {
  if (run.publisher) {
    try {
      const stop = await run.publisher.turnedDown(branchName(g, run.prefix), run.base);
      if (stop !== null) return stopped(result, stop);
    } catch (e) {
      if (e instanceof GithubError) return unreachable(result, scrub(e.message, run.env));
      throw e;
    }
  }
  const first = await attemptGroup(run, g, structuredClone(result), addTree, cleaner, "smallest");
  const aim = first.status === "rejected" ? nextAim(g.package, first) : null;
  if (aim === null) return first;
  run.log(aim === "installed" ? `fix: ${g.package}: the smallest fixed version moves an unaffected copy down, trying the version already installed` : `fix: ${g.package}: the smallest fixed version brings other vulnerable packages, trying the newest on its release line`);
  const second = await attemptGroup(run, g, structuredClone(result), addTree, cleaner, aim);
  if (!cleared(second) && second.status !== "proposed-unverified") {
    if (aim === "newest") first.notes.push(`The newest release on the same line was tried as well and did not pass: ${second.reasons.join("; ")}`);
    return first;
  }
  second.notes.push(aim === "installed" ? "The smallest fixed version would have moved an unaffected copy down, so the higher version already in the lockfile was used." : `The smallest fixed version brings other vulnerable packages (${first.reasons.length} new findings), so the newest release on the same line was used.`);
  return second;
}

async function attemptGroup(run: Run, g: Group, result: FixGroupResult, addTree: AddTree, cleaner: Git, aim: Aim): Promise<FixGroupResult> {
  const branch = branchName(g, run.prefix);
  const done = (status: FixGroupResult["status"], ...reasons: string[]): FixGroupResult => ({ ...result, status, reasons: reasons.map((r) => scrub(r, run.env)) });
  let tree: string | undefined;
  try {
    const earlier = await findEarlier(run, branch);
    if (earlier !== null && "code" in earlier) return refused(result, earlier);
    const added = await addTree(run.base);
    tree = added.dir;
    const git = added.git;
    const projects: Project[] = [];
    for (const t of g.targets) {
      const p = openProject(run, tree, t, result.notes);
      if (typeof p === "string") return done("skipped", p);
      projects.push(p);
    }

    const treeRoot = join(tree, run.prefix);
    const pms = new Map(projects.map((p) => [p, managerOf(run, p, added.dir)]));
    const known = new Set(run.baseline.findings.map((f) => f.fingerprint));
    for (const p of projects) {
      const r = await applyTarget({ units: [{ pkg: g.package, target: p.target }], manager: p.target.manager, lockPath: p.lockPath, files: p.files, tool: p.tool, pm: pms.get(p)!, allowMajor: run.opts.allowMajor === true, aim, remaining: () => remainingVersions(run, treeRoot, [{ pkg: g.package, target: p.target }], known) });
      result.edits.push(...r.edits);
      if (!r.ok) return done(r.outcome, r.reason);
      result.notes.push(...r.notes);
    }
    const stale = staleLocks(projects[0]!.files, result.edits, new Set(projects.map((p) => p.lockPath)));
    if (stale.length > 0) return done("skipped", ...stale);
    // An edit made for a later lockfile can touch a manifest an earlier one covers.
    if (projects.length > 1) {
      for (const p of projects) {
        const err = await pms.get(p)!.checkFrozen();
        if (err) return done("rejected", `${p.lockPath}: ${err}`);
      }
    }

    // Exactly the expected files, and in them exactly the expected changes.
    const expected = new Set([...projects.map((p) => p.lockPath), ...result.edits.map((e) => e.file)]);
    const stray = (await changedPaths(git)).filter((p) => !expected.has(p));
    if (stray.length > 0) return done("rejected", `the update changed files it should not touch: ${stray.slice(0, 10).join(", ")}`);
    await git.out(["add", "--", ...[...expected].map((p) => `:(top,literal)${p}`)]);
    let treeId = (await git.out(["write-tree"])).trim();
    const old = await takeEarlier(run, git, projects[0]!, treeRoot, treeId, earlier, result.edits);
    if (old) treeId = old.treeId;
    const report = await checkTree(git, run.base, treeId, projects.map((p) => ({ project: p, pkg: g.package, target: p.target })), run.opts.allowMajor === true);
    result.filesChanged = report.filesChanged;
    result.lockfileAdded = report.added;
    result.lockfileRemoved = report.removed;
    result.notes.push(...report.notes);
    if (report.problems.length > 0) return done("rejected", ...report.problems.map((p) => p.text));
    if (result.filesChanged.length === 0) return done("rejected", "the update changed nothing");

    // Verification against the pinned baseline.
    const digest = (): string => sha256(result.filesChanged.map((f) => sha256(projects[0]!.files.read(f) ?? "")).join("\n"));
    const sealed = digest();
    const malware = installedMalware(run.baseline);
    const v = await verifyFix({
      root: treeRoot,
      evidenceRoot: run.root,
      baseline: run.baselinePath,
      baselineSha256: run.baseline.resultSha256,
      targets: g.targets.flatMap((t) => t.fingerprints),
      baseRef: run.base,
      failOn: run.baseline.failOn,
      runCommands: run.opts.runCommands === true && malware === null,
      beforeCommands: () => installAll(projects, pms),
      now: run.now,
      log: run.log,
      ...(run.opts.scanOptions ? { scanOptions: run.opts.scanOptions } : {}),
      ...(run.opts.scanHooks ? { scanHooks: run.opts.scanHooks } : {}),
    });
    result.testsRun = v.commands.length > 0 && v.commands.every((c) => c.exitCode === 0 && !c.timedOut) && v.verdict === "verified";
    result.verification = { verdict: v.verdict, reasons: v.reasons, notes: v.notes, evidencePath: relative(run.root, v.evidencePath).split(sep).join("/"), evidenceSha256: v.evidenceSha256 };
    result.notes.push(...v.notes.filter((n) => n.startsWith(BELOW_THRESHOLD)));
    if (run.opts.runCommands && malware !== null) result.notes.push(NO_COMMANDS(malware));
    if (!result.testsRun) result.notes.push(run.opts.runCommands ? "No verify command passed in this run, so behaviour was not checked." : "Tests were not run, so behaviour was not checked (pass --run-commands to run the policy's verify.commands).");
    result.versionsAfter = Object.fromEntries(g.targets.map((t) => [t.manifest, installedVersions(v.after, g.package, t.manifest)]));
    result.moves = projects.reduce((r, p) => {
      const now = openProject(run, added.dir, p.target, []);
      return typeof now === "string" ? r : withMoves(r, p.before, (manifest) => (manifest === p.target.manifest ? now.before : undefined));
    }, { package: g.package, moves: result.moves }).moves;
    const versions = g.targets.flatMap((t) => versionProblems(g.package, t, v.after, run.baseline));

    const made = await commitTree(run, git, { branch, treeId, message: commitMessage(result), earlier }, result);
    if (v.verdict === "rejected" || versions.length > 0) return done("rejected", ...versions, ...v.reasons);
    if (digest() !== sealed) return done("rejected", "the verify commands changed the files being verified");

    const taken = await takeBranch(run, { branch, commit: made.commit, same: made.same, earlier, replaced: old !== null }, result);
    if (taken !== null) return { ...done(taken.status, taken.reason), reasonCode: taken.code };
    if (v.verdict !== "verified") return done("proposed-unverified", ...v.reasons);
    const ok = done(v.targets.every((t) => t.outcome === "fixed") ? "fixed" : "no-longer-reported");
    if (run.publisher) {
      try {
        // Building took a while. Someone may have closed or merged the pull request since.
        const stop = await run.publisher.turnedDown(branch, run.base);
        ok.pullRequest = stop?.pull ?? (await run.publisher.publish(branch, made.commit, pullRequestTitle(ok), pullRequestBody(ok, run.base))).pull;
        if (stop !== null) ok.reasonCode = stop.code;
      } catch (e) {
        if (e instanceof FixAbortedError) throw e;
        ok.pullRequest = { error: scrub((e as Error).message, run.env) };
      }
    }
    return ok;
  } catch (e) {
    if (e instanceof FixAbortedError) throw e;
    if (e instanceof GithubError) return unreachable(result, scrub(e.message, run.env));
    if (e instanceof GitError || e instanceof ManifestError || e instanceof EditError) return done("rejected", e.message);
    throw e;
  } finally {
    if (tree !== undefined) await cleaner.try(["worktree", "remove", "--force", tree]).catch(() => undefined);
  }
}
