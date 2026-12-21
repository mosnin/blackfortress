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
import { basename, join, relative, sep } from "node:path";
import { which } from "../external/which.js";
import { HarnessInputError } from "../harness/errors.js";
import { planFixes } from "../harness/plan.js";
import { sealDocument } from "../harness/util.js";
import { BELOW_THRESHOLD, verifyFix } from "../harness/verify.js";
import { canonicalJson, sha256 } from "../hash.js";
import { affectedVersions, SEVERITY_ORDER, type ScanOptions, type ScanResult } from "../model.js";
import { isInside, writeFileNoFollow } from "../safefs.js";
import { compareSemver, sameLine } from "../sca/version.js";
import { runScan } from "../scan.js";
import { VERSION } from "../version.js";
import { applyTarget, type Aim } from "./apply.js";
import { commitMessage, pullRequestBody, pullRequestTitle } from "./body.js";
import { FixAbortedError, pickEnv, scrub } from "./exec.js";
import { changedPaths, Git, GitError, type GitContext } from "./git.js";
import { Publisher } from "./github.js";
import { EditError } from "./jsonedit.js";
import { describeBroken, edgeMoves, lockDelta, newlyBroken, platformChanges, readLock, sourceProblems, type LockModel } from "./lock.js";
import { ManifestError, packageJsonProblems, planDeclarations, npmOverrides, planExistingOverrides, ProjectFiles, WORKSPACE_YAML, workspaceYamlProblems } from "./manifests.js";
import { findTool, PackageManager, pinnedVersion, projectObstacle, TOOL_ENV, unsafePaths, visibleEnv, type PmContext, type Tool } from "./pm.js";
import { branchName, lockDirOf, selectGroups, type Group, type Target } from "./select.js";
import { FIX_SCHEMA, type FixGroupResult, type FixOptions, type FixReport, type ManifestEdit, type NodeManager } from "./types.js";

export { FIX_SCHEMA, BRANCH_PREFIX } from "./types.js";
export type * from "./types.js";
export { newVersions } from "./body.js";
export { PublishError } from "./github.js";
export { SelectionError } from "./select.js";
export { FixAbortedError } from "./exec.js";

const FIXES_DIR = join(".blackfortress", "fixes");
const MOVED_DOWN = (pkg: string): string => ` moved ${pkg} down from `;

interface Tree {
  dir: string;
  git: Git;
}
type AddTree = (commit: string) => Promise<Tree>;

interface Run {
  opts: FixOptions;
  /** The scan root as the caller gave it (real path). */
  root: string;
  /** Scan root relative to the git work tree, "" for the top. POSIX separators. */
  prefix: string;
  git: Git;
  base: string;
  baseline: ScanResult;
  baselinePath: string;
  scratch: string;
  tools: Partial<Record<NodeManager, Tool | string>>;
  pm: PmContext;
  publisher: Publisher | null;
  env: NodeJS.ProcessEnv;
  now: () => Date;
  log: (m: string) => void;
}

function inPrefix(prefix: string, p: string): string {
  return prefix === "" ? p : `${prefix}/${p}`;
}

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

    let baselineRel: string | null = null;
    let baselinePath = join(scratch, "baseline.json");
    const baselineText = JSON.stringify(baseline, null, 2) + "\n";
    writeFileNoFollow(baselinePath, baselineText);

    const groups = selectGroups(baseline, opts);
    const attempt = groups.filter((g) => g.skip === undefined);
    const chosen = new Set(opts.max !== undefined ? attempt.slice(0, opts.max) : attempt);
    const notAttempted = attempt.filter((g) => !chosen.has(g)).map((g) => g.package);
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
    for (const g of groups) {
      const result = emptyResult(g, baseline, root);
      if (g.skip !== undefined) results.push({ ...result, status: "skipped", reasons: [g.skip] });
      else if (chosen.has(g)) {
        log(`fix: ${g.package}`);
        results.push(opts.dryRun ? planGroup(runState, g, result, baseTree) : await fixGroup(runState, g, result, (commit) => addTree(commit, `fix-${++n}`), main.withoutSignal()));
      }
    }

    const allFixed = results.every((r) => r.status === "fixed" && r.pullRequest?.error === undefined);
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
    advisories: g.findings
      .map((f) => ({ id: f.ruleId, severity: f.severity, title: f.title, fingerprint: f.fingerprint }))
      .sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || a.id.localeCompare(b.id)),
    moves: g.moves,
    edits: [],
    filesChanged: [],
    testsRun: false,
  };
}

interface Project {
  target: Target;
  files: ProjectFiles;
  lockPath: string;
  tool: Tool;
  before: LockModel;
}

/** Opens the project a target lives in, or says why it cannot be handled. */
function openProject(run: Run, tree: string, target: Target, notes: string[]): Project | string {
  const files = new ProjectFiles(tree, inPrefix(run.prefix, lockDirOf(target)).replace(/\/\.$/, "") || ".");
  const lockPath = files.path(basename(target.manifest));
  const tool = run.tools[target.manager]!;
  if (typeof tool === "string") return tool;
  try {
    const text = files.read(lockPath);
    if (text === null) return `${lockPath} is not in the base commit`;
    const before = readLock(target.manager, basename(lockPath), text);
    for (const dir of before.importers.keys()) {
      if (dir.split("/").includes("..")) return `${lockPath}: it covers a manifest outside its own directory (${dir})`;
    }
    // The package manager reads and writes next to the manifests; nothing there may lead outside.
    const unsafe = unsafePaths(files, [files.dir, ...[...before.importers.keys()].map((d) => files.path(d))]);
    if (unsafe !== null) return `${lockPath}: ${unsafe}`;
    const o = projectObstacle(files, before, tool, visibleEnv(run.pm));
    notes.push(...o.notes);
    if (o.reason !== undefined) return `${lockPath}: ${o.reason}`;
    if (target.manager === "npm") {
      const beside = new Set(files.list(files.dir).map((e) => e.name));
      if (beside.has("package-lock.json") && beside.has("npm-shrinkwrap.json")) return `${lockPath}: package-lock.json and npm-shrinkwrap.json are side by side, and npm reads only the second`;
      if (beside.has("yarn.lock")) return `${lockPath}: there is a yarn.lock beside it, which npm would rewrite`;
    }
    if (target.manager === "pnpm" && files.read(files.path(WORKSPACE_YAML)) === null) {
      for (let d = files.dir; d !== "." && d !== ""; ) {
        d = d.includes("/") ? d.slice(0, d.lastIndexOf("/")) : ".";
        if (files.read(d === "." ? WORKSPACE_YAML : `${d}/${WORKSPACE_YAML}`) !== null) return `${lockPath}: per-package lockfiles inside a pnpm workspace are not supported`;
      }
    }
    return { target, files, lockPath, tool, before };
  } catch (e) {
    return `${lockPath}: ${(e as Error).message}`;
  }
}

const OTHER_LOCKS = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"];

/**
 * A lockfile that covers an edited manifest and is not updated with it would
 * no longer match, and a frozen install from it would fail.
 */
function staleLocks(files: ProjectFiles, edits: readonly ManifestEdit[], updated: ReadonlySet<string>): string[] {
  const out = new Set<string>();
  for (const file of new Set(edits.map((e) => e.file))) {
    if (basename(file) !== "package.json") continue;
    const own = file.includes("/") ? file.slice(0, file.lastIndexOf("/")) : ".";
    for (let dir = own; ; dir = dir.includes("/") ? dir.slice(0, dir.lastIndexOf("/")) : ".") {
      const names = new Set(files.list(dir).map((e) => e.name));
      const member = dir === "." ? own : own.slice(dir.length + 1);
      for (const name of OTHER_LOCKS) {
        const lock = dir === "." ? name : `${dir}/${name}`;
        if (!names.has(name) || updated.has(lock)) continue;
        if (dir === own || covers(files, dir, lock, member)) out.add(`${file} has to change, and ${lock}, which covers it too, cannot be updated in the same fix`);
      }
      if (dir === ".") break;
    }
  }
  return [...out];
}

function covers(files: ProjectFiles, dir: string, lock: string, member: string): boolean {
  const name = basename(lock);
  if (name === "yarn.lock" || name.startsWith("bun.")) return files.json(dir === "." ? "package.json" : `${dir}/package.json`)?.["workspaces"] !== undefined;
  try {
    return readLock(name === "pnpm-lock.yaml" ? "pnpm" : "npm", name, files.read(lock) ?? "").importers.has(member);
  } catch {
    return true;
  }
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

/**
 * Fixes one group with the smallest fixed version. When that release only
 * fails because it pulls in other vulnerable packages, the newest release on
 * the same line gets one try: old releases often pin old dependencies.
 */
async function fixGroup(run: Run, g: Group, result: FixGroupResult, addTree: AddTree, cleaner: Git): Promise<FixGroupResult> {
  const first = await attemptGroup(run, g, structuredClone(result), addTree, cleaner, "smallest");
  // An exact pin at the smallest fixed version can make the package manager
  // move a higher copy, unaffected already, down to it. Pinning that copy avoids it.
  if (first.status === "rejected" && first.reasons.length > 0 && first.reasons.every((r) => r.includes(MOVED_DOWN(g.package)))) {
    run.log(`fix: ${g.package}: the smallest fixed version moves an unaffected copy down, trying the version already installed`);
    const second = await attemptGroup(run, g, structuredClone(result), addTree, cleaner, "installed");
    if (second.status !== "fixed" && second.status !== "proposed-unverified") return first;
    second.notes.push("The smallest fixed version would have moved an unaffected copy down, so the higher version already in the lockfile was used.");
    return second;
  }
  const reasons = first.verification?.reasons ?? [];
  const onlyNew = first.status === "rejected" && reasons.length > 0 && first.reasons.length === reasons.length && reasons.every((r) => r.startsWith("new finding: ") || r.startsWith("new vulnerable version: "));
  if (!onlyNew || !first.edits.some((e) => !e.at.includes("overrides > "))) return first;
  run.log(`fix: ${g.package}: the smallest fixed version brings other vulnerable packages, trying the newest on its release line`);
  const second = await attemptGroup(run, g, structuredClone(result), addTree, cleaner, "newest");
  if (second.status !== "fixed" && second.status !== "proposed-unverified") {
    first.notes.push(`The newest release on the same line was tried as well and did not pass: ${second.reasons.join("; ")}`);
    return first;
  }
  second.notes.push(`The smallest fixed version brings other vulnerable packages (${reasons.length} new findings), so the newest release on the same line was used.`);
  return second;
}

async function attemptGroup(run: Run, g: Group, result: FixGroupResult, addTree: AddTree, cleaner: Git, aim: Aim): Promise<FixGroupResult> {
  const branch = branchName(g, run.prefix);
  const done = (status: FixGroupResult["status"], ...reasons: string[]): FixGroupResult => ({ ...result, status, reasons: reasons.map((r) => scrub(r, run.env)) });
  let tree: string | undefined;
  try {
    const earlier = await findEarlier(run, branch);
    if (typeof earlier === "string") return done("skipped", earlier);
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
    for (const p of projects) {
      const r = await applyTarget({ pkg: g.package, target: p.target, lockPath: p.lockPath, files: p.files, tool: p.tool, pm: pms.get(p)!, allowMajor: run.opts.allowMajor === true, aim, remaining: () => remainingVersions(run, g, p.target, treeRoot) });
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
    const treeId = (await git.out(["write-tree"])).trim();
    const problems = await treeProblems(git, run.base, treeId, g, projects, result, run.opts.allowMajor === true);
    if (problems.length > 0) return done("rejected", ...problems);
    if (result.filesChanged.length === 0) return done("rejected", "the update changed nothing");

    // Verification against the pinned baseline.
    const digest = (): string => sha256(result.filesChanged.map((f) => sha256(projects[0]!.files.read(f) ?? "")).join("\n"));
    const sealed = digest();
    const v = await verifyFix({
      root: treeRoot,
      evidenceRoot: run.root,
      baseline: run.baselinePath,
      baselineSha256: run.baseline.resultSha256,
      targets: g.targets.flatMap((t) => t.fingerprints),
      baseRef: run.base,
      failOn: run.baseline.failOn,
      runCommands: run.opts.runCommands === true,
      beforeCommands: () => installAll(projects, pms),
      now: run.now,
      log: run.log,
      ...(run.opts.scanOptions ? { scanOptions: run.opts.scanOptions } : {}),
      ...(run.opts.scanHooks ? { scanHooks: run.opts.scanHooks } : {}),
    });
    result.testsRun = v.commands.length > 0 && v.commands.every((c) => c.exitCode === 0 && !c.timedOut) && v.verdict === "verified";
    result.verification = { verdict: v.verdict, reasons: v.reasons, notes: v.notes, evidencePath: relative(run.root, v.evidencePath).split(sep).join("/"), evidenceSha256: v.evidenceSha256 };
    result.notes.push(...v.notes.filter((n) => n.startsWith(BELOW_THRESHOLD)));
    if (!result.testsRun) result.notes.push(run.opts.runCommands ? "No verify command passed in this run, so behaviour was not checked." : "Tests were not run, so behaviour was not checked (pass --run-commands to run the policy's verify.commands).");
    const versions = versionProblems(g, v.after, run.baseline, result);

    // A branch that is there already is never taken on trust: only when it is what this run built and checked.
    const message = commitMessage(result);
    const same = earlier !== null && (await sameCommit(git, earlier.commit, treeId, message));
    const commit = same ? earlier.commit : (await git.out(["commit-tree", treeId, "-p", run.base, "-F", "-"], { input: message, ...(await identity(git, result)) })).trim();
    const patch = await git.out(["diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color", run.base, commit]);
    const patchRel = join(FIXES_DIR, `${branch.slice(branch.lastIndexOf("/") + 1)}.patch`);
    writeFileNoFollow(join(run.root, patchRel), patch, { root: run.root });
    result.patchPath = patchRel.split(sep).join("/");
    result.patchSha256 = sha256(patch);

    if (v.verdict === "rejected" || versions.length > 0) return done("rejected", ...versions, ...v.reasons);
    if (digest() !== sealed) return done("rejected", "the verify commands changed the files being verified");

    if (earlier && !same) return done("skipped", `branch ${branch} already exists${earlier.local ? "" : " on the remote"} with other content than this run produces; it was left alone. ${earlier.local ? `Merge it, or delete it with "git branch -D ${branch}"` : "Merge or delete it there"} and run again.`);
    if (!earlier?.local) {
      const zero = "0".repeat(run.base.length);
      const r = await run.git.try(["update-ref", `refs/heads/${branch}`, commit, zero]);
      if (r.code !== 0) return done("rejected", `could not create branch ${branch}; a branch with a conflicting name may exist`);
    }
    result.branch = branch;
    result.commit = commit;
    if (earlier) {
      result.branchReused = true;
      result.notes.push("The branch was there from an earlier run. The fix was built again, and its commit has the same content.");
    }
    if (v.verdict !== "verified") return done("proposed-unverified", ...v.reasons);
    const ok = done("fixed");
    if (run.publisher) {
      try {
        ok.pullRequest = await run.publisher.publish(branch, commit, pullRequestTitle(ok), pullRequestBody(ok, run.base));
      } catch (e) {
        if (e instanceof FixAbortedError) throw e;
        ok.pullRequest = { error: scrub((e as Error).message, run.env) };
      }
    }
    return ok;
  } catch (e) {
    if (e instanceof FixAbortedError) throw e;
    if (e instanceof GitError || e instanceof ManifestError || e instanceof EditError) return done("rejected", e.message);
    throw e;
  } finally {
    if (tree !== undefined) await cleaner.try(["worktree", "remove", "--force", tree]).catch(() => undefined);
  }
}

/** True when a commit has exactly this tree and message. */
async function sameCommit(git: Git, commit: string, treeId: string, message: string): Promise<boolean> {
  if ((await git.out(["rev-parse", "--verify", `${commit}^{tree}`])).trim() !== treeId) return false;
  const raw = await git.out(["cat-file", "commit", commit]);
  return raw.slice(raw.indexOf("\n\n") + 2) === message;
}

/** The branch of an earlier run, when it still is one commit on top of the same base. */
async function findEarlier(run: Run, branch: string): Promise<{ commit: string; local: boolean } | string | null> {
  const local = await run.git.try(["rev-parse", "--verify", "--quiet", "--end-of-options", `refs/heads/${branch}^{commit}`]);
  let commit = local.code === 0 ? local.stdout.trim() : "";
  const isLocal = commit !== "";
  if (!isLocal && run.publisher) {
    const tip = await run.publisher.remoteTip(branch);
    if (tip !== null) {
      await run.publisher.fetchBranch(branch);
      commit = tip;
    }
  }
  if (commit === "") return null;
  const parents = (await run.git.out(["rev-list", "--no-walk", "--parents", commit])).trim().split(" ").slice(1);
  if (parents.length === 1 && parents[0] === run.base) return { commit, local: isLocal };
  return isLocal
    ? `branch ${branch} already exists from another base commit. Merge it, or delete it with "git branch -D ${branch}" and run again.`
    : `branch ${branch} already exists on the remote from another base commit; it was left alone`;
}

function managerOf(run: Run, p: Project, tree: string): PackageManager {
  const yaml = p.target.manager === "pnpm" ? p.files.workspaceYaml() : null;
  return new PackageManager(p.tool, run.pm, join(p.files.root, p.files.dir), tree, yaml !== null, Array.isArray(yaml?.["packages"]) && yaml["packages"].length > 0);
}

async function installAll(projects: readonly Project[], pms: ReadonlyMap<Project, PackageManager>): Promise<string | null> {
  for (const p of projects) {
    const err = await pms.get(p)!.install();
    if (err) return err;
  }
  return null;
}

/** Versions of the package this lockfile still has that a target advisory, or one not in the baseline, affects. */
async function remainingVersions(run: Run, g: Group, target: Target, treeRoot: string): Promise<Map<string, string | undefined>> {
  const now = await runScan(treeRoot, { ...(run.opts.scanOptions ?? {}), failOn: run.baseline.failOn, scanners: ["sca"] }, { ...(run.opts.scanHooks ?? {}), log: run.log });
  const known = new Set(run.baseline.findings.map((f) => f.fingerprint));
  const targets = new Set(target.fingerprints);
  const out = new Map<string, string | undefined>();
  for (const f of now.findings) {
    if (f.suppressed || f.kind !== "dependency" || f.package?.name !== g.package || f.package.manifest !== target.manifest) continue;
    if (!targets.has(f.fingerprint) && known.has(f.fingerprint)) continue;
    for (const v of affectedVersions(f.package)) {
      const to = v.targetVersion ?? (f.package.affected === undefined ? f.fix?.targetVersion : undefined);
      const prev = out.get(v.version);
      if (!out.has(v.version) || to === undefined) out.set(v.version, to);
      else if (prev !== undefined && compareSemver(to, prev) > 0) out.set(v.version, to);
    }
  }
  return out;
}

/** Compares two trees: only existing manifests and lockfiles may differ, and only in what concerns the package. Fills in the result. */
async function treeProblems(git: Git, base: string, treeId: string, g: Group, projects: readonly Project[], result: FixGroupResult, allowMajor: boolean): Promise<string[]> {
  const pkg = g.package;
  const raw = (await git.out(["diff-tree", "-r", "--raw", "-z", "--no-renames", "--no-ext-diff", `${base}^{tree}`, treeId])).split("\0");
  const allowed = new Map<string, "lock" | "json" | "yaml">();
  for (const p of projects) {
    for (const dir of p.before.importers.keys()) allowed.set(p.files.path(join(dir, "package.json").split(sep).join("/")), "json");
    allowed.set(p.files.path("package.json"), "json");
    if (p.target.manager === "pnpm") allowed.set(p.files.path(WORKSPACE_YAML), "yaml");
    allowed.set(p.lockPath, "lock");
  }
  const problems: string[] = [];
  const changed: string[] = [];
  const show = (rev: string, path: string): Promise<string> => git.out(["cat-file", "blob", `${rev}:${path}`]);
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const m = /^:(\d+) (\d+) \S+ \S+ ([A-Z])/.exec(raw[i]!);
    const path = raw[i + 1]!;
    const kind = allowed.get(path);
    if (!m || m[3] !== "M" || m[1] !== m[2] || !/^100(?:644|755)$/.test(m[1]!) || kind === undefined) {
      problems.push(`unexpected change to ${path}`);
      continue;
    }
    changed.push(path);
    if (kind === "json") problems.push(...packageJsonProblems(path, await show(base, path), await show(treeId, path), pkg));
    else if (kind === "yaml") problems.push(...workspaceYamlProblems(path, await show(base, path), await show(treeId, path), pkg));
  }
  result.filesChanged = changed.sort();
  const added = new Set<string>();
  const removed = new Set<string>();
  for (const p of projects) {
    let after: LockModel;
    try {
      after = readLock(p.target.manager, basename(p.lockPath), await show(treeId, p.lockPath));
    } catch (e) {
      problems.push(`${p.lockPath} cannot be read after the update: ${(e as Error).message}`);
      continue;
    }
    problems.push(...sourceProblems(p.before, after).map((x) => `${p.lockPath}: ${x}`));
    const limits = platformChanges(p.before, after);
    if (limits.length > 0) problems.push(`${p.lockPath}: ${p.tool.manager} ${p.tool.version} rewrote the platform limits (os, cpu, libc) of ${limits.length} unrelated releases, for example ${limits[0]}, as a version other than the one that wrote the lockfile does. Point ${TOOL_ENV[p.tool.manager]} at that version.`);
    const affected = new Set(p.target.versions.keys());
    const moves = edgeMoves(p.before, after, pkg, affected);
    for (const m of moves.lowered.slice(0, 5)) problems.push(`${p.target.manifest}${MOVED_DOWN(pkg)}${m.was} to ${m.now.join(", ")} for ${m.from}`);
    for (const m of moves.crossed.slice(0, 5)) {
      const to = p.target.versions.get(m.was);
      if (!allowMajor && to !== undefined && sameLine(m.was, to)) problems.push(`${p.target.manifest}: ${m.from} would get ${pkg} ${m.now.join(", ")} in place of ${m.was}, across a breaking release line; pass --allow-major to accept that`);
    }
    const broken = newlyBroken(p.before, after, p.target.manager === "npm" ? npmOverrides(p.files) : () => false);
    problems.push(...broken.filter((e) => !e.peer).slice(0, 5).map((e) => `${p.lockPath}: ${describeBroken(e)}`));
    const peers = [...new Set(broken.filter((e) => e.peer).map(describeBroken))];
    if (peers.length > 0) result.notes.push(`${p.lockPath}: peer ranges no longer met: ${peers.slice(0, 5).join("; ")}${peers.length > 5 ? `; and ${peers.length - 5} more` : ""}.`);
    const d = lockDelta(p.before, after, pkg);
    d.added.forEach((x) => added.add(x));
    d.removed.forEach((x) => removed.add(x));
  }
  result.lockfileAdded = [...added].sort();
  result.lockfileRemoved = [...removed].sort();
  return problems;
}

/** No affected version may be left, and a copy that was fine must not have been moved down. */
function versionProblems(g: Group, after: ScanResult, before: ScanResult, result: FixGroupResult): string[] {
  const list = (r: ScanResult, manifest: string): string[] => [...new Set(r.packages.filter((p) => p.ecosystem === "npm" && p.name === g.package && p.manifest === manifest).map((p) => p.version))].sort(compareSemver);
  const out: string[] = [];
  result.versionsAfter = {};
  for (const t of g.targets) {
    const now = list(after, t.manifest);
    result.versionsAfter[t.manifest] = now;
    const left = now.filter((v) => t.versions.has(v));
    if (left.length > 0) out.push(`${t.manifest} still installs ${g.package} ${left.join(", ")}`);
    const fine = list(before, t.manifest).filter((v) => !t.versions.has(v));
    const top = fine.at(-1);
    if (top !== undefined && now.length > 0 && compareSemver(now[now.length - 1]!, top) < 0) out.push(`${t.manifest}${MOVED_DOWN(g.package)}${top} to ${now[now.length - 1]}`);
  }
  return out;
}

/** Uses the configured git identity; names a neutral one only when none is set. */
async function identity(git: Git, result: FixGroupResult): Promise<{ env?: NodeJS.ProcessEnv }> {
  const r = await git.try(["-c", "user.useConfigOnly=true", "var", "GIT_COMMITTER_IDENT"]);
  const a = await git.try(["-c", "user.useConfigOnly=true", "var", "GIT_AUTHOR_IDENT"]);
  if (r.code === 0 && a.code === 0) return {};
  result.notes.push("git has no user.name and user.email, so the commit is authored by blackfortress@localhost.");
  const env = git.env();
  for (const who of ["AUTHOR", "COMMITTER"]) {
    env[`GIT_${who}_NAME`] = "blackfortress";
    env[`GIT_${who}_EMAIL`] = "blackfortress@localhost";
  }
  return { env };
}
