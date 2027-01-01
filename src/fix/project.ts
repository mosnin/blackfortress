// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// What both modes of `bf fix` (one branch per package, one per lockfile)
// share: opening a project inside a work tree, checking the tree an update
// produced, and turning a checked tree into a patch and a branch.

import { lstatSync, mkdirSync, writeFileSync } from "node:fs";
import { basename, join, sep } from "node:path";
import { affectedVersions, type ScanResult } from "../model.js";
import { sha256 } from "../hash.js";
import { defaultCacheDir, prepareCacheDir, writeFileNoFollow } from "../safefs.js";
import { isMaliciousAdvisory } from "../sca/malicious.js";
import { compareSemver, sameLine } from "../sca/version.js";
import { runScan } from "../scan.js";
import type { Remaining } from "./apply.js";
import type { Git } from "./git.js";
import type { Publisher, Stop } from "./github.js";
import { describeBroken, edgeMoves, lockDelta, newlyBroken, platformChanges, readLock, sourceProblems, type LockModel } from "./lock.js";
import { npmOverrides, packageJsonProblems, ProjectFiles, WORKSPACE_YAML, workspaceYamlProblems } from "./manifests.js";
import { PackageManager, projectObstacle, TOOL_ENV, unsafePaths, visibleEnv, type PmContext, type Tool } from "./pm.js";
import { lockDirOf, type Target } from "./select.js";
import type { FixGroupResult, FixOptions, FixReasonCode, ManifestEdit, NodeManager } from "./types.js";

export const FIXES_DIR = join(".blackfortress", "fixes");
export const MOVED_DOWN = (pkg: string): string => ` moved ${pkg} down from `;

export interface Tree {
  dir: string;
  git: Git;
}
export type AddTree = (commit: string) => Promise<Tree>;

export interface Run {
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

/** Why something was not done, with a code where the caller may want to act on it. */
export interface Refusal {
  reason: string;
  code: FixReasonCode;
}

export function inPrefix(prefix: string, p: string): string {
  return prefix === "" ? p : `${prefix}/${p}`;
}

export interface Project {
  target: Target;
  files: ProjectFiles;
  lockPath: string;
  tool: Tool;
  before: LockModel;
}

/** Opens the project a target lives in, or says why it cannot be handled. */
export function openProject(run: Run, tree: string, target: Target, notes: string[]): Project | string {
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
export function staleLocks(files: ProjectFiles, edits: readonly ManifestEdit[], updated: ReadonlySet<string>): string[] {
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

/** True when a commit has exactly this tree and message (null: any message). */
export async function sameCommit(git: Git, commit: string, treeId: string, message: string | null): Promise<boolean> {
  if ((await git.out(["rev-parse", "--verify", `${commit}^{tree}`])).trim() !== treeId) return false;
  if (message === null) return true;
  const raw = await git.out(["cat-file", "commit", commit]);
  return raw.slice(raw.indexOf("\n\n") + 2) === message;
}

export interface Earlier {
  commit: string;
  local: boolean;
  /** This tool is known to have made exactly this commit: here, or in the pull request it opened for it. */
  known: boolean;
}

/** A file per commit this tool made, in the operator's own cache. The id covers the content, so no other commit can pass for it. */
const madeFile = (run: Run, commit: string): string => join(defaultCacheDir(run.env), "made", commit);

function remember(run: Run, commit: string): void {
  if (!prepareCacheDir(defaultCacheDir(run.env))) return;
  try {
    mkdirSync(join(defaultCacheDir(run.env), "made"), { mode: 0o700, recursive: true });
    writeFileSync(madeFile(run, commit), "", { flag: "wx", mode: 0o600 });
  } catch {
    // There already, or the cache is not writable. A later run then compares contents.
  }
}

function madeHere(run: Run, commit: string): boolean {
  try {
    return prepareCacheDir(defaultCacheDir(run.env)) && lstatSync(madeFile(run, commit)).isFile();
  } catch {
    return false;
  }
}

/** The branch of an earlier run, when it still is one commit on top of the same base. */
export async function findEarlier(run: Run, branch: string): Promise<Earlier | Refusal | null> {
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
  if (parents.length === 1 && parents[0] === run.base) return { commit, local: isLocal, known: madeHere(run, commit) || (run.publisher !== null && (await run.publisher.opened(branch, commit))) };
  // Built on this base, but no longer the one commit this tool made.
  if ((await run.git.try(["merge-base", "--is-ancestor", run.base, commit])).code === 0) {
    return { code: "branch-taken", reason: `branch ${branch} already exists${isLocal ? "" : " on the remote"} with commits this tool did not make; it was left alone` };
  }
  return {
    code: "stale-base",
    reason: isLocal
      ? `branch ${branch} already exists from another base commit. Merge it, or delete it with "git branch -D ${branch}" and run again.`
      : `branch ${branch} already exists on the remote from another base commit; it was left alone`,
  };
}

/**
 * New releases come out every day, so building the same fix again can give
 * other versions than the last time. When the branch that is there was made by
 * this tool, that commit is put in place of the new build, to be checked like
 * one, unless it leaves something open that the new build clears. Changes the
 * work tree and `edits` when it returns a tree, and nothing otherwise.
 */
export async function takeEarlier(run: Run, git: Git, project: Project, treeRoot: string, treeId: string, earlier: Earlier | null, edits: ManifestEdit[]): Promise<{ treeId: string; scan: ScanResult } | null> {
  if (!earlier?.known) return null;
  const old = (await git.out(["rev-parse", "--verify", `${earlier.commit}^{tree}`])).trim();
  if (old === treeId) return null;
  const open = async (): Promise<ScanResult> => dependencyScan(run, treeRoot, ["sca", "license"]);
  const left = new Set((await open()).findings.filter((f) => !f.suppressed).map((f) => f.fingerprint));
  await git.out(["read-tree", "--reset", "-u", old]);
  const scan = await open();
  if (scan.findings.some((f) => !f.suppressed && !left.has(f.fingerprint))) {
    await git.out(["read-tree", "--reset", "-u", treeId]);
    return null;
  }
  for (const e of edits.splice(0)) {
    const to = project.files.value(e.file, e.at);
    if (to !== undefined && to !== e.from) edits.push({ ...e, to });
  }
  return { treeId: old, scan };
}

/** Commits a checked tree (or takes the commit of an earlier run that is the same) and writes the patch. No branch is made. */
export async function commitTree(run: Run, git: Git, o: { branch: string; treeId: string; message: string; earlier: Earlier | null }, result: FixGroupResult): Promise<{ commit: string; same: boolean }> {
  // A branch that is there already is never taken on trust: only when it is what this run built and checked.
  const same = o.earlier !== null && (await sameCommit(git, o.earlier.commit, o.treeId, o.earlier.known ? null : o.message));
  const commit = same ? o.earlier!.commit : (await git.out(["commit-tree", o.treeId, "-p", run.base, "-F", "-"], { input: o.message, ...(await identity(git, result)) })).trim();
  const patch = await git.out(["diff", "--binary", "--full-index", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-color", run.base, commit]);
  const patchRel = join(FIXES_DIR, `${o.branch.slice(o.branch.lastIndexOf("/") + 1)}.patch`);
  writeFileNoFollow(join(run.root, patchRel), patch, { root: run.root });
  result.patchPath = patchRel.split(sep).join("/");
  result.patchSha256 = sha256(patch);
  return { commit, same };
}

/** Points the branch at the commit, unless something else has the name. Returns the reason and the status it leads to. */
export async function takeBranch(run: Run, o: { branch: string; commit: string; same: boolean; earlier: Earlier | null; /** The earlier commit was checked in place of a new build. */ replaced: boolean }, result: FixGroupResult): Promise<{ status: "skipped" | "rejected"; reason: string; code: FixReasonCode } | null> {
  const { branch, commit, earlier } = o;
  if (earlier && !o.same) {
    return { status: "skipped", code: "branch-taken", reason: `branch ${branch} already exists${earlier.local ? "" : " on the remote"} with other content than this run produces; it was left alone. ${earlier.local ? `Merge it, or delete it with "git branch -D ${branch}"` : "Merge or delete it there"} and run again.` };
  }
  if (!earlier?.local) {
    const r = await run.git.try(["update-ref", `refs/heads/${branch}`, commit, "0".repeat(run.base.length)]);
    if (r.code !== 0) return { status: "rejected", code: "branch-taken", reason: `could not create branch ${branch}; a branch with a conflicting name may exist` };
  }
  remember(run, commit);
  result.branch = branch;
  result.commit = commit;
  if (earlier) {
    result.branchReused = true;
    result.notes.push(o.replaced ? "The branch was there from an earlier run of this tool, and was checked again. Newer releases came out since then, so building it now would give other versions; delete the branch and run again to get those." : "The branch was there from an earlier run. The fix was built again, and its commit has the same content.");
  }
  return null;
}

/**
 * Installing a known malicious package and then running tests would run its
 * code. Returns what is installed, or null when there is none.
 */
export function installedMalware(scan: ScanResult): string | null {
  const bad = scan.findings.filter((f) => f.kind === "dependency" && f.package !== undefined && !f.suppressed && isMaliciousAdvisory(f));
  return bad.length === 0 ? null : [...new Set(bad.map((f) => `${f.package!.name} ${affectedVersions(f.package!).map((v) => v.version).join(", ")}`))].sort().join("; ");
}

/** The note for a fix whose verify commands are not run for that reason. */
export const NO_COMMANDS = (what: string): string => `The verify commands were not run: a known malicious package is still installed (${what}), and installing it to run them could run its code.`;

/** Marks the result as refused before anything was built. */
export function refused(result: FixGroupResult, r: Refusal): FixGroupResult {
  return { ...result, status: "skipped", reasons: [r.reason], reasonCode: r.code };
}

export function stopped(result: FixGroupResult, stop: Stop): FixGroupResult {
  return { ...refused(result, stop), pullRequest: stop.pull };
}

/** Nothing was built, because it is not known whether a pull request may be opened. */
export function unreachable(result: FixGroupResult, error: string): FixGroupResult {
  return { ...result, status: "skipped", reasons: [error], pullRequest: { error } };
}

/**
 * Versions of the packages that the lockfile still has and that an advisory in
 * `targets`, or one not in `known`, affects.
 */
export async function remainingVersions(run: Run, treeRoot: string, targets: readonly { pkg: string; target: Target }[], known: ReadonlySet<string>): Promise<Remaining> {
  const now = await dependencyScan(run, treeRoot, ["sca"]);
  const out: Remaining = new Map();
  for (const f of now.findings) {
    if (f.suppressed || f.kind !== "dependency" || f.package === undefined) continue;
    const mine = targets.find((t) => t.pkg === f.package!.name && t.target.manifest === f.package!.manifest);
    if (mine === undefined || (!mine.target.fingerprints.includes(f.fingerprint) && known.has(f.fingerprint))) continue;
    const list = out.get(mine.pkg) ?? new Map<string, string | undefined>();
    for (const v of affectedVersions(f.package)) {
      const to = v.targetVersion ?? (f.package.affected === undefined ? f.fix?.targetVersion : undefined);
      const prev = list.get(v.version);
      if (!list.has(v.version) || to === undefined) list.set(v.version, to);
      else if (prev !== undefined && compareSemver(to, prev) > 0) list.set(v.version, to);
    }
    out.set(mine.pkg, list);
  }
  return out;
}

/** A scan of what an update can change. It takes a fraction of a full one, which only the final verification needs. */
export function dependencyScan(run: Run, treeRoot: string, scanners: string[]): Promise<ScanResult> {
  return runScan(treeRoot, { ...(run.opts.scanOptions ?? {}), failOn: run.baseline.failOn, scanners }, { ...(run.opts.scanHooks ?? {}), log: run.log });
}

export function managerOf(run: Run, p: Project, tree: string): PackageManager {
  const yaml = p.target.manager === "pnpm" ? p.files.workspaceYaml() : null;
  return new PackageManager(p.tool, run.pm, join(p.files.root, p.files.dir), tree, yaml !== null, Array.isArray(yaml?.["packages"]) && yaml["packages"].length > 0);
}

export async function installAll(projects: readonly Project[], pms: ReadonlyMap<Project, PackageManager>): Promise<string | null> {
  for (const p of projects) {
    const err = await pms.get(p)!.install();
    if (err) return err;
  }
  return null;
}

/** One updated package, in the project whose lockfile has it. */
export interface Checked {
  project: Project;
  pkg: string;
  target: Target;
}

export interface TreeReport {
  /** `pkg` is set when the problem is about one of the updated packages. */
  problems: { text: string; pkg?: string }[];
  filesChanged: string[];
  /** Other packages the update added or removed ("name@version"). */
  added: string[];
  removed: string[];
  notes: string[];
}

/** Compares two trees: only existing manifests and lockfiles may differ, and only in what concerns the packages. */
export async function checkTree(git: Git, base: string, treeId: string, checks: readonly Checked[], allowMajor: boolean): Promise<TreeReport> {
  const pkgs = [...new Set(checks.map((c) => c.pkg))];
  const projects = [...new Set(checks.map((c) => c.project))];
  const raw = (await git.out(["diff-tree", "-r", "--raw", "-z", "--no-renames", "--no-ext-diff", `${base}^{tree}`, treeId])).split("\0");
  const allowed = new Map<string, "lock" | "json" | "yaml">();
  for (const p of projects) {
    for (const dir of p.before.importers.keys()) allowed.set(p.files.path(join(dir, "package.json").split(sep).join("/")), "json");
    allowed.set(p.files.path("package.json"), "json");
    if (p.target.manager === "pnpm") allowed.set(p.files.path(WORKSPACE_YAML), "yaml");
    allowed.set(p.lockPath, "lock");
  }
  const problems: TreeReport["problems"] = [];
  const notes: string[] = [];
  const add = (texts: readonly string[], pkg?: string): void => void problems.push(...texts.map((text) => (pkg === undefined ? { text } : { text, pkg })));
  const changed: string[] = [];
  const show = (rev: string, path: string): Promise<string> => git.out(["cat-file", "blob", `${rev}:${path}`]);
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const m = /^:(\d+) (\d+) \S+ \S+ ([A-Z])/.exec(raw[i]!);
    const path = raw[i + 1]!;
    const kind = allowed.get(path);
    if (!m || m[3] !== "M" || m[1] !== m[2] || !/^100(?:644|755)$/.test(m[1]!) || kind === undefined) {
      add([`unexpected change to ${path}`]);
      continue;
    }
    changed.push(path);
    if (kind === "json") add(packageJsonProblems(path, await show(base, path), await show(treeId, path), pkgs));
    else if (kind === "yaml") add(workspaceYamlProblems(path, await show(base, path), await show(treeId, path), pkgs));
  }
  const added = new Set<string>();
  const removed = new Set<string>();
  for (const p of projects) {
    let after: LockModel;
    try {
      after = readLock(p.target.manager, basename(p.lockPath), await show(treeId, p.lockPath));
    } catch (e) {
      add([`${p.lockPath} cannot be read after the update: ${(e as Error).message}`]);
      continue;
    }
    add(sourceProblems(p.before, after).map((x) => `${p.lockPath}: ${x}`));
    const limits = platformChanges(p.before, after);
    if (limits.length > 0) add([`${p.lockPath}: ${p.tool.manager} ${p.tool.version} rewrote the platform limits (os, cpu, libc) of ${limits.length} unrelated releases, for example ${limits[0]}, as a version other than the one that wrote the lockfile does. Point ${TOOL_ENV[p.tool.manager]} at that version.`]);
    for (const { pkg, target } of checks.filter((c) => c.project === p)) {
      const moves = edgeMoves(p.before, after, pkg, new Set(target.versions.keys()));
      add(moves.lowered.slice(0, 5).map((m) => `${target.manifest}${MOVED_DOWN(pkg)}${m.was} to ${m.now.join(", ")} for ${m.from}`), pkg);
      for (const m of moves.crossed.slice(0, 5)) {
        const to = target.versions.get(m.was);
        if (!allowMajor && to !== undefined && sameLine(m.was, to)) add([`${target.manifest}: ${m.from} would get ${pkg} ${m.now.join(", ")} in place of ${m.was}, across a breaking release line; pass --allow-major to accept that`], pkg);
      }
    }
    const broken = newlyBroken(p.before, after, p.target.manager === "npm" ? npmOverrides(p.files) : () => false);
    add(broken.filter((e) => !e.peer).slice(0, 5).map((e) => `${p.lockPath}: ${describeBroken(e)}`));
    const peers = [...new Set(broken.filter((e) => e.peer).map(describeBroken))];
    if (peers.length > 0) notes.push(`${p.lockPath}: peer ranges no longer met: ${peers.slice(0, 5).join("; ")}${peers.length > 5 ? `; and ${peers.length - 5} more` : ""}.`);
    const d = lockDelta(p.before, after, new Set(pkgs));
    d.added.forEach((x) => added.add(x));
    d.removed.forEach((x) => removed.add(x));
  }
  return { problems, filesChanged: changed.sort(), added: [...added].sort(), removed: [...removed].sort(), notes };
}

/** Installed npm versions of a package in one lockfile, lowest first. */
export function installedVersions(r: ScanResult, name: string, manifest: string): string[] {
  return [...new Set(r.packages.filter((p) => p.ecosystem === "npm" && p.name === name && p.manifest === manifest).map((p) => p.version))].sort(compareSemver);
}

/** No affected version may be left, and a copy that was fine must not have been moved down. */
export function versionProblems(pkg: string, t: Target, after: ScanResult, before: ScanResult): string[] {
  const out: string[] = [];
  const now = installedVersions(after, pkg, t.manifest);
  const left = now.filter((v) => t.versions.has(v));
  if (left.length > 0) out.push(`${t.manifest} still installs ${pkg} ${left.join(", ")}`);
  const top = installedVersions(before, pkg, t.manifest).filter((v) => !t.versions.has(v)).at(-1);
  if (top !== undefined && now.length > 0 && compareSemver(now[now.length - 1]!, top) < 0) out.push(`${t.manifest}${MOVED_DOWN(pkg)}${top} to ${now[now.length - 1]}`);
  return out;
}

/** Uses the configured git identity; names a neutral one only when none is set. */
export async function identity(git: Git, result: FixGroupResult): Promise<{ env?: NodeJS.ProcessEnv }> {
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
