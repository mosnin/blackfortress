// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// File discovery. Walks the scan root without following symlinks, honours
// built-in skip directories, policy excludes and .gitignore files (root and
// nested), and drops oversized and binary files. Lockfiles are always kept,
// even when a .gitignore would hide them, because dependency risk lives there.
// A lockfile that is left out all the same (excluded, too large, binary, a
// symlink, an unsupported format) is reported by name, never dropped silently.
// A manifest that is left out is handed over apart from the files to scan, so
// that dependencies nothing pins do not go unnoticed.

import { closeSync, lstatSync, openSync, readFileSync, readSync, readdirSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { execFileSync } from "node:child_process";
import type { NotScannedCounts, SourceFile, UnreadFile, WithheldFile } from "./model.js";
import { isManifestName } from "./manifestnames.js";
import { policyGlobMatcher, type Policy } from "./policy.js";
import { compileGlob, type GlobMatcher } from "./glob.js";

export const SKIP_DIRS: ReadonlySet<string> = new Set([".git", "node_modules", "vendor", "dist", "build", ".venv", "target", ".blackfortress"]);

/** Files larger than this are skipped. */
export const MAX_FILE_BYTES = 2 * 1024 * 1024;
/**
 * Lockfiles get a larger limit: real package-lock.json files routinely exceed
 * 2 MiB and dropping them would silently hide every dependency.
 */
export const MAX_LOCKFILE_BYTES = 64 * 1024 * 1024;
const BINARY_PROBE_BYTES = 8 * 1024;

const LOCKFILE_NAMES: ReadonlySet<string> = new Set([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lock",
  "Pipfile.lock",
  "poetry.lock",
  "uv.lock",
  "go.mod",
  "go.sum",
  "Cargo.lock",
  "Gemfile.lock",
  "gems.locked",
  "composer.lock",
]);

/** True for file names the SCA parsers read. */
export function isLockfileName(name: string): boolean {
  if (LOCKFILE_NAMES.has(name)) return true;
  return /^(?:[\w.-]*[-_.])?requirements(?:[-_.][\w.-]*)?\.txt$/i.test(name);
}

/** Lockfiles whose format no parser here reads. Their packages go unchecked, so they are always named. */
const UNSUPPORTED_LOCKFILES: ReadonlySet<string> = new Set([
  "bun.lockb",
  "deno.lock",
  "pdm.lock",
  "pylock.toml",
  "packages.lock.json",
  "gradle.lockfile",
  "pubspec.lock",
  "mix.lock",
  "Podfile.lock",
  "Package.resolved",
]);

export function isUnsupportedLockfileName(name: string): boolean {
  return UNSUPPORTED_LOCKFILES.has(name);
}

const baseOf = (path: string): string => path.slice(path.lastIndexOf("/") + 1);

/** Like isLockfileName, but also knows pip's requirements/ directory layout (requirements/base.txt). */
export function isLockfilePath(path: string): boolean {
  return isLockfileName(baseOf(path)) || (/\.txt$/i.test(path) && /(?:^|\/)requirements\//i.test(path));
}

const isAnyLockfile = (path: string): boolean => isLockfilePath(path) || isUnsupportedLockfileName(baseOf(path));

// ---------------------------------------------------------------------------
// .gitignore matching

export interface GitignoreRule {
  /** Directory (relative to the scan root, "" for root) that holds the .gitignore. */
  base: string;
  negate: boolean;
  dirOnly: boolean;
  /** Polynomial-time matcher (never a backtracking regex: patterns come from the repository). */
  regex: GlobMatcher;
}

/** Parses one .gitignore file into rules. `base` is the directory it lives in, relative to the root. */
export function parseGitignore(text: string, base: string): GitignoreRule[] {
  const rules: GitignoreRule[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const rule = parseGitignoreLine(rawLine, base);
    if (rule) rules.push(rule);
  }
  return rules;
}

function parseGitignoreLine(rawLine: string, base: string): GitignoreRule | null {
  let line = trimTrailingSpaces(rawLine);
  if (line === "" || line.startsWith("#")) return null;
  let negate = false;
  if (line.startsWith("!")) {
    negate = true;
    line = line.slice(1);
  } else if (line.startsWith("\\!") || line.startsWith("\\#")) {
    line = line.slice(1);
  }
  let dirOnly = false;
  if (line.endsWith("/") && !line.endsWith("\\/")) {
    dirOnly = true;
    line = line.replace(/\/+$/, "");
  }
  if (line === "") return null;
  // A slash at the start or in the middle anchors the pattern to the .gitignore directory.
  const anchored = line.includes("/");
  if (line.startsWith("/")) line = line.slice(1);
  if (line === "") return null;
  const pattern = anchored || line.startsWith("**/") ? line : "**/" + line;
  return { base, negate, dirOnly, regex: compileGlob(pattern, { looseDoubleStar: "star", trailingGlobstarNeedsOne: true }) };
}

function trimTrailingSpaces(s: string): string {
  let end = s.length;
  while (end > 0 && s[end - 1] === " " && !(end > 1 && s[end - 2] === "\\")) end--;
  return s.slice(0, end).replace(/\\ $/, " ");
}

/**
 * Decides whether `path` (relative to the root, POSIX) is ignored by the
 * given rules. Rules must be ordered from the root .gitignore down to the
 * deepest one, each file in line order: the last matching rule wins.
 */
export function isGitignored(rules: readonly GitignoreRule[], path: string, isDir: boolean): boolean {
  let ignored = false;
  for (const r of rules) {
    if (r.dirOnly && !isDir) continue;
    let rel: string;
    if (r.base === "") rel = path;
    else if (path.startsWith(r.base + "/")) rel = path.slice(r.base.length + 1);
    else continue;
    if (r.regex.test(rel)) ignored = !r.negate;
  }
  return ignored;
}

// ---------------------------------------------------------------------------
// Walker

export interface DiscoverOptions {
  /** Optional sink for skip reasons; library code never prints. */
  log?: (message: string) => void;
  /** Filled with counts of what was left out. */
  stats?: NotScannedCounts;
  /** Filled with every lockfile that was found but not handed out, with the reason. */
  unread?: UnreadFile[];
  /** Filled with every manifest that is part of the repository and was not handed out. */
  withheld?: WithheldFile[];
  /**
   * Git-tracked paths (relative POSIX). Tracked files under SKIP_DIRS are
   * returned with `inSkipDir: true`. Defaults to asking git; pass null to
   * skip that (no git, or a test).
   */
  tracked?: ReadonlySet<string> | null;
}

/** Skip directories whose tracked files are still handed out (flagged inSkipDir). .git never is. */
const TRACKED_SKIP_DIRS: ReadonlySet<string> = new Set([...SKIP_DIRS].filter((d) => d !== ".git"));
/**
 * Skip directories that can hold a project's own lockfiles. When git cannot
 * say what is tracked, lockfiles are read there; node_modules and .venv hold
 * the lockfiles of installed packages, which say nothing about this project.
 */
const LOCKFILE_SKIP_DIRS: ReadonlySet<string> = new Set(["vendor", "dist", "build", "target"]);

interface WalkState {
  rootReal: string;
  excludes: GlobMatcher[];
  out: SourceFile[];
  log: (message: string) => void;
  stats: NotScannedCounts;
  /** Tracked files and every directory that holds one. */
  tracked: ReadonlySet<string> | null;
  trackedDirs: ReadonlySet<string>;
  /** Unread lockfiles by path. */
  unread: Map<string, string>;
  /** Symlinked lockfiles, judged once every real file is known. */
  links: { path: string; abs: string }[];
  /** Manifests that are not scanned. */
  withheld: WithheldFile[];
  manifestLinks: { path: string; abs: string }[];
}

/** How a directory is walked. */
interface WalkMode {
  /** Inside a gitignored directory: only lockfiles are collected. */
  ignored: boolean;
  /** Inside a SKIP_DIRS directory: "tracked" collects git-tracked files, "lockfiles" only lockfiles; both flag inSkipDir. */
  skip?: "tracked" | "lockfiles";
  /** Inside a directory excluded by policy: nothing is collected, lockfiles are named as unread. */
  excluded?: boolean;
}

export function emptyNotScanned(): NotScannedCounts {
  return { skipDirs: 0, excluded: 0, gitignored: 0, tooLarge: 0, binary: 0, symlinks: 0 };
}

/**
 * Paths git tracks under `root`, relative to it, or null when `root` is not in
 * a git work tree or git is unavailable. Hooks and fsmonitor are switched off:
 * the repository is untrusted.
 */
export function gitTrackedFiles(root: string): Set<string> | null {
  try {
    return new Set(git(root, ["ls-files", "-z", "--cached"]).split("\0").filter((p) => p.length > 0));
  } catch {
    return null;
  }
}

/** git HEAD of `root`, or null when git or the repository is not available. Never guessed. */
export function gitHead(root: string): string | null {
  try {
    const head = git(root, ["rev-parse", "--verify", "HEAD"]).trim();
    return /^[0-9a-f]{40,64}$/.test(head) ? head : null;
  } catch {
    return null;
  }
}

function git(root: string, args: string[]): string {
  return execFileSync("git", ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", ...args], {
    cwd: root,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
    timeout: 15000,
    maxBuffer: 256 * 1024 * 1024,
  });
}

function dirsOf(paths: ReadonlySet<string>): Set<string> {
  const dirs = new Set<string>();
  for (const p of paths) {
    let i = p.lastIndexOf("/");
    while (i > 0) {
      const d = p.slice(0, i);
      if (dirs.has(d)) break;
      dirs.add(d);
      i = d.lastIndexOf("/");
    }
  }
  return dirs;
}

/** Lists the files to scan under `root`: relative POSIX paths, sorted. */
export function discoverFiles(root: string, policy: Policy, options: DiscoverOptions = {}): SourceFile[] {
  const rootReal = realpathSync(resolve(root));
  const tracked = options.tracked === undefined ? gitTrackedFiles(rootReal) : options.tracked;
  const state: WalkState = {
    rootReal,
    excludes: policy.exclude.map((g) => policyGlobMatcher(stripSlashes(g))),
    out: [],
    log: options.log ?? (() => {}),
    stats: options.stats ?? emptyNotScanned(),
    tracked,
    trackedDirs: tracked ? dirsOf(tracked) : new Set(),
    unread: new Map(),
    links: [],
    withheld: [],
    manifestLinks: [],
  };
  walk(state, "", [], { ignored: false });
  state.out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  followManifestLinks(state);
  if (options.withheld) options.withheld.push(...state.withheld);
  if (options.unread) options.unread.push(...unreadLockfiles(state));
  return state.out;
}

/**
 * Keeps a manifest that is not scanned for the sca scanner, which has to know
 * whether it declares dependencies. `abs` is a regular file inside the root.
 */
function withhold(state: WalkState, path: string, abs: string, reason: string): void {
  let size: number;
  try {
    size = lstatSync(abs).size;
  } catch {
    size = Infinity;
  }
  if (size > MAX_LOCKFILE_BYTES) state.unread.set(path, "over the size limit");
  else if (looksBinary(abs) && utf16Order(abs) === null) state.unread.set(path, "unreadable, or not text");
  else state.withheld.push({ file: { ...makeSourceFile(path, abs, size), read: () => readTextFile(abs) }, reason });
}

/** A symlinked manifest declares what its target says, wherever in the repository that is. */
function followManifestLinks(state: WalkState): void {
  const seen = new Set([...state.out, ...state.withheld.map((w) => w.file)].map((f) => f.path));
  for (const l of state.manifestLinks) {
    let real: string | undefined;
    try {
      real = realpathSync(l.abs);
      if (!isInside(state.rootReal, real) || !lstatSync(real).isFile()) real = undefined;
    } catch {
      real = undefined;
    }
    if (real === undefined) {
      state.unread.set(l.path, "symlinks out of the scanned directory are not followed");
      continue;
    }
    const target = relative(state.rootReal, real).split(sep).join("/");
    // The same kind of manifest is judged where it is.
    if (!(seen.has(target) && baseOf(target) === baseOf(l.path))) withhold(state, l.path, real, "a symlink");
  }
}

/** Byte order of a UTF-16 file, from the mark at its start. */
function utf16Order(abs: string): "le" | "be" | null {
  let fd: number | undefined;
  try {
    fd = openSync(abs, "r");
    const buf = Buffer.alloc(2);
    if (readSync(fd, buf, 0, 2, 0) < 2) return null;
    return buf.readUInt16BE(0) === 0xfffe ? "le" : buf.readUInt16BE(0) === 0xfeff ? "be" : null;
  } catch {
    return null;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** The text of a file: UTF-16 when the mark at its start says so, and else UTF-8. */
export function readTextFile(abs: string): string {
  const order = utf16Order(abs);
  const buf = readFileSync(abs);
  if (order === null) return buf.toString("utf8");
  const even = buf.subarray(2, buf.length - (buf.length % 2));
  return (order === "be" ? even.swap16() : even).toString("utf16le");
}

/** The lockfiles that exist but were not handed out, after dropping those another file stands in for. */
function unreadLockfiles(state: WalkState): UnreadFile[] {
  const read = new Set(state.out.map((f) => f.path));
  for (const l of state.links) {
    // A link to a lockfile inside the tree is covered by the lockfile itself.
    let target: string | undefined;
    try {
      target = relative(state.rootReal, realpathSync(l.abs)).split(sep).join("/");
    } catch {
      target = undefined;
    }
    if (target === undefined || !((read.has(target) && isLockfilePath(target)) || state.unread.has(target))) state.unread.set(l.path, "symlinks are not followed");
  }
  if (state.tracked) {
    // The safety net: whatever the walk's reason, a tracked lockfile is read or named.
    const absent: string[] = [];
    for (const p of state.tracked) {
      if (!isAnyLockfile(p) || state.unread.has(p) || read.has(p) || state.links.some((l) => l.path === p)) continue;
      try {
        lstatSync(join(state.rootReal, ...p.split("/")));
        state.unread.set(p, "could not be read");
      } catch (e) {
        const code = (e as NodeJS.ErrnoException).code;
        if (code === "ENOENT" || code === "ENOTDIR") absent.push(p);
        else state.unread.set(p, "could not be read");
      }
    }
    // Deleted from the work tree is the author's edit; left out by a sparse checkout is a gap.
    if (absent.length > 0) for (const p of sparseFiles(state.rootReal)) if (absent.includes(p)) state.unread.set(p, "left out by a sparse checkout");
  }
  const have = (p: string): boolean => read.has(p) || state.unread.has(p);
  return [...state.unread]
    .filter(([p]) => {
      const beside = (name: string): boolean => have(p.slice(0, p.length - baseOf(p).length) + name);
      // go.mod names the modules; bun.lock is the text form of bun.lockb.
      if (baseOf(p) === "go.sum") return !beside("go.mod");
      if (baseOf(p) === "bun.lockb") return !beside("bun.lock");
      return true;
    })
    .map(([path, reason]) => ({ path, reason }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

/** Tracked paths a sparse checkout keeps out of the work tree. */
function sparseFiles(root: string): string[] {
  try {
    return git(root, ["ls-files", "-z", "-t", "--cached"])
      .split("\0")
      .filter((l) => l.startsWith("S "))
      .map((l) => l.slice(2));
  } catch {
    return [];
  }
}

function stripSlashes(g: string): string {
  return g.replace(/^\.\//, "").replace(/^\/+/, "").replace(/\/+$/, "");
}

function isExcluded(excludes: readonly GlobMatcher[], path: string, isDir: boolean): boolean {
  for (const re of excludes) {
    if (re.test(path)) return true;
    if (isDir && re.test(path + "/")) return true;
  }
  return false;
}

/** @param dir directory relative to the root ("" for the root) */
function walk(state: WalkState, dir: string, inherited: readonly GitignoreRule[], mode: WalkMode): void {
  const absDir = dir === "" ? state.rootReal : join(state.rootReal, ...dir.split("/"));
  if (!isInside(state.rootReal, absDir)) return;
  let rules = inherited;
  if (!mode.ignored && !mode.skip) {
    const local = readGitignore(absDir, dir);
    if (local.length > 0) rules = [...inherited, ...local];
  }
  let entries;
  try {
    entries = readdirSync(absDir, { withFileTypes: true });
  } catch (e) {
    state.log(`discover: cannot read directory ${dir || "."}: ${(e as Error).message}`);
    return;
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const ent of entries) {
    const name = ent.name;
    if (name === "" || name === "." || name === ".." || name.includes("/") || name.includes("\\")) continue;
    const rel = dir === "" ? name : dir + "/" + name;
    const abs = join(absDir, name);
    if (!isInside(state.rootReal, abs)) continue;
    let st;
    try {
      st = lstatSync(abs);
    } catch {
      continue;
    }
    const excluded = mode.excluded === true || (!st.isSymbolicLink() && isExcluded(state.excludes, rel, st.isDirectory()));
    if (st.isDirectory()) {
      if (excluded && !mode.excluded) state.stats.excluded++;
      const next: WalkMode = { ...mode, excluded };
      if (mode.skip === "lockfiles") {
        if (!SKIP_DIRS.has(name) || LOCKFILE_SKIP_DIRS.has(name)) walk(state, rel, rules, next);
      } else if (mode.skip === "tracked" || SKIP_DIRS.has(name)) {
        // Committed content in build, vendor, dist, ... is still a leak risk,
        // and a committed lockfile there still names real dependencies.
        if (!TRACKED_SKIP_DIRS.has(name) && !mode.skip) continue;
        // git lists a submodule as one path and says nothing about its files.
        const submodule = state.tracked?.has(rel) === true;
        if (state.trackedDirs.has(rel)) walk(state, rel, rules, { ignored: false, skip: "tracked", excluded });
        else if (submodule || (!state.tracked && LOCKFILE_SKIP_DIRS.has(name))) walk(state, rel, rules, { ignored: false, skip: "lockfiles", excluded });
        if (!mode.skip && !excluded && !state.trackedDirs.has(rel)) state.stats.skipDirs++;
      } else {
        next.ignored = mode.ignored || isGitignored(rules, rel, true);
        walk(state, rel, rules, next);
      }
      continue;
    }
    if (!st.isFile() && !st.isSymbolicLink()) continue;

    const lockfile = isLockfilePath(rel);
    const anyLockfile = lockfile || isUnsupportedLockfileName(name);
    const isTracked = state.tracked?.has(rel) === true;
    // Git ignores .gitignore for files it tracks, and so does this.
    const ignored = !isTracked && (mode.ignored || isGitignored(rules, rel, false));
    const manifest = !mode.skip && !ignored && isManifestName(name);
    if (mode.skip === "tracked" && !isTracked) {
      if (st.isSymbolicLink()) state.stats.symlinks++;
      continue;
    }
    if (mode.skip === "lockfiles" && !anyLockfile) continue;
    if (excluded) {
      if (!mode.excluded) state.stats.excluded++;
      // An excluded file that is also gitignored and untracked is build output, not part of the repository.
      if (anyLockfile && (!state.tracked || !ignored)) state.unread.set(rel, "excluded by policy");
      if (manifest && st.isFile()) withhold(state, rel, abs, "excluded by policy");
      else if (manifest) state.manifestLinks.push({ path: rel, abs });
      continue;
    }
    if (st.isSymbolicLink()) {
      state.log(`discover: skipped symlink ${rel}`);
      state.stats.symlinks++;
      if (lockfile || (anyLockfile && !mode.ignored)) state.links.push({ path: rel, abs });
      if (manifest) state.manifestLinks.push({ path: rel, abs });
      continue;
    }
    if (!mode.skip && !lockfile && ignored) {
      state.stats.gitignored++;
      continue;
    }
    if (anyLockfile && !lockfile) state.unread.set(rel, "this lockfile format is not supported");
    if (st.size > (lockfile ? MAX_LOCKFILE_BYTES : MAX_FILE_BYTES)) {
      state.log(`discover: skipped ${rel} (${st.size} bytes, over the size limit)`);
      state.stats.tooLarge++;
      if (lockfile) state.unread.set(rel, "over the size limit");
      if (manifest) withhold(state, rel, abs, "over the size limit");
      continue;
    }
    if (looksBinary(abs)) {
      state.log(`discover: skipped binary file ${rel}`);
      state.stats.binary++;
      if (lockfile) state.unread.set(rel, "unreadable, or not UTF-8 text");
      if (manifest) withhold(state, rel, abs, "not UTF-8 text");
      continue;
    }
    const sf = makeSourceFile(rel, abs, st.size);
    if (mode.skip) sf.inSkipDir = true;
    state.out.push(sf);
  }
}

function readGitignore(absDir: string, dir: string): GitignoreRule[] {
  const file = join(absDir, ".gitignore");
  try {
    const st = lstatSync(file);
    if (!st.isFile() || st.size > 1024 * 1024) return [];
    return parseGitignore(readFileSync(file, "utf8"), dir);
  } catch {
    return [];
  }
}

function isInside(rootReal: string, abs: string): boolean {
  const r = relative(rootReal, abs);
  if (r === "") return true;
  return r !== ".." && !r.startsWith(".." + sep) && !isAbsolute(r);
}

/** True when a NUL byte appears in the first 8 KiB. Unreadable files count as binary. */
export function looksBinary(abs: string): boolean {
  let fd: number | undefined;
  try {
    fd = openSync(abs, "r");
    const buf = Buffer.alloc(BINARY_PROBE_BYTES);
    const n = readSync(fd, buf, 0, BINARY_PROBE_BYTES, 0);
    return buf.subarray(0, n).includes(0);
  } catch {
    return true;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function makeSourceFile(path: string, absPath: string, size: number): SourceFile & { inSkipDir?: boolean } {
  let cache: string | undefined;
  return {
    path,
    absPath,
    size,
    read(): string {
      if (cache === undefined) cache = readFileSync(absPath, "utf8");
      return cache;
    },
  };
}
