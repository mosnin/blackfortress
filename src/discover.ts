// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// File discovery. Walks the scan root without following symlinks, honours
// built-in skip directories, policy excludes and .gitignore files (root and
// nested), and drops oversized and binary files. Lockfiles are always kept,
// even when a .gitignore would hide them, because dependency risk lives there.

import { closeSync, lstatSync, openSync, readFileSync, readSync, readdirSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { execFileSync } from "node:child_process";
import type { NotScannedCounts, SourceFile } from "./model.js";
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
  "composer.lock",
]);

/** True for file names the SCA parsers read. */
export function isLockfileName(name: string): boolean {
  if (LOCKFILE_NAMES.has(name)) return true;
  return /^(?:[\w.-]*[-_.])?requirements(?:[-_.][\w.-]*)?\.txt$/i.test(name);
}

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
  /**
   * Git-tracked paths (relative POSIX). Tracked files under SKIP_DIRS are
   * returned with `inSkipDir: true`. Defaults to asking git; pass null to
   * skip that (no git, or a test).
   */
  tracked?: ReadonlySet<string> | null;
}

/** Skip directories whose tracked files are still handed out (flagged inSkipDir). .git never is. */
const TRACKED_SKIP_DIRS: ReadonlySet<string> = new Set([...SKIP_DIRS].filter((d) => d !== ".git"));

interface WalkState {
  rootReal: string;
  excludes: GlobMatcher[];
  out: SourceFile[];
  log: (message: string) => void;
  stats: NotScannedCounts;
  /** Tracked files and every directory that holds one. */
  tracked: ReadonlySet<string> | null;
  trackedDirs: ReadonlySet<string>;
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
    const out = execFileSync("git", ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "ls-files", "-z", "--cached"], {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 15000,
      maxBuffer: 256 * 1024 * 1024,
    });
    return new Set(out.split("\0").filter((p) => p.length > 0));
  } catch {
    return null;
  }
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
  };
  walk(state, "", [], false, false);
  state.out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return state.out;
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

/**
 * @param dir directory relative to the root ("" for the root)
 * @param lockfilesOnly true inside a gitignored directory: only lockfiles are collected there
 * @param trackedOnly true inside a SKIP_DIRS directory: only git-tracked files are collected, flagged inSkipDir
 */
function walk(state: WalkState, dir: string, inherited: readonly GitignoreRule[], lockfilesOnly: boolean, trackedOnly: boolean): void {
  const absDir = dir === "" ? state.rootReal : join(state.rootReal, ...dir.split("/"));
  if (!isInside(state.rootReal, absDir)) return;
  let rules = inherited;
  if (!lockfilesOnly && !trackedOnly) {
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
    if (st.isSymbolicLink()) {
      state.log(`discover: skipped symlink ${rel}`);
      state.stats.symlinks++;
      continue;
    }
    if (st.isDirectory()) {
      if (isExcluded(state.excludes, rel, true)) {
        state.stats.excluded++;
        continue;
      }
      if (trackedOnly || SKIP_DIRS.has(name)) {
        // Committed content in build, vendor, dist, ... is still a leak risk.
        if (TRACKED_SKIP_DIRS.has(name) || trackedOnly) {
          if (state.trackedDirs.has(rel)) walk(state, rel, rules, false, true);
          else if (!trackedOnly && name !== ".git") state.stats.skipDirs++;
        }
        continue;
      }
      const ignored = lockfilesOnly || isGitignored(rules, rel, true);
      walk(state, rel, rules, ignored, false);
      continue;
    }
    if (!st.isFile()) continue;
    if (isExcluded(state.excludes, rel, false)) {
      state.stats.excluded++;
      continue;
    }
    if (trackedOnly) {
      if (!state.tracked?.has(rel)) continue;
    } else {
      const lockfile = isLockfileName(name);
      if (lockfilesOnly && !lockfile) {
        state.stats.gitignored++;
        continue;
      }
      if (!lockfile && isGitignored(rules, rel, false)) {
        state.stats.gitignored++;
        continue;
      }
    }
    const limit = isLockfileName(name) && !trackedOnly ? MAX_LOCKFILE_BYTES : MAX_FILE_BYTES;
    if (st.size > limit) {
      state.log(`discover: skipped ${rel} (${st.size} bytes, over the size limit)`);
      state.stats.tooLarge++;
      continue;
    }
    if (looksBinary(abs)) {
      state.log(`discover: skipped binary file ${rel}`);
      state.stats.binary++;
      continue;
    }
    const sf = makeSourceFile(rel, abs, st.size);
    if (trackedOnly) sf.inSkipDir = true;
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
