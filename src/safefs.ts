// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Filesystem writes that a scanned repository cannot redirect. The scanned
// tree is untrusted: it may contain a `.blackfortress` symlink pointing
// elsewhere, or a planted temp file name that is a symlink to a victim file.
// Every state write goes through here:
//   - each path component from the trusted root down to the target directory
//     is checked with lstat and must be a real directory, never a symlink;
//   - temp files get a random name and are opened with O_CREAT | O_EXCL |
//     O_NOFOLLOW, so a pre-planted name fails instead of being followed;
//   - the final rename replaces a directory entry and never follows it.
// Also home for the per-user cache directory, which must never live inside a
// scanned repository.

import { randomBytes } from "node:crypto";
import { closeSync, constants, lstatSync, mkdirSync, openSync, renameSync, unlinkSync, writeSync, type Stats } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

export class UnsafePathError extends Error {
  readonly code = "BF_UNSAFE_PATH";
  constructor(message: string) {
    super(message);
    this.name = "UnsafePathError";
  }
}

/** True when `child` is `parent` or below it (lexically, after resolve). */
export function isInside(parent: string, child: string): boolean {
  const rel = relative(resolve(parent), resolve(child));
  return rel === "" || (!rel.startsWith(".." + sep) && rel !== ".." && !isAbsolute(rel));
}

function lstatOrNull(p: string): Stats | null {
  try {
    return lstatSync(p);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw e;
  }
}

/**
 * Creates `dir` (and missing parents below `root`) without ever following a
 * symlink below `root`. Throws UnsafePathError when `dir` is outside `root` or
 * any existing component below `root` is a symlink or not a directory. `root`
 * itself is trusted as given.
 */
export function ensureDirNoFollow(root: string, dir: string, mode = 0o755): void {
  const absRoot = resolve(root);
  const absDir = resolve(dir);
  if (!isInside(absRoot, absDir)) throw new UnsafePathError(`${absDir} is outside ${absRoot}`);
  const rel = relative(absRoot, absDir);
  let cur = absRoot;
  for (const part of rel === "" ? [] : rel.split(sep)) {
    cur = join(cur, part);
    const st = lstatOrNull(cur);
    if (st === null) {
      try {
        mkdirSync(cur, { mode });
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      }
      const again = lstatSync(cur);
      if (again.isSymbolicLink() || !again.isDirectory()) throw new UnsafePathError(`${cur} is not a real directory`);
      continue;
    }
    if (st.isSymbolicLink()) throw new UnsafePathError(`refusing to write through symlink ${cur}`);
    if (!st.isDirectory()) throw new UnsafePathError(`${cur} is not a directory`);
  }
}

/** Throws when any existing component of `path` below `root` is a symlink. Missing components are fine. */
export function assertNoSymlinkBelow(root: string, path: string): void {
  const absRoot = resolve(root);
  const abs = resolve(path);
  if (!isInside(absRoot, abs)) throw new UnsafePathError(`${abs} is outside ${absRoot}`);
  const rel = relative(absRoot, abs);
  let cur = absRoot;
  for (const part of rel === "" ? [] : rel.split(sep)) {
    cur = join(cur, part);
    const st = lstatOrNull(cur);
    if (st === null) return;
    if (st.isSymbolicLink()) throw new UnsafePathError(`refusing to use symlink ${cur}`);
  }
}

const O_NOFOLLOW = constants.O_NOFOLLOW ?? 0;

/**
 * Atomic write: random temp name opened with O_EXCL | O_NOFOLLOW in the target
 * directory, then rename over the target. With `root`, every directory from
 * `root` down is created or checked without following symlinks, and the
 * target must be inside `root`. A symlink already at the target path is
 * replaced, never followed.
 */
export function writeFileNoFollow(path: string, data: string, opts: { root?: string; mode?: number; dirMode?: number } = {}): void {
  const abs = resolve(path);
  const dir = dirname(abs);
  if (opts.root !== undefined) ensureDirNoFollow(opts.root, dir, opts.dirMode ?? 0o755);
  else mkdirSync(dir, { recursive: true, mode: opts.dirMode ?? 0o755 });
  const tmp = join(dir, `.${basename(abs)}.${randomBytes(8).toString("hex")}.tmp`);
  const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW, opts.mode ?? 0o644);
  try {
    writeSync(fd, data);
  } catch (e) {
    closeSync(fd);
    try {
      unlinkSync(tmp);
    } catch {
      // best effort
    }
    throw e;
  }
  closeSync(fd);
  try {
    renameSync(tmp, abs);
  } catch (e) {
    try {
      unlinkSync(tmp);
    } catch {
      // best effort
    }
    throw e;
  }
}

/**
 * The per-user cache directory: BF_CACHE_DIR when set, else
 * $XDG_CACHE_HOME/blackfortress, else ~/.cache/blackfortress, else a
 * uid-named directory under the system temp directory. Never inside a
 * scanned repository.
 */
export function defaultCacheDir(env: NodeJS.ProcessEnv = process.env): string {
  const explicit = env["BF_CACHE_DIR"];
  if (explicit && explicit.length > 0) return resolve(explicit);
  const xdg = env["XDG_CACHE_HOME"];
  if (xdg && isAbsolute(xdg)) return join(xdg, "blackfortress");
  let home = "";
  try {
    home = homedir();
  } catch {
    home = "";
  }
  if (home && isAbsolute(home)) return join(home, ".cache", "blackfortress");
  const uid = typeof process.getuid === "function" ? String(process.getuid()) : "user";
  return join(tmpdir(), `blackfortress-cache-${uid}`);
}

/**
 * Creates the cache directory with mode 0700 when missing and checks that it
 * is a real directory (not a symlink) owned by the current user where uids
 * exist. Returns false when it is not safe to use.
 */
export function prepareCacheDir(dir: string): boolean {
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const st = lstatSync(dir);
    if (st.isSymbolicLink() || !st.isDirectory()) return false;
    if (typeof process.getuid === "function" && st.uid !== process.getuid()) return false;
    return true;
  } catch {
    return false;
  }
}
