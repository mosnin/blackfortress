// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Root confinement for the MCP server. Every path a tool receives must resolve,
// after following symlinks, to a directory inside one of the allowed roots.

import { realpathSync, statSync } from "node:fs";
import { delimiter, isAbsolute, relative, resolve, sep } from "node:path";

export const ALLOWED_ROOTS_ENV = "BF_ALLOWED_ROOTS";

export class RootError extends Error {}

/**
 * Allowed roots from BF_ALLOWED_ROOTS (separated by the platform path list
 * delimiter, ":" on POSIX) or else the working directory. Entries that do not
 * exist are dropped; at least one must remain.
 */
export function allowedRootsFromEnv(env: NodeJS.ProcessEnv = process.env, cwd: string = process.cwd()): string[] {
  const raw = env[ALLOWED_ROOTS_ENV];
  const entries = raw && raw.trim().length > 0 ? raw.split(delimiter).filter((s) => s.trim().length > 0) : [cwd];
  const out: string[] = [];
  for (const e of entries) {
    try {
      const real = realpathSync(resolve(cwd, e.trim()));
      if (statSync(real).isDirectory() && !out.includes(real)) out.push(real);
    } catch {
      // A root that does not exist cannot contain anything.
    }
  }
  if (out.length === 0) throw new RootError(`none of the allowed roots exist (${ALLOWED_ROOTS_ENV}=${raw ?? ""})`);
  return out;
}

/** True when `child` is `parent` or below it. Both must be absolute and normalized. */
export function isInside(parent: string, child: string): boolean {
  if (child === parent) return true;
  const rel = relative(parent, child);
  return rel.length > 0 && !rel.startsWith(".." + sep) && rel !== ".." && !isAbsolute(rel);
}

/**
 * Resolves `input` (absolute, or relative to the first allowed root) to a real
 * directory inside an allowed root. Undefined or empty input means the first
 * root. Throws RootError otherwise.
 */
export function resolveAllowedDir(roots: readonly string[], input?: string): string {
  const first = roots[0];
  if (first === undefined) throw new RootError("no allowed roots configured");
  if (input === undefined || input === "") return first;
  if (input.includes("\u0000")) throw new RootError("path contains a NUL character");
  const candidate = resolve(first, input);
  let real: string;
  try {
    real = realpathSync(candidate);
  } catch {
    throw new RootError(`path does not exist: ${input}`);
  }
  if (!roots.some((r) => isInside(r, real))) {
    throw new RootError(`path is outside the allowed roots: ${input}`);
  }
  if (!statSync(real).isDirectory()) throw new RootError(`path is not a directory: ${input}`);
  return real;
}
