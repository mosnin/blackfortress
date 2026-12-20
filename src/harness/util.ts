// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Small helpers shared by the harness modules.

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { canonicalJson, sha256 } from "../hash.js";
import { writeFileNoFollow } from "../safefs.js";
import type { Finding, FindingKind, ScannerCoverage } from "../model.js";
import type { RoutineFindingRef } from "./types.js";

/** Which scanner owns findings of a kind. Policy findings come from the policy engine, which always runs. */
export function scannerForKind(kind: FindingKind | string): string | null {
  switch (kind) {
    case "dependency":
      return "sca";
    case "secret":
      return "secrets";
    case "code":
      return "sast";
    case "config":
      return "config";
    case "license":
      return "license";
    default:
      return null;
  }
}

const COVERAGE_RANK: Record<ScannerCoverage["status"], number> = { ran: 3, partial: 2, skipped: 1, failed: 0 };

export function coverageRank(status: ScannerCoverage["status"] | undefined): number {
  return status === undefined ? -1 : COVERAGE_RANK[status];
}

/** True when every scanner that can produce `kind` ran fully. External scanners do not count. */
export function kindFullyCovered(kind: string, coverage: readonly ScannerCoverage[]): boolean {
  const id = scannerForKind(kind);
  if (id === null) return true;
  return coverage.some((c) => c.scanner === id && c.status === "ran");
}

export function findingPath(f: Finding): string | undefined {
  return f.location?.path ?? f.package?.manifest;
}

export function findingRef(f: Finding): RoutineFindingRef {
  const ref: RoutineFindingRef = { fingerprint: f.fingerprint, ruleId: f.ruleId, kind: f.kind, severity: f.severity };
  const p = findingPath(f);
  if (p !== undefined) ref.path = p;
  if (f.package) ref.package = `${f.package.ecosystem}/${f.package.name}@${f.package.version}`;
  return ref;
}

/** git HEAD of `root`, or null when git or the repository is not available. Never guessed. */
export function gitHead(root: string): string | null {
  const out = git(root, ["rev-parse", "--verify", "HEAD"]);
  return out !== null && /^[0-9a-f]{40,64}$/.test(out.trim()) ? out.trim() : null;
}

/** Runs git with a fixed argument list (no shell). Returns stdout or null on any failure. */
export function git(root: string, args: string[]): string | null {
  try {
    // The repository is untrusted: never let its config start an fsmonitor or hooks.
    return execFileSync("git", ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", ...args], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 15000, maxBuffer: 16 * 1024 * 1024 });
  } catch {
    return null;
  }
}

/** Adds a self hash: sha256 of the canonical JSON of the document with `sha256` set to "". */
export function sealDocument<T extends { sha256: string }>(doc: T): T {
  const copy = { ...doc, sha256: "" };
  copy.sha256 = sha256(canonicalJson(copy));
  return copy;
}

/** Checks a document sealed by sealDocument. */
export function documentHashValid(doc: unknown): boolean {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return false;
  const d = doc as Record<string, unknown>;
  if (typeof d["sha256"] !== "string") return false;
  return sha256(canonicalJson({ ...d, sha256: "" })) === d["sha256"];
}

/**
 * Writes through a random, exclusively created temporary file and a rename so a
 * reader never sees half a file. Every directory from `root` down to the file
 * must be a real directory: a symlink planted by the repository (for example
 * `.blackfortress -> ../elsewhere`) makes the write fail instead of escaping.
 */
export function writeFileAtomic(path: string, text: string, root: string): void {
  writeFileNoFollow(path, text, { root });
}

export function readJson(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8"));
}

export function resolveInside(root: string, p: string): string {
  return isAbsolute(p) ? p : resolve(root, p);
}

/** Path relative to root with POSIX separators, or the absolute path when it is outside root. */
export function displayPath(root: string, abs: string): string {
  const rel = relative(root, abs);
  if (rel === "") return ".";
  if (rel.startsWith("..") || isAbsolute(rel)) return abs;
  return rel.split(sep).join("/");
}

export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function exists(root: string, rel: string): boolean {
  return existsSync(join(root, rel));
}

export function posixDirname(p: string): string {
  const i = p.lastIndexOf("/");
  return i < 0 ? "." : p.slice(0, i);
}

export function posixJoin(dir: string, name: string): string {
  return dir === "." || dir === "" ? name : `${dir}/${name}`;
}

/** Markdown-safe single line: no pipes, no newlines, bounded length. */
export function mdCell(s: string, max = 160): string {
  const one = s
    .replace(/[\r\n]+/g, " ")
    .replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "?")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "'");
  return one.length > max ? one.slice(0, max - 3) + "..." : one;
}

/** Canonical JSON plus a trailing newline, the on-disk form of every sealed document. */
export function canonicalJsonLine(value: unknown): string {
  return canonicalJson(value) + "\n";
}
