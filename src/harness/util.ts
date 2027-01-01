// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Small helpers shared by the harness modules.

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { devNull } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { NOT_ATTEMPTED } from "../scan.js";
import { discoverFiles, gitHead } from "../discover.js";
import type { Policy } from "../policy.js";
import { sameFamily } from "../sca/manifests.js";
import { canonicalJson, sha256 } from "../hash.js";
import { writeFileNoFollow } from "../safefs.js";
import { affectedVersions, type Finding, type FindingKind, type ScannerCoverage } from "../model.js";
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

/** The scanners whose reading of a file decides whether a finding of `kind` in it is seen. License findings need sca to read the lockfile. */
function readersOf(kind: string): string[] {
  const id = scannerForKind(kind);
  return id === null ? [] : id === "license" ? ["license", "sca"] : [id];
}

/** What stands for the part of `path` that was left out for findings of `kind`: undefined when nothing was, null when that is not known. */
export function leftOut(kind: string, path: string | undefined, coverage: readonly ScannerCoverage[]): string | null | undefined {
  const files = readersOf(kind).flatMap((id) => coverage.find((c) => c.scanner === id)?.incompleteFiles ?? []);
  const f = files.find((x) => x.path === path);
  return f === undefined ? undefined : (f.sha256 ?? null);
}

/**
 * Whether a scan examined the place of a finding it does not report, so that
 * something can be said about it; judgeGone() in gone.ts says what. The scanner
 * has to have run in full, and has to have read all of the file, or have left
 * out the same part as when the finding was last seen (`before`, from
 * leftOut). For a file that no longer exists, set `gone`.
 */
export function settled(kind: string, path: string | undefined, coverage: readonly ScannerCoverage[], opts: { gone: boolean; before?: string | null | undefined }): boolean {
  const left = leftOut(kind, path, coverage);
  if (left !== undefined && (left === null || left !== opts.before)) return false;
  if (opts.gone && path !== undefined && (kind === "dependency" || kind === "license")) {
    const sca = coverage.find((c) => c.scanner === "sca");
    // The manifest beside a deleted lockfile still installs something, and nothing says what.
    if ((sca?.incompleteFiles ?? []).some((f) => posixDirname(f.path) === posixDirname(path) && sameFamily(path, f.path))) return false;
    // Without a lockfile left there is nothing for sca to do.
    if (kind === "dependency" && sca?.status === "skipped" && !NOT_ATTEMPTED.has(sca.detail ?? "")) return true;
  }
  return kindFullyCovered(kind, coverage);
}

/**
 * True when `path` was examined in full in the later scan even though its
 * scanner reports partial coverage: the only gaps are files that the earlier
 * scan could not check either, with the same content, and `path` is not one of
 * them. So nothing can have moved out of sight between the two.
 */
export function gapsElsewhere(kind: string, path: string, before: readonly ScannerCoverage[], after: readonly ScannerCoverage[]): boolean {
  const id = scannerForKind(kind);
  const gaps = after.find((c) => c.scanner === id && c.status === "partial")?.notRead;
  const known = new Map((before.find((c) => c.scanner === id && c.status === "partial")?.notRead ?? []).map((g) => [g.path, g]));
  if (!gaps || gaps.length === 0) return false;
  return gaps.every((g) => g.path !== path && g.sha256 !== undefined && g.sha256 === known.get(g.path)?.sha256 && g.reason === known.get(g.path)?.reason);
}

export { gitHead };

export function findingPath(f: Finding): string | undefined {
  return f.location?.path ?? f.package?.manifest;
}

export function findingRef(f: Finding): RoutineFindingRef {
  const ref: RoutineFindingRef = { fingerprint: f.fingerprint, ruleId: f.ruleId, kind: f.kind, severity: f.severity };
  const p = findingPath(f);
  if (p !== undefined) ref.path = p;
  if (f.exploited) ref.exploited = true;
  if (f.package) ref.package = `${f.package.ecosystem}/${f.package.name}@${affectedVersions(f.package).map((v) => v.version).join(", ")}`;
  return ref;
}

/** Tells whether a scan of `root` takes a path up at all. The files are listed at the first question. */
export function discovery(root: string, policy: Policy): (path: string) => boolean {
  let found: Set<string> | undefined;
  return (path) => (found ??= new Set(discoverFiles(root, policy).map((f) => f.path))).has(path);
}

/** True when `sha` is a full commit id that the repository has. */
export function isCommit(root: string, sha: string): boolean {
  return /^[0-9a-f]{40,64}$/.test(sha) && git(root, ["cat-file", "-e", `${sha}^{commit}`]) !== null;
}

/**
 * Overrides that switch off every clean, smudge and process filter named in a
 * list of git configuration keys. git runs such a filter for a changed file
 * even in "git diff". An empty command means "no filter".
 */
export function driverOverrides(names: readonly string[]): (readonly [string, string])[] {
  const filters = new Set<string>();
  for (const n of names) {
    const m = /^filter\.([\s\S]+)\.[a-z]+$/i.exec(n);
    if (m) filters.add(m[1]!);
  }
  return [...filters].flatMap((f) => [
    [`filter.${f}.clean`, ""],
    [`filter.${f}.smudge`, ""],
    [`filter.${f}.process`, ""],
    [`filter.${f}.required`, "false"],
  ] as const);
}

/**
 * Environment entries that make git show objects as they are. refs/replace and
 * info/grafts let a repository show other content for a commit than a push
 * would send. `nowhere` is a directory without a file named "no-grafts".
 */
export function plainHistory(nowhere: string): NodeJS.ProcessEnv {
  return { GIT_NO_REPLACE_OBJECTS: "1", GIT_GRAFT_FILE: join(nowhere, "no-grafts") };
}

/** Adds configuration entries through GIT_CONFIG_*, after any the caller already set, so they win over every file. */
export function withGitConfig(env: NodeJS.ProcessEnv, entries: readonly (readonly [string, string])[]): NodeJS.ProcessEnv {
  const n = Number(env["GIT_CONFIG_COUNT"] ?? "0");
  const start = Number.isInteger(n) && n > 0 ? n : 0;
  const out: NodeJS.ProcessEnv = { ...env, GIT_CONFIG_COUNT: String(start + entries.length) };
  entries.forEach(([k, v], i) => {
    out[`GIT_CONFIG_KEY_${start + i}`] = k;
    out[`GIT_CONFIG_VALUE_${start + i}`] = v;
  });
  return out;
}

/** Runs git with a fixed argument list (no shell). Returns stdout or null on any failure. */
export function git(root: string, args: string[]): string | null {
  // The repository is untrusted: never let its config start an fsmonitor, hooks or filters.
  const exec = (a: string[], env: NodeJS.ProcessEnv): string => execFileSync("git", ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "safe.bareRepository=explicit", ...a], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 15000, maxBuffer: 16 * 1024 * 1024, env });
  try {
    const env = { ...process.env, ...plainHistory(devNull) };
    const names = exec(["config", "--list", "--name-only", "-z"], env).split("\0");
    return exec(args, withGitConfig(env, driverOverrides(names)));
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
