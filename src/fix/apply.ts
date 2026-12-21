// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Applies one fix group to one lockfile inside the isolated work tree, with
// the smallest change first: raise what the project declares, let the
// lockfile move within existing ranges, and only then add version-scoped
// overrides. The work tree is scanned again after each step to see what is left.

import { basename } from "node:path";
import { compareSemver, sameLine } from "../sca/version.js";
import { EditError } from "./jsonedit.js";
import { describeBroken, edgeMoves, newlyBroken, npmReach, pruneNpmLock, prunePnpmLock, readLock } from "./lock.js";
import { ManifestError, openRange, overridesPlace, planDeclarations, npmOverrides, planExistingOverrides, planLineHolds, planNewOverrides, ProjectFiles } from "./manifests.js";
import type { PackageManager, Tool } from "./pm.js";
import { lineStart, rangeFloor } from "./range.js";
import type { Target } from "./select.js";
import type { ManifestEdit } from "./types.js";

/**
 * Where declared dependencies go, always on their own release line: the
 * smallest fixed version, the highest unaffected copy the lockfile already
 * has, or the newest release.
 */
export type Aim = "smallest" | "installed" | "newest";

export interface ApplyInput {
  pkg: string;
  target: Target;
  /** Lockfile path relative to the work tree. */
  lockPath: string;
  files: ProjectFiles;
  tool: Tool;
  pm: PackageManager;
  allowMajor: boolean;
  aim: Aim;
  /** Versions still affected in this lockfile, each with its target (undefined when none is published). */
  remaining: () => Promise<Map<string, string | undefined>>;
}

export type ApplyResult = { ok: true; edits: ManifestEdit[]; notes: string[] } | { ok: false; outcome: "skipped" | "rejected"; reason: string; edits: ManifestEdit[] };

export async function applyTarget(inp: ApplyInput): Promise<ApplyResult> {
  const { files, pkg, target, pm, tool, lockPath } = inp;
  const notes: string[] = [];
  const fail = (outcome: "skipped" | "rejected", reason: string): ApplyResult => ({ ok: false, outcome, reason: `${lockPath}: ${reason}`, edits: files.edits });
  const readLockText = (): string => {
    const t = files.read(lockPath);
    if (t === null) throw new ManifestError(`${lockPath} is missing`);
    return t;
  };
  const model = (): ReturnType<typeof readLock> => readLock(target.manager, basename(lockPath), readLockText());
  // npm can apply a change to some edges only on a later pass over the lockfile
  // it just wrote. The result counts only once another pass leaves it alone.
  const npmSettle = async (): Promise<string | null> => {
    let last = "";
    for (let i = 0; i < 4; i++) {
      const err = await pm.lock();
      if (err) return err;
      const now = readLockText();
      if (now === last) return null;
      last = now;
    }
    return "npm keeps changing the lockfile on every run, so the result would not be stable";
  };
  const base = model();
  const relockOnce = async (versions: Iterable<string>): Promise<string | null> => {
    if (target.manager === "pnpm") {
      files.write(lockPath, prunePnpmLock(readLockText(), pkg, versions));
      return pm.lock();
    }
    files.write(lockPath, pruneNpmLock(readLockText(), pkg, new Set(versions)));
    const err = await npmSettle();
    if (err) return err;
    const broken = (): ReturnType<typeof newlyBroken> => newlyBroken(base, model(), npmOverrides(files)).filter((e) => !e.peer);
    let left = broken();
    if (left.length === 0) return null;
    // npm did not look at those dependents. Make them reachable, resolve, and take that out again.
    const reach = npmReach(readLockText(), left.map((e) => e.at!));
    if (reach.size > 0) {
      const restore = files.transient([...reach].map(([name, version]) => ({ file: files.path("package.json"), at: `dependencies > ${name}`, from: null, to: version })));
      let failed: string | null;
      try {
        failed = await npmSettle();
      } finally {
        restore();
      }
      if (failed) return failed;
      const again = await npmSettle();
      if (again) return again;
      left = broken();
    }
    return left.length === 0 ? null : `npm leaves dependencies unresolved after the update: ${left.slice(0, 3).map(describeBroken).join("; ")}`;
  };
  const crossed = (): ReturnType<typeof edgeMoves>["crossed"] => (inp.allowMajor ? [] : edgeMoves(base, model(), pkg, new Set(target.versions.keys())).crossed);
  // npm takes the newest version a range allows. An open range (">=1.0.0")
  // reaches into the next release line, so the move is made once more with
  // everything held on its own line for the time being. The lockfile keeps it.
  const relock = async (versions: Iterable<string>): Promise<string | null> => {
    const list = [...versions];
    const lockBefore = readLockText();
    const err = await relockOnce(list);
    if (err || target.manager === "pnpm" || crossed().length === 0) return err;
    files.write(lockPath, lockBefore);
    const restoreDeclared = files.transient(planLineHolds(files, base, pkg, target.versions));
    let held: string | null;
    try {
      const place = overridesPlace(files, "npm", tool.major, tool.minor);
      const restore = files.transient(planNewOverrides({ place, manager: "npm", pkg, targets: target.versions, files, installed: [...(base.packages.get(pkg) ?? [])] }));
      try {
        held = await relockOnce(list);
      } finally {
        restore();
      }
    } finally {
      restoreDeclared();
    }
    if (held) return held;
    const settled = await npmSettle();
    if (settled) return settled;
    const c = crossed();
    return c.length === 0 ? null : `the ranges that ask for ${pkg} lead ${c[0]!.was} across a breaking release line (${c[0]!.now.join(", ")}); pass --allow-major to accept that`;
  };

  // pnpm: moves every copy in `to` to its target (or to a fine copy above it
  // that is already installed) with overrides that
  // are taken out again. What the declared ranges allow stays there, and
  // nothing else in the lockfile moves; "pnpm update" would also refresh
  // unrelated packages. False when this project has no place for overrides.
  const settle = async (to: ReadonlyMap<string, string>): Promise<string | null | false> => {
    let place;
    try {
      place = overridesPlace(files, target.manager, tool.major, tool.minor);
    } catch (e) {
      if (e instanceof ManifestError) return false;
      throw e;
    }
    const held = async (hold: "exact" | "line"): Promise<string | null> => {
      const restore = files.transient(planNewOverrides({ place, manager: target.manager, pkg, targets: to, files, installed: [...(base.packages.get(pkg) ?? [])], hold }));
      try {
        return await relock(to.keys());
      } finally {
        restore();
      }
    };
    let err = await held("exact");
    // The version an advisory calls fixed is not always published; a later one on the line will do.
    if (err?.includes("NO_MATCHING_VERSION")) err = await held("line");
    return err ?? (await pm.lock());
  };

  try {
    // Step 1: declarations and overrides the project already has.
    let todo = new Map<string, string>(target.versions);
    const start = base;
    const raise = (installed: Iterable<string>): void => {
      const fine = [...installed].filter((v) => !target.versions.has(v)).sort(compareSemver);
      for (const [version, to] of todo) {
        const best = fine.filter((v) => sameLine(v, to) && compareSemver(v, to) > 0).pop();
        if (best !== undefined) todo.set(version, best);
      }
    };
    if (inp.aim === "installed") raise(start.packages.get(pkg) ?? []);
    if (inp.aim === "newest") {
      const plan = planDeclarations(files, start, pkg, (locked) => (locked === undefined ? undefined : todo.get(locked)));
      if (plan.edits.length === 0 || plan.problems.length > 0) return fail("rejected", `${pkg} is not declared by this project, so no newer release of it was tried`);
      const lockBefore = readLockText();
      const highest = [...todo.values()].reduce((a, b) => (compareSemver(b, a) > 0 ? b : a));
      const restore = files.transient(plan.edits.map((e) => openRange(e, highest)));
      let err: string | null;
      let installed: string[];
      try {
        err = await relock(todo.keys());
        installed = err ? [] : [...(model().packages.get(pkg) ?? [])];
      } finally {
        restore();
        files.write(lockPath, lockBefore);
      }
      if (err) return fail("rejected", err);
      raise(installed);
    }
    const declared = planDeclarations(files, start, pkg, (locked) => (locked === undefined ? undefined : todo.get(locked)));
    const existing = planExistingOverrides(files, target.manager, pkg, todo);
    if (declared.problems.length > 0) return fail("skipped", declared.problems.join("; "));
    if (existing.problems.length > 0) return fail("skipped", existing.problems.join("; "));
    const edits = [...declared.edits, ...existing.edits];
    for (const e of edits) files.apply(e);
    // Step 2: move the lockfile, transitive copies within the ranges their parents allow.
    const settled = target.manager === "pnpm" && existing.edits.length === 0 ? await settle(todo) : false;
    if (typeof settled === "string") return fail("rejected", settled);
    if (settled === false && (edits.length > 0 || target.manager === "npm")) {
      const err = await relock(todo.keys());
      if (err) return fail("rejected", err);
    }
    let left = await inp.remaining();
    if (left.size > 0 && target.manager === "pnpm" && settled === false) {
      // No temporary overrides here: the project has its own, or no place for them.
      const before = readLockText();
      const err = await pm.refresh(pkg);
      if (err) return fail("rejected", err);
      const now = await inp.remaining();
      if ([...now.keys()].sort().join() === [...left.keys()].sort().join()) files.write(lockPath, before);
      left = now;
    }

    // Step 3: overrides scoped to the affected part of each release line.
    for (let round = 0; left.size > 0 && round < 4; round++) {
      todo = new Map();
      for (const [version, to] of left) {
        if (to === undefined) return fail("rejected", `after the update ${pkg} ${version} is installed, and it has an advisory without a published fix`);
        if (!inp.allowMajor && !sameLine(version, to)) return fail("skipped", `the fix for ${pkg} ${version} crosses a breaking release line (${to}); pass --allow-major to try it`);
        todo.set(version, to);
      }
      // An override must not meet a declared range that still reaches below the
      // fix: npm refuses that, and the declaration would be misleading.
      const reach = planDeclarations(files, model(), pkg, (_locked, range) => {
        const floor = rangeFloor(range);
        if (floor === null) return undefined;
        let best: string | undefined;
        for (const [v, to] of todo) {
          if (sameLine(floor, v) && compareSemver(floor, lineStart(v)) >= 0 && compareSemver(floor, to) < 0 && (best === undefined || compareSemver(to, best) > 0)) best = to;
        }
        return best;
      });
      if (reach.edits.length > 0) {
        for (const e of reach.edits) files.apply(e);
        const err = await relock(todo.keys());
        if (err) return fail("rejected", err);
        left = await inp.remaining();
        continue;
      }
      const place = overridesPlace(files, target.manager, tool.major, tool.minor);
      for (const e of planNewOverrides({ place, manager: target.manager, pkg, targets: todo, files, installed: [...(model().packages.get(pkg) ?? [])] })) files.apply(e);
      const err = await relock(todo.keys());
      if (err) return fail("rejected", err);
      left = await inp.remaining();
    }
    if (left.size > 0) return fail("rejected", `${pkg} ${[...left.keys()].join(", ")} could not be moved off its affected version${left.size === 1 ? "" : "s"}`);

    const frozen = await pm.checkFrozen();
    if (frozen) return fail("rejected", frozen);
    if (files.edits.some((e) => e.at.includes("overrides > ") && e.from === null)) notes.push(`An override was added for ${pkg} because the packages that depend on it do not allow the fixed version. Remove it once they do.`);
    return { ok: true, edits: files.edits, notes };
  } catch (e) {
    if (e instanceof EditError || e instanceof ManifestError) return fail("skipped", e.message);
    throw e;
  }
}
