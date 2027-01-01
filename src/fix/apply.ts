// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Applies updates of one or more packages to one lockfile inside the isolated
// work tree, with the smallest change first: raise what the project declares,
// let the lockfile move within existing ranges, and only then add
// version-scoped overrides. The work tree is scanned again after each step to
// see what is left. Several packages share the package manager runs, which
// are what takes the time in a large project.

import { basename } from "node:path";
import { compareSemver, sameLine } from "../sca/version.js";
import { EditError } from "./jsonedit.js";
import { describeBroken, edgeMoves, newlyBroken, npmReach, pruneNpmLock, prunePnpmLock, readLock, type EdgeMove } from "./lock.js";
import { ManifestError, openRange, overridesPlace, planDeclarations, npmOverrides, planExistingOverrides, planLineHolds, planNewOverrides, ProjectFiles } from "./manifests.js";
import type { PackageManager, Tool } from "./pm.js";
import { lineStart, rangeFloor } from "./range.js";
import type { Target } from "./select.js";
import type { ManifestEdit, NodeManager } from "./types.js";

/**
 * Where declared dependencies go, always on their own release line: the
 * smallest fixed version, the highest unaffected copy the lockfile already
 * has, or the newest release.
 */
export type Aim = "smallest" | "installed" | "newest";

export interface ApplyUnit {
  pkg: string;
  target: Target;
}

/** package -> affected version -> its target (undefined when none is published). */
export type Remaining = Map<string, Map<string, string | undefined>>;

export interface ApplyInput {
  /** At least one. Aims other than "smallest" take exactly one. */
  units: readonly ApplyUnit[];
  manager: NodeManager;
  /** Lockfile path relative to the work tree. */
  lockPath: string;
  files: ProjectFiles;
  tool: Tool;
  pm: PackageManager;
  allowMajor: boolean;
  aim: Aim;
  /** Versions of these packages that are still affected in this lockfile. */
  remaining: () => Promise<Remaining>;
}

export type ApplyResult =
  | { ok: true; edits: ManifestEdit[]; notes: string[] }
  /** `culprits`: the packages the failure is about, empty when that is not known. */
  | { ok: false; outcome: "skipped" | "rejected"; reason: string; edits: ManifestEdit[]; culprits: string[] };

/** An error inside npm itself, not one about the project. */
const NPM_CRASH = /npm error Cannot read propert(?:y|ies) .*of (?:null|undefined)/;

type Moves = Map<string, ReadonlyMap<string, string>>;

export async function applyTarget(inp: ApplyInput): Promise<ApplyResult> {
  const { files, units, manager, pm, tool, lockPath } = inp;
  const single = units.length === 1;
  const fail = (outcome: "skipped" | "rejected", reason: string, culprits: Iterable<string> = []): ApplyResult => ({ ok: false, outcome, reason: `${lockPath}: ${reason}`, edits: files.edits, culprits: [...new Set(culprits)] });
  const readLockText = (): string => {
    const t = files.read(lockPath);
    if (t === null) throw new ManifestError(`${lockPath} is missing`);
    return t;
  };
  const model = (): ReturnType<typeof readLock> => readLock(manager, basename(lockPath), readLockText());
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
  const installedAtBase = (pkg: string): string[] => [...(base.packages.get(pkg) ?? [])];
  const relockOnce = async (moves: Moves): Promise<string | null> => {
    const whole = readLockText();
    let text = whole;
    if (manager === "pnpm") {
      for (const [pkg, to] of moves) text = prunePnpmLock(text, pkg, to.keys());
      files.write(lockPath, text);
      return pm.lock();
    }
    for (const [pkg, to] of moves) text = pruneNpmLock(text, pkg, new Set(to.keys()));
    files.write(lockPath, text);
    let err = await npmSettle();
    // npm 10 crashes on a lockfile that lacks a package others there have as a
    // peer (vite beside vitest). It then gets the whole one: raised declarations
    // move the package as well, and what stays behind is caught by the caller.
    if (err && NPM_CRASH.test(err)) {
      files.write(lockPath, whole);
      err = await npmSettle();
    }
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
  const crossed = (): { unit: ApplyUnit; move: EdgeMove }[] => {
    if (inp.allowMajor) return [];
    const now = model();
    return units.flatMap((unit) => edgeMoves(base, now, unit.pkg, new Set(unit.target.versions.keys())).crossed.map((move) => ({ unit, move })));
  };
  // npm takes the newest version a range allows. An open range (">=1.0.0")
  // reaches into the next release line, so the move is made once more with
  // everything held on its own line for the time being. The lockfile keeps it.
  const relock = async (moves: Moves): Promise<string | null> => {
    const lockBefore = readLockText();
    const err = await relockOnce(moves);
    if (err || manager === "pnpm") return err;
    const over = [...new Set(crossed().map((c) => c.unit))];
    if (over.length === 0) return null;
    files.write(lockPath, lockBefore);
    const restoreDeclared = files.transient(over.flatMap((u) => planLineHolds(files, base, u.pkg, u.target.versions)));
    let held: string | null;
    try {
      const place = overridesPlace(files, "npm", tool.major, tool.minor);
      const restore = files.transient(over.flatMap((u) => planNewOverrides({ place, manager: "npm", pkg: u.pkg, targets: u.target.versions, files, installed: installedAtBase(u.pkg) })));
      try {
        held = await relockOnce(moves);
      } finally {
        restore();
      }
    } finally {
      restoreDeclared();
    }
    if (held) return held;
    const settled = await npmSettle();
    if (settled) return settled;
    const c = crossed()[0];
    return c === undefined ? null : `the ranges that ask for ${c.unit.pkg} lead ${c.move.was} across a breaking release line (${c.move.now.join(", ")}); pass --allow-major to accept that`;
  };

  // pnpm: moves every copy in `to` to its target (or to a fine copy above it
  // that is already installed) with overrides that
  // are taken out again. What the declared ranges allow stays there, and
  // nothing else in the lockfile moves; "pnpm update" would also refresh
  // unrelated packages. False when this project has no place for overrides.
  const settle = async (to: Moves): Promise<string | null | false> => {
    let place: ReturnType<typeof overridesPlace>;
    try {
      place = overridesPlace(files, manager, tool.major, tool.minor);
    } catch (e) {
      if (e instanceof ManifestError) return false;
      throw e;
    }
    const loose = new Set<string>();
    const held = async (): Promise<string | null> => {
      const restore = files.transient([...to].flatMap(([pkg, targets]) => planNewOverrides({ place, manager, pkg, targets, files, installed: installedAtBase(pkg), hold: loose.has(pkg) ? "line" : "exact" })));
      try {
        return await relock(to);
      } finally {
        restore();
      }
    };
    let err = await held();
    // The version an advisory calls fixed is not always published; a later one on the line will do.
    while (err?.includes("NO_MATCHING_VERSION") && loose.size < to.size) {
      const text = err;
      const strict = [...to.keys()].filter((pkg) => !loose.has(pkg));
      const named = strict.filter((pkg) => text.includes(` ${pkg}@`));
      for (const pkg of named.length > 0 ? named : strict) loose.add(pkg);
      err = await held();
    }
    return err ?? (await pm.lock());
  };

  try {
    // Step 1: declarations and overrides the project already has.
    const todo = new Map<string, Map<string, string>>(units.map((u) => [u.pkg, new Map(u.target.versions)]));
    const raise = (u: ApplyUnit, installed: Iterable<string>): void => {
      const mine = todo.get(u.pkg)!;
      const fine = [...installed].filter((v) => !u.target.versions.has(v)).sort(compareSemver);
      for (const [version, to] of mine) {
        const best = fine.filter((v) => sameLine(v, to) && compareSemver(v, to) > 0).pop();
        if (best !== undefined) mine.set(version, best);
      }
    };
    const planFor = (pkg: string): ReturnType<typeof planDeclarations> => planDeclarations(files, base, pkg, (locked) => (locked === undefined ? undefined : todo.get(pkg)!.get(locked)));
    if (inp.aim === "installed") for (const u of units) raise(u, installedAtBase(u.pkg));
    if (inp.aim === "newest") {
      const u = units[0]!;
      const plan = planFor(u.pkg);
      if (plan.edits.length === 0 || plan.problems.length > 0) return fail("rejected", `${u.pkg} is not declared by this project, so no newer release of it was tried`, [u.pkg]);
      const lockBefore = readLockText();
      const highest = [...todo.get(u.pkg)!.values()].reduce((a, b) => (compareSemver(b, a) > 0 ? b : a));
      const restore = files.transient(plan.edits.map((e) => openRange(e, highest)));
      let err: string | null;
      let installed: string[];
      try {
        err = await relock(todo);
        installed = err ? [] : [...(model().packages.get(u.pkg) ?? [])];
      } finally {
        restore();
        files.write(lockPath, lockBefore);
      }
      if (err) return fail("rejected", err, [u.pkg]);
      raise(u, installed);
    }
    const plans = units.map((u) => ({ pkg: u.pkg, declared: planFor(u.pkg), existing: planExistingOverrides(files, manager, u.pkg, todo.get(u.pkg)!) }));
    for (const part of ["declared", "existing"] as const) {
      const bad = plans.filter((p) => p[part].problems.length > 0);
      if (bad.length > 0) return fail("skipped", bad.flatMap((p) => p[part].problems).join("; "), bad.map((p) => p.pkg));
    }
    const edits = plans.flatMap((p) => [...p.declared.edits, ...p.existing.edits]);
    for (const e of edits) files.apply(e);
    // Step 2: move the lockfile, transitive copies within the ranges their parents allow.
    const free = new Set(manager === "pnpm" ? plans.filter((p) => p.existing.edits.length === 0).map((p) => p.pkg) : []);
    const settled = free.size > 0 ? await settle(new Map([...todo].filter(([pkg]) => free.has(pkg)))) : false;
    if (typeof settled === "string") return fail("rejected", settled);
    if (settled === false) free.clear();
    // What has overrides of its own was only raised so far and has to be resolved again.
    const rest = new Map([...todo].filter(([pkg]) => !free.has(pkg)));
    if (rest.size > 0 && (edits.length > 0 || manager === "npm")) {
      const err = await relock(rest);
      if (err) return fail("rejected", err);
    }
    let left = await inp.remaining();
    if (manager === "pnpm") {
      // No temporary overrides here: the project has its own, or no place for them.
      for (const pkg of [...left.keys()].filter((p) => !free.has(p))) {
        const was = left.get(pkg);
        if (was === undefined) continue;
        const before = readLockText();
        const err = await pm.refresh(pkg);
        if (err) return fail("rejected", err, [pkg]);
        const now = await inp.remaining();
        if (versionList(now.get(pkg)) === versionList(was)) files.write(lockPath, before);
        else left = now;
      }
      // Updates made together can bring copies nobody saw before. They get the
      // same chance to move within their ranges before anything is overridden.
      const fresh: Moves = new Map();
      for (const u of single ? [] : units) {
        const moved = [...(left.get(u.pkg) ?? [])].flatMap(([v, to]) => (to !== undefined && !u.target.versions.has(v) && (inp.allowMajor || sameLine(v, to)) ? [[v, to] as const] : []));
        if (moved.length > 0 && free.has(u.pkg)) fresh.set(u.pkg, new Map(moved));
      }
      if (fresh.size > 0) {
        const err = await settle(fresh);
        if (typeof err === "string") return fail("rejected", err, fresh.keys());
        left = await inp.remaining();
      }
    }

    // Step 3: overrides scoped to the affected part of each release line.
    const overridden = new Set<string>();
    for (let round = 0; left.size > 0 && round < 4; round++) {
      const next = new Map<string, Map<string, string>>();
      for (const [pkg, versions] of left) {
        const mine = new Map<string, string>();
        for (const [version, to] of versions) {
          if (to === undefined) return fail("rejected", `after the update ${pkg} ${version} is installed, and it has an advisory without a published fix`, [pkg]);
          if (!inp.allowMajor && !sameLine(version, to)) return fail("skipped", `the fix for ${pkg} ${version} crosses a breaking release line (${to}); pass --allow-major to try it`, [pkg]);
          mine.set(version, to);
        }
        next.set(pkg, mine);
      }
      // An override must not meet a declared range that still reaches below the
      // fix: npm refuses that, and the declaration would be misleading.
      const now = model();
      const reach = [...next].flatMap(([pkg, mine]) =>
        planDeclarations(files, now, pkg, (_locked, range) => {
          const floor = rangeFloor(range);
          if (floor === null) return undefined;
          let best: string | undefined;
          for (const [v, to] of mine) {
            if (sameLine(floor, v) && compareSemver(floor, lineStart(v)) >= 0 && compareSemver(floor, to) < 0 && (best === undefined || compareSemver(to, best) > 0)) best = to;
          }
          return best;
        }).edits,
      );
      for (const e of reach) files.apply(e);
      if (reach.length === 0) {
        const place = overridesPlace(files, manager, tool.major, tool.minor);
        for (const [pkg, mine] of next) {
          const add = planNewOverrides({ place, manager, pkg, targets: mine, files, installed: [...(now.packages.get(pkg) ?? [])] });
          for (const e of add) files.apply(e);
          if (add.some((e) => e.from === null)) overridden.add(pkg);
        }
      }
      const err = await relock(next);
      if (err) return fail("rejected", err, next.keys());
      left = await inp.remaining();
    }
    if (left.size > 0) {
      const what = [...left].map(([pkg, versions]) => `${pkg} ${[...versions.keys()].join(", ")} could not be moved off its affected version${versions.size === 1 ? "" : "s"}`);
      return fail("rejected", what.join("; "), left.keys());
    }

    const frozen = await pm.checkFrozen();
    if (frozen) return fail("rejected", frozen);
    const notes = [...overridden].map((pkg) => `An override was added for ${pkg} because the packages that depend on it do not allow the fixed version. Remove it once they do.`);
    return { ok: true, edits: files.edits, notes };
  } catch (e) {
    if (e instanceof EditError || e instanceof ManifestError) return fail("skipped", e.message);
    throw e;
  }
}

function versionList(m: ReadonlyMap<string, unknown> | undefined): string {
  return [...(m?.keys() ?? [])].sort().join();
}
