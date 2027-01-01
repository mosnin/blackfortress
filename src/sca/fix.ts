// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Decides whether an installed version falls inside an OSV advisory's
// affected ranges and computes the smallest upgrade that clears every
// advisory on a package, with the package-manager commands to apply it.

import { affectedVersions, type AffectedVersion, type Ecosystem, type FixSuggestion, type PackageRef } from "../model.js";
import { compareVersions, isPrerelease } from "./version.js";
import { normalizePyPIName } from "./lockfiles.js";

export interface OsvEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

export interface OsvRange {
  type?: string;
  repo?: string;
  events?: OsvEvent[];
}

export interface OsvAffected {
  package?: { ecosystem?: string; name?: string; purl?: string };
  ranges?: OsvRange[];
  versions?: string[];
  ecosystem_specific?: Record<string, unknown>;
  database_specific?: Record<string, unknown>;
}

export interface AdvisoryLike {
  id: string;
  affected?: OsvAffected[];
}

function samePackage(ecosystem: Ecosystem, name: string, a: OsvAffected): boolean {
  const eco = a.package?.ecosystem ?? "";
  // OSV ecosystems may carry a suffix such as "Debian:12"; package ecosystems here never do.
  if (eco.split(":")[0] !== ecosystem) return false;
  const n = a.package?.name ?? "";
  if (ecosystem === "PyPI") return normalizePyPIName(n) === normalizePyPIName(name);
  if (ecosystem === "Packagist") return n.toLowerCase() === name.toLowerCase();
  return n === name;
}

/** The affected entries of an advisory that concern this package. */
export function affectedFor(ecosystem: Ecosystem, name: string, adv: AdvisoryLike): OsvAffected[] {
  return (adv.affected ?? []).filter((a) => samePackage(ecosystem, name, a));
}

function bare(ecosystem: Ecosystem, v: string): string {
  return ecosystem === "Go" ? v.replace(/^v/, "") : v;
}

/** Version comparison that treats the OSV "0" introduced event as below every version. */
function cmp(ecosystem: Ecosystem, a: string, b: string): number {
  if (a === "0" && b === "0") return 0;
  if (a === "0") return -1;
  if (b === "0") return 1;
  return compareVersions(ecosystem, bare(ecosystem, a), bare(ecosystem, b));
}

/** Evaluates one ECOSYSTEM or SEMVER range per the OSV schema's event algorithm. */
export function inRange(ecosystem: Ecosystem, version: string, range: OsvRange): boolean {
  if (range.type !== "ECOSYSTEM" && range.type !== "SEMVER") return false;
  const events = [...(range.events ?? [])]
    .map((e) => ({ e, v: e.introduced ?? e.fixed ?? e.last_affected ?? e.limit ?? "" }))
    .filter((x) => x.v !== "")
    .sort((x, y) => cmp(ecosystem, x.v, y.v));
  let affected = false;
  for (const { e } of events) {
    if (e.introduced !== undefined) {
      if (cmp(ecosystem, version, e.introduced) >= 0) affected = true;
    } else if (e.fixed !== undefined) {
      if (cmp(ecosystem, version, e.fixed) >= 0) affected = false;
    } else if (e.last_affected !== undefined) {
      if (cmp(ecosystem, version, e.last_affected) > 0) affected = false;
    }
  }
  return affected;
}

/** True when the version is listed or falls inside an ECOSYSTEM/SEMVER range of the advisory. */
export function isAffected(ecosystem: Ecosystem, name: string, version: string, adv: AdvisoryLike): boolean {
  for (const a of affectedFor(ecosystem, name, adv)) {
    if ((a.versions ?? []).some((v) => v === version || bare(ecosystem, v) === bare(ecosystem, version))) return true;
    if ((a.ranges ?? []).some((r) => inRange(ecosystem, version, r))) return true;
  }
  return false;
}

/** All "fixed" versions an advisory publishes for this package. */
export function fixedVersions(ecosystem: Ecosystem, name: string, adv: AdvisoryLike): string[] {
  const out: string[] = [];
  for (const a of affectedFor(ecosystem, name, adv)) {
    for (const r of a.ranges ?? []) {
      if (r.type !== "ECOSYSTEM" && r.type !== "SEMVER") continue;
      for (const e of r.events ?? []) if (e.fixed) out.push(e.fixed);
    }
  }
  return out;
}

function withGoPrefix(ecosystem: Ecosystem, v: string): string {
  return ecosystem === "Go" && !v.startsWith("v") ? "v" + v : v;
}

/**
 * The smallest published fixed version above `installed` that no advisory in
 * `advisories` still affects, or undefined when there is none. Pre-release
 * fixes are only chosen when the installed version is itself a pre-release.
 */
export function smallestFix(ecosystem: Ecosystem, name: string, installed: string, advisories: AdvisoryLike[]): string | undefined {
  const allowPre = isPrerelease(ecosystem, bare(ecosystem, installed));
  const candidates = new Map<string, string>();
  for (const adv of advisories) {
    for (const f of fixedVersions(ecosystem, name, adv)) {
      const v = withGoPrefix(ecosystem, f);
      if (cmp(ecosystem, v, installed) <= 0) continue;
      if (!allowPre && isPrerelease(ecosystem, bare(ecosystem, v))) continue;
      candidates.set(bare(ecosystem, v), v);
    }
  }
  const sorted = [...candidates.values()].sort((a, b) => cmp(ecosystem, a, b));
  return sorted.find((v) => advisories.every((adv) => !isAffected(ecosystem, name, v, adv)));
}

export type PackageManager = "npm" | "pnpm" | "yarn" | "yarn-berry" | "bun" | "pip" | "pipenv" | "poetry" | "uv" | "go" | "cargo" | "bundler" | "composer";

export function managerFor(manifest: string, lockText?: string): PackageManager | undefined {
  const base = manifest.slice(manifest.lastIndexOf("/") + 1);
  if (base === "package-lock.json" || base === "npm-shrinkwrap.json") return "npm";
  if (base === "pnpm-lock.yaml") return "pnpm";
  if (base === "yarn.lock") return lockText !== undefined && /^__metadata:/m.test(lockText) ? "yarn-berry" : "yarn";
  if (base === "bun.lock") return "bun";
  if (base === "Pipfile.lock") return "pipenv";
  if (base === "poetry.lock") return "poetry";
  if (base === "uv.lock") return "uv";
  if (/^requirements[^/]*\.txt$/i.test(base)) return "pip";
  if (base === "go.mod" || base === "go.sum") return "go";
  if (base === "Cargo.lock") return "cargo";
  if (base === "Gemfile.lock" || base === "gems.locked") return "bundler";
  if (base === "composer.lock") return "composer";
  return undefined;
}

/** Commands that move the package to `target`. Proposals only; BlackFortress never runs them. */
export function upgradeCommands(pkg: PackageRef, target: string, manager?: PackageManager): string[] {
  const n = pkg.name;
  const transitive = pkg.direct === false;
  switch (manager ?? managerFor(pkg.manifest)) {
    case "npm":
      return transitive ? [`npm update ${n}`] : [`npm install ${n}@${target}`];
    case "pnpm":
      return [`pnpm up ${transitive ? "-r " : ""}${n}@${target}`];
    case "yarn":
      return transitive ? [`yarn upgrade ${n}@${target}`] : [`yarn add ${n}@${target}`];
    case "yarn-berry":
      return [`yarn up ${transitive ? "-R " + n : n + "@" + target}`];
    case "bun":
      return [`bun add ${n}@${target}`];
    case "pip":
      return [`pip install ${n}==${target}`];
    case "pipenv":
      return [`pipenv install ${n}==${target}`];
    case "poetry":
      return transitive ? [`poetry update ${n}`] : [`poetry add ${n}@^${target}`];
    case "uv":
      return [`uv lock --upgrade-package ${n}==${target}`];
    case "go":
      return [`go get ${n}@${withGoPrefix("Go", target)}`, "go mod tidy"];
    case "cargo":
      return [`cargo update -p ${n} --precise ${target}`];
    case "bundler":
      return [`bundle update ${n} --conservative`];
    case "composer":
      return transitive ? [`composer update ${n} --with-dependencies`] : [`composer require ${n}:^${target}`];
    default:
      return [];
  }
}

/**
 * The fix for one package given every advisory that affects it. When the
 * package is pulled in transitively the summary says that the parent may need
 * an override or upgrade as well.
 */
export function computeFix(pkg: PackageRef, advisories: AdvisoryLike[], manager?: PackageManager): FixSuggestion {
  const target = smallestFix(pkg.ecosystem, pkg.name, pkg.version, advisories);
  if (!target) {
    return {
      type: "remove",
      summary: `No fixed version published for ${pkg.name}; remove or replace it, or accept the risk with an expiring ignore.`,
      automatable: false,
    };
  }
  const via = pkg.path && pkg.path.length > 1 ? ` (pulled in via ${pkg.path.slice(0, -1).join(" > ")})` : "";
  const note = pkg.direct === false ? " It is a transitive dependency, so the parent package may need an upgrade or an override to allow it." : "";
  return {
    type: "upgrade",
    summary: `Upgrade ${pkg.name} from ${pkg.version} to ${target}${via}.${note}`,
    targetVersion: target,
    commands: upgradeCommands(pkg, target, manager),
    automatable: true,
  };
}

/** Highest of the targets, or undefined when any version has none. */
function commonTarget(ecosystem: Ecosystem, versions: readonly AffectedVersion[]): string | undefined {
  let best: string | undefined;
  for (const v of versions) {
    if (v.targetVersion === undefined) return undefined;
    if (best === undefined || cmp(ecosystem, v.targetVersion, best) > 0) best = v.targetVersion;
  }
  return best;
}

/**
 * Commands that move every installed version to its own target. Returns an
 * empty list when the package manager has no command that can do this for
 * several release lines at once: a command that pins one version for the
 * whole project would drag the other copies across a major version.
 */
function multiVersionCommands(pkg: PackageRef, versions: readonly AffectedVersion[], manager: PackageManager | undefined): string[] {
  const m = manager ?? managerFor(pkg.manifest);
  // Cargo rejects a bare name when several versions are locked.
  if (m === "cargo") return versions.map((v) => `cargo update -p ${pkg.name}@${v.version} --precise ${v.targetVersion}`);
  const ref = (v: AffectedVersion): PackageRef => {
    const r: PackageRef = { ecosystem: pkg.ecosystem, name: pkg.name, version: v.version, manifest: pkg.manifest };
    if (v.direct !== undefined) r.direct = v.direct;
    return r;
  };
  const distinct = (list: readonly AffectedVersion[]): string[][] => {
    const seen = new Map<string, string[]>();
    for (const v of list) {
      const c = upgradeCommands(ref(v), v.targetVersion!, m);
      seen.set(c.join("\n"), c);
    }
    return [...seen.values()];
  };
  const all = distinct(versions);
  // One target for every copy: a direct and a transitive command cannot conflict.
  if (all.length === 1 || new Set(versions.map((v) => v.targetVersion)).size === 1) return all.flat();
  if (m === "npm" || m === "yarn-berry") {
    // The direct copy is pinned, the transitive ones move within their ranges.
    const direct = distinct(versions.filter((v) => v.direct !== false));
    const transitive = distinct(versions.filter((v) => v.direct === false));
    if (direct.length === 1 && transitive.length === 1) return [...direct[0]!, ...transitive[0]!];
  }
  return [];
}

/** "1.1.12 to 1.1.13, 5.0.4 to 5.0.5" for the versions that have a target. */
function moves(versions: readonly AffectedVersion[]): string {
  return versions
    .filter((v) => v.targetVersion !== undefined)
    .map((v) => `${v.version} to ${v.targetVersion}`)
    .join(", ");
}

/**
 * The fix for a finding that covers several installed versions. Its
 * targetVersion is the highest per-version target and is absent when any
 * version has no fix, because then no upgrade clears the finding.
 */
export function combinedFix(pkg: PackageRef, manager?: PackageManager): FixSuggestion {
  const versions = affectedVersions(pkg);
  const without = versions.filter((v) => v.targetVersion === undefined);
  if (without.length === versions.length) {
    return {
      type: "remove",
      summary: `No fixed version published for ${pkg.name} ${versions.map((v) => v.version).join(", ")}; remove or replace it, or accept the risk with an expiring ignore.`,
      automatable: false,
    };
  }
  if (without.length > 0) {
    return {
      type: "upgrade",
      summary: `Upgrade ${pkg.name} from ${moves(versions)}. No fixed version is published for the installed ${without.map((v) => v.version).join(", ")}: remove or replace it, or accept the risk with an expiring ignore.`,
      automatable: false,
    };
  }
  const commands = multiVersionCommands(pkg, versions, manager);
  const note = versions.some((v) => v.direct === false) ? " Transitive copies may need an upgrade of the parent package or an override to allow it." : "";
  const manual = commands.length === 0 ? " No single command moves every copy to its own target; pin each release line separately, for example with one override per version." : "";
  const fix: FixSuggestion = {
    type: "upgrade",
    summary: `Upgrade every installed copy of ${pkg.name}: ${moves(versions)}.${note}${manual}`,
    targetVersion: commonTarget(pkg.ecosystem, versions)!,
    automatable: commands.length > 0,
  };
  if (commands.length > 0) fix.commands = commands;
  return fix;
}

function origin(direct: boolean | undefined): string {
  return direct === true ? " (direct)" : direct === false ? " (transitive)" : "";
}

/** The description line naming every installed version the finding covers. */
export function describeInstalled(pkg: PackageRef): string {
  const versions = affectedVersions(pkg);
  const same = versions.every((v) => v.direct === versions[0]!.direct);
  if (same) return `Installed: ${pkg.name} ${versions.map((v) => v.version).join(", ")} in ${pkg.manifest}${origin(versions[0]!.direct)}.`;
  return `Installed: ${pkg.name} ${versions.map((v) => v.version + origin(v.direct)).join(", ")} in ${pkg.manifest}.`;
}

/** The description line naming the fixed version for every installed version. */
export function describeFixed(pkg: PackageRef): string {
  const versions = affectedVersions(pkg);
  const targets = new Set(versions.map((v) => v.targetVersion));
  if (targets.size === 1) {
    const t = versions[0]!.targetVersion;
    return t === undefined ? "No fixed version published." : `Fixed in ${t}.`;
  }
  return `Fixed in: ${versions.map((v) => (v.targetVersion === undefined ? `none published for ${v.version}` : `${v.targetVersion} for ${v.version}`)).join(", ")}.`;
}
