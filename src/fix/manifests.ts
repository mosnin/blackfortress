// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Edits to package.json and pnpm-workspace.yaml: raising declared ranges,
// adding or raising overrides, and the check that a fix changed nothing in
// those files except versions of the package it is about.

import { lstatSync, readdirSync, readFileSync, type Dirent } from "node:fs";
import { join } from "node:path";
import { posixJoin } from "../harness/util.js";
import { canonicalJson } from "../hash.js";
import { assertNoSymlinkBelow, isInside, writeFileNoFollow } from "../safefs.js";
import { compareSemver, parseSemver, releaseLine, sameLine } from "../sca/version.js";
import { isMap, type YamlMap } from "../sca/yaml.js";
import { EditError, getJsonString, parseJsonText, setJsonString } from "./jsonedit.js";
import type { LockModel } from "./lock.js";
import { lineStart, nextLineStart, parseRange, raiseRange, rangeFloor, satisfies } from "./range.js";
import type { ManifestEdit, NodeManager } from "./types.js";
import { parseWorkspaceYaml, setYamlScalar } from "./yamledit.js";

export const WORKSPACE_YAML = "pnpm-workspace.yaml";
const SECTIONS = ["dependencies", "devDependencies", "optionalDependencies"] as const;
const MAX_FILE = 16 * 1024 * 1024;

export class ManifestError extends Error {}

/** Files of one project inside the work tree. Paths are relative to the work tree, and no symlink is ever followed. */
export class ProjectFiles {
  readonly edits: ManifestEdit[] = [];
  constructor(
    readonly root: string,
    readonly dir: string,
  ) {}

  path(name: string): string {
    return posixJoin(this.dir, name);
  }

  read(rel: string): string | null {
    const abs = join(this.root, rel);
    if (!isInside(this.root, abs)) throw new ManifestError(`${rel} is outside the repository`);
    assertNoSymlinkBelow(this.root, abs);
    let st;
    try {
      st = lstatSync(abs);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw e;
    }
    if (!st.isFile() || st.nlink > 1) throw new ManifestError(`${rel} is not a plain file`);
    if (st.size > MAX_FILE * 8) throw new ManifestError(`${rel} is too large`);
    return readFileSync(abs, "utf8");
  }

  /** Entries of a directory that is reached without a symlink; empty when there is none. */
  list(rel: string): Dirent[] {
    const abs = join(this.root, rel);
    if (!isInside(this.root, abs)) throw new ManifestError(`${rel} is outside the repository`);
    assertNoSymlinkBelow(this.root, abs);
    try {
      return readdirSync(abs, { withFileTypes: true });
    } catch (e) {
      if (["ENOENT", "ENOTDIR"].includes((e as NodeJS.ErrnoException).code ?? "")) return [];
      throw e;
    }
  }

  write(rel: string, text: string): void {
    const abs = join(this.root, rel);
    writeFileNoFollow(abs, text, { root: this.root, mode: lstatSync(abs).mode & 0o777 });
  }

  json(rel: string): Record<string, unknown> | null {
    const text = this.read(rel);
    if (text === null) return null;
    let v: unknown;
    try {
      v = parseJsonText(text);
    } catch (e) {
      throw new ManifestError(`cannot parse ${rel}: ${(e as Error).message}`);
    }
    if (v === null || typeof v !== "object" || Array.isArray(v)) throw new ManifestError(`${rel} is not a JSON object`);
    return v as Record<string, unknown>;
  }

  workspaceYaml(): YamlMap | null {
    const text = this.read(this.path(WORKSPACE_YAML));
    return text === null ? null : parseWorkspaceYaml(text);
  }

  private put(e: ManifestEdit): void {
    const text = this.read(e.file);
    if (text === null) throw new ManifestError(`${e.file} does not exist`);
    const path = e.at.split(" > ");
    const out = e.file.endsWith(WORKSPACE_YAML) ? setYamlScalar(text, path, e.to) : setJsonString(text, path, e.to);
    if (out !== text) this.write(e.file, out);
  }

  /** What a file has now at the place an edit names. */
  value(file: string, at: string): string | undefined {
    const text = this.read(file);
    if (text === null) return undefined;
    return getJsonString(file.endsWith(WORKSPACE_YAML) ? parseWorkspaceYaml(text) : parseJsonText(text), at.split(" > "));
  }

  /** Makes edits that are not part of the fix. The returned function puts the files back. */
  transient(edits: readonly ManifestEdit[]): () => void {
    const saved = new Map<string, string>();
    for (const e of edits) {
      if (!saved.has(e.file)) saved.set(e.file, this.read(e.file) ?? "");
      this.put(e);
    }
    return () => saved.forEach((text, file) => this.write(file, text));
  }

  apply(e: ManifestEdit): void {
    this.put(e);
    // A value raised twice is reported once, from the original to the final text.
    const prev = this.edits.find((x) => x.file === e.file && x.at === e.at);
    if (prev) prev.to = e.to;
    else this.edits.push({ ...e });
  }
}

export interface EditPlan {
  edits: ManifestEdit[];
  /** Declarations that would have to change but cannot be changed safely. */
  problems: string[];
}

/** Splits "npm:real@range"; undefined when the spec is not an npm alias. */
function aliasSpec(spec: string): { prefix: string; name: string; range: string } | undefined {
  const m = /^npm:((?:@[^/@]+\/)?[^@]+)@(.+)$/.exec(spec);
  return m ? { prefix: `npm:${m[1]}@`, name: m[1]!, range: m[2]! } : undefined;
}

type SpecRaise = { kind: "raised"; spec: string } | { kind: "allows" } | { kind: "unsupported"; why: string };

function raiseSpec(spec: string, target: string): SpecRaise {
  const a = aliasSpec(spec);
  const r = raiseRange(a ? a.range : spec, target);
  return r.kind === "raised" ? { kind: "raised", spec: (a?.prefix ?? "") + r.range } : r;
}

function yamlString(y: YamlMap | null, path: readonly string[]): string | undefined {
  return y === null ? undefined : getJsonString(y, path);
}

/** Where a "catalog:" or "catalog:name" reference is defined. */
function catalogPath(y: YamlMap | null, ref: string, alias: string): string[] {
  const name = ref.slice("catalog:".length).trim() || "default";
  if (name === "default" && !(isMap(y?.["catalogs"]) && yamlString(y, ["catalogs", "default", alias]) !== undefined)) return ["catalog", alias];
  return ["catalogs", name, alias];
}

interface Declaration {
  /** The manifest that declares it. */
  file: string;
  /** Where its range is written: that manifest, or the catalog it refers to. */
  place: { file: string; at: string };
  alias: string;
  spec: string;
  /** The text of the range's place, and the range in it. Undefined when a catalog entry is missing. */
  text: string | undefined;
  range: string;
  locked: string | undefined;
}

/** Every declaration of `pkg` in the manifests the lockfile covers. */
function declarations(files: ProjectFiles, lock: LockModel, pkg: string): Declaration[] {
  const out: Declaration[] = [];
  const yaml = lock.manager === "pnpm" ? files.workspaceYaml() : null;
  for (const [dir, deps] of lock.importers) {
    const file = files.path(posixJoin(dir, "package.json"));
    const j = files.json(file);
    if (j === null) continue;
    const locked = new Map(deps.map((d) => [d.alias, d.version]));
    for (const section of SECTIONS) {
      const block = j[section];
      if (block === null || typeof block !== "object" || Array.isArray(block)) continue;
      for (const [alias, spec] of Object.entries(block as Record<string, unknown>)) {
        if (typeof spec !== "string" || alias.includes(" > ")) continue;
        let place = { file, at: [section, alias].join(" > ") };
        let text: string | undefined = spec;
        if (spec.startsWith("catalog:")) {
          const path = catalogPath(yaml, spec, alias);
          text = yamlString(yaml, path);
          place = { file: files.path(WORKSPACE_YAML), at: path.join(" > ") };
        }
        const a = text === undefined ? undefined : aliasSpec(text);
        if ((a?.name ?? alias) !== pkg) continue;
        out.push({ file, place, alias, spec, text, range: a?.range ?? text ?? "", locked: locked.get(alias) });
      }
    }
  }
  return out;
}

const NOT_REGISTRY = /^(?:workspace|file|link|portal|git|git\+[a-z]+|github|https?|ssh):|^[^@\s]+\/[^\s]+$/;

/**
 * Edits that raise every declaration of `pkg` for which `wants` returns a
 * target, in every manifest the lockfile covers.
 */
export function planDeclarations(files: ProjectFiles, lock: LockModel, pkg: string, wants: (lockedVersion: string | undefined, range: string) => string | undefined): EditPlan {
  const byPlace = new Map<string, ManifestEdit>();
  const problems = new Set<string>();
  for (const d of declarations(files, lock, pkg)) {
    if (d.text === undefined) {
      problems.add(`${d.file} declares ${d.alias} through ${d.spec}, which is not defined in ${WORKSPACE_YAML}`);
      continue;
    }
    const target = wants(d.locked, d.range);
    if (target === undefined) continue;
    if (NOT_REGISTRY.test(d.text)) {
      problems.add(`${d.file} declares ${d.alias} as ${d.text}, which is not a registry version`);
      continue;
    }
    const r = raiseSpec(d.text, target);
    if (r.kind === "unsupported") problems.add(`${d.place.file} declares ${d.alias} as "${d.text}": ${r.why}`);
    else if (r.kind === "raised") {
      const key = d.place.file + "\0" + d.place.at;
      const prev = byPlace.get(key);
      const floor = (s: string): string => rangeFloor(aliasSpec(s)?.range ?? s) ?? "0.0.0";
      if (!prev || compareSemver(floor(r.spec), floor(prev.to)) > 0) byPlace.set(key, { ...d.place, from: d.text, to: r.spec });
    }
  }
  return { edits: [...byPlace.values()], problems: [...problems] };
}

/** Temporary edits that keep every declaration locked at a version in `targets` on its target's release line, whatever its own range allows. */
export function planLineHolds(files: ProjectFiles, lock: LockModel, pkg: string, targets: ReadonlyMap<string, string>): ManifestEdit[] {
  return declarations(files, lock, pkg).flatMap((d) => {
    const target = d.locked === undefined ? undefined : targets.get(d.locked);
    if (target === undefined || d.text === undefined || NOT_REGISTRY.test(d.text)) return [];
    return [{ ...d.place, from: d.text, to: `${aliasSpec(d.text)?.prefix ?? ""}^${target}` }];
  });
}

/** The same edit, but allowing every later release on the target's line. */
export function openRange(e: ManifestEdit, target: string): ManifestEdit {
  return { ...e, to: (aliasSpec(e.to)?.prefix ?? "") + `^${target}` };
}

/** Where overrides live for this project, following what it and its pnpm version already use. */
export function overridesPlace(files: ProjectFiles, manager: NodeManager, pmMajor: number, pmMinor: number): { file: string; prefix: string[] } {
  const pj = files.path("package.json");
  if (manager === "npm") return { file: pj, prefix: ["overrides"] };
  const yaml = files.workspaceYaml();
  const pnpmField = files.json(pj)?.["pnpm"] as Record<string, unknown> | undefined;
  const hasField = pnpmField !== undefined && pnpmField !== null && typeof pnpmField === "object";
  const inYaml = { file: files.path(WORKSPACE_YAML), prefix: ["overrides"] };
  const inJson = { file: pj, prefix: ["pnpm", "overrides"] };
  // pnpm 10 ignores the overrides in pnpm-workspace.yaml when package.json has
  // pnpm.overrides; pnpm 11 no longer reads the pnpm field at all.
  if (pmMajor >= 11) {
    if (yaml === null) throw new ManifestError(`pnpm ${pmMajor} reads overrides only from ${WORKSPACE_YAML}, which this project does not have`);
    return inYaml;
  }
  if (hasField && pnpmField["overrides"] !== undefined) return inJson;
  const yamlSettings = pmMajor === 10 && pmMinor >= 6;
  if (yaml !== null && yaml["overrides"] !== undefined && yamlSettings) return inYaml;
  if (hasField || yaml === null || !yamlSettings) return inJson;
  return inYaml;
}

interface ExistingOverride {
  file: string;
  path: string[];
  value: string;
}

/** The package a selector ends in: "a@1>b@^2" -> "b". A ">" that belongs to a range follows "@" or a space. */
function selectorTarget(key: string): string {
  const last = key.split(/(?<=[^ |@])>/).pop()!.trim();
  const at = last.indexOf("@", 1);
  return at > 0 ? last.slice(0, at) : last;
}

function existingOverrides(files: ProjectFiles, manager: NodeManager, pkg: string): ExistingOverride[] {
  const out: ExistingOverride[] = [];
  const pj = files.path("package.json");
  const j = files.json(pj);
  const add = (file: string, prefix: string[], block: unknown): void => {
    if (block === null || typeof block !== "object" || Array.isArray(block)) return;
    for (const [k, v] of Object.entries(block)) {
      if (typeof v === "string" && !k.includes(" > ") && selectorTarget(k) === pkg) out.push({ file, path: [...prefix, k], value: v });
    }
  };
  if (manager === "npm") {
    add(pj, ["overrides"], j?.["overrides"]);
    return out;
  }
  add(pj, ["pnpm", "overrides"], (j?.["pnpm"] as Record<string, unknown> | undefined)?.["overrides"]);
  add(pj, ["resolutions"], j?.["resolutions"]);
  add(files.path(WORKSPACE_YAML), ["overrides"], files.workspaceYaml()?.["overrides"]);
  return out;
}

/** Raises overrides the project already has that hold the package at an affected version. */
export function planExistingOverrides(files: ProjectFiles, manager: NodeManager, pkg: string, targets: ReadonlyMap<string, string>): EditPlan {
  const plan: EditPlan = { edits: [], problems: [] };
  for (const o of existingOverrides(files, manager, pkg)) {
    let best: string | undefined;
    for (const [version, target] of targets) {
      if (satisfies(version, o.value) === true && (best === undefined || compareSemver(target, best) > 0)) best = target;
    }
    if (best === undefined) continue;
    const r = raiseRange(o.value, best);
    if (r.kind === "raised") plan.edits.push({ file: o.file, at: o.path.join(" > "), from: o.value, to: r.range });
    else if (r.kind === "unsupported") plan.problems.push(`${o.file} already overrides ${pkg} with "${o.value}": ${r.why}`);
  }
  return plan;
}

export interface NewOverrides {
  place: { file: string; prefix: string[] };
  manager: NodeManager;
  pkg: string;
  targets: ReadonlyMap<string, string>;
  files: ProjectFiles;
  /** Every installed version of the package. */
  installed: readonly string[];
  /** pnpm: cover the whole release line, for overrides that are taken out again. "exact" pins one version, "line" any fixed one on the line. */
  hold?: "exact" | "line";
}

/** One version-scoped override per release line. */
export function planNewOverrides(o: NewOverrides): ManifestEdit[] {
  const { place, pkg, files } = o;
  const byLine = new Map<string, { version: string; target: string }>();
  for (const [version, target] of o.targets) {
    // A range like "1" does not match a pre-release, so each of those is named on its own.
    const line = isPrerelease(version) ? version : releaseLine(version);
    const prev = byLine.get(line);
    if (!prev || compareSemver(target, prev.target) > 0) byLine.set(line, { version, target });
  }
  const doc = place.file.endsWith(WORKSPACE_YAML) ? files.workspaceYaml() : files.json(place.file);
  return [...byLine.values()].map(({ version, target }) => {
    // "~": the fixed version and later patches of it, the smallest move that is not a hard pin.
    let value = `~${target}`;
    // A fine copy above the target must not be pulled down to it.
    const above = o.installed.filter((v) => sameLine(v, target) && !o.targets.has(v) && compareSemver(v, target) > 0).sort(compareSemver);
    if (above.some((v) => satisfies(v, value) === false)) value = `^${target}`;
    let selector: string;
    if (isPrerelease(version)) {
      selector = `${pkg}@${version}`;
      if (o.hold) value = above.pop() ?? target;
    } else if (o.manager === "npm") {
      // npm matches a selector against installed versions as well as requested
      // ranges, so it has to cover the fixed version too. With one that stops
      // below it, npm 10 adds and drops the override on alternate runs.
      selector = `${pkg}@${releaseLine(version)}`;
      const own = rootSpec(files, pkg);
      const floor = own === undefined ? null : rangeFloor(own);
      // npm refuses an override that differs from the project's own declaration; "$name" follows it.
      if (floor !== null && sameLine(floor, version)) value = "$" + pkg;
    } else if (o.hold) {
      selector = `${pkg}@>=${lineStart(version)} <${nextLineStart(target)}`;
      value = o.hold === "line" ? `>=${target} <${nextLineStart(target)}` : (above.pop() ?? target);
    } else selector = `${pkg}@>=${lineStart(version)} <${sameLine(version, target) ? target : nextLineStart(version)}`;
    const path = [...place.prefix, selector];
    return { file: place.file, at: path.join(" > "), from: getJsonString(doc, path) ?? null, to: value };
  });
}

function isPrerelease(v: string): boolean {
  return (parseSemver(v)?.pre.length ?? 0) > 0;
}

/** Tells whether an npm override of the project asks for this version of a package. */
export function npmOverrides(files: ProjectFiles): (name: string, version: string) => boolean {
  const wanted: { name: string; value: string }[] = [];
  const add = (block: Obj, parent: string | undefined): void => {
    for (const [key, v] of Object.entries(block)) {
      const name = key === "." ? parent : selectorTarget(key);
      if (name === undefined) continue;
      if (typeof v === "string") {
        const value = v.startsWith("$") ? rootSpec(files, v.slice(1)) : v;
        if (value !== undefined) wanted.push({ name, value: aliasSpec(value)?.range ?? value });
      } else add(asObj(v), name);
    }
  };
  add(asObj(files.json(files.path("package.json"))?.["overrides"]), undefined);
  return (name, version) => wanted.some((w) => w.name === name && satisfies(version, w.value) !== false);
}

function rootSpec(files: ProjectFiles, pkg: string): string | undefined {
  const j = files.json(files.path("package.json"));
  for (const s of SECTIONS) {
    const v = getJsonString(j, [s, pkg]);
    if (v !== undefined) return v;
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// The check after the fact

type Obj = Record<string, unknown>;

function asObj(v: unknown): Obj {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {};
}

function safeSpec(v: unknown, pkg: string): boolean {
  if (typeof v !== "string") return false;
  if (v === "$" + pkg) return true;
  const a = aliasSpec(v);
  if (a && a.name !== pkg) return false;
  return parseRange(a ? a.range : v) !== null;
}

function without(o: Obj, keys: readonly string[]): Obj {
  return Object.fromEntries(Object.entries(o).filter(([k]) => !keys.includes(k)));
}

function compareMaps(where: string, before: unknown, after: unknown, owner: (key: string, value: unknown) => string | undefined, mayAdd: boolean, problems: string[]): void {
  const b = asObj(before);
  const a = asObj(after);
  for (const k of new Set([...Object.keys(b), ...Object.keys(a)])) {
    const x = Object.prototype.hasOwnProperty.call(b, k) ? b[k] : undefined;
    const y = Object.prototype.hasOwnProperty.call(a, k) ? a[k] : undefined;
    if (canonicalJson({ v: x }) === canonicalJson({ v: y })) continue;
    const pkg = owner(k, x ?? y);
    if ((x === undefined && !mayAdd) || y === undefined || pkg === undefined || !safeSpec(y, pkg)) problems.push(`unexpected change in ${where} at ${k}`);
  }
}

/** Which of the updated packages an entry of a dependency or override list is about. */
function owners(pkg: string | readonly string[]): { declares: (k: string, v: unknown) => string | undefined; selects: (k: string) => string | undefined } {
  const all = new Set(typeof pkg === "string" ? [pkg] : pkg);
  const known = (name: string): string | undefined => (all.has(name) ? name : undefined);
  return {
    declares: (k, v) => known(typeof v === "string" ? (aliasSpec(v)?.name ?? k) : k),
    selects: (k) => known(selectorTarget(k)),
  };
}

/** Everything a fix for `pkg` (one package or several) changed in a package.json beyond their versions. */
export function packageJsonProblems(file: string, before: string, after: string, pkg: string | readonly string[]): string[] {
  const problems: string[] = [];
  let b: Obj;
  let a: Obj;
  try {
    b = asObj(parseJsonText(before));
    a = asObj(parseJsonText(after));
  } catch {
    return [`${file} is not valid JSON`];
  }
  const maps = [...SECTIONS, "overrides", "resolutions"];
  if (canonicalJson({ ...without(b, maps), pnpm: without(asObj(b["pnpm"]), ["overrides"]) }) !== canonicalJson({ ...without(a, maps), pnpm: without(asObj(a["pnpm"]), ["overrides"]) })) {
    problems.push(`${file} changed outside its dependency and override lists`);
  }
  const { declares, selects } = owners(pkg);
  for (const s of SECTIONS) compareMaps(`${file} ${s}`, b[s], a[s], declares, false, problems);
  compareMaps(`${file} overrides`, b["overrides"], a["overrides"], selects, true, problems);
  compareMaps(`${file} resolutions`, b["resolutions"], a["resolutions"], selects, false, problems);
  compareMaps(`${file} pnpm.overrides`, asObj(b["pnpm"])["overrides"], asObj(a["pnpm"])["overrides"], selects, true, problems);
  return problems;
}

/** The same check for pnpm-workspace.yaml. */
export function workspaceYamlProblems(file: string, before: string, after: string, pkg: string | readonly string[]): string[] {
  const problems: string[] = [];
  let b: YamlMap;
  let a: YamlMap;
  try {
    b = parseWorkspaceYaml(before);
    a = parseWorkspaceYaml(after);
  } catch (e) {
    if (e instanceof EditError) return [e.message];
    throw e;
  }
  const maps = ["overrides", "catalog", "catalogs"];
  if (canonicalJson(without(b, maps)) !== canonicalJson(without(a, maps))) problems.push(`${file} changed outside its overrides and catalogs`);
  const { declares, selects } = owners(pkg);
  compareMaps(`${file} overrides`, b["overrides"], a["overrides"], selects, true, problems);
  compareMaps(`${file} catalog`, b["catalog"], a["catalog"], declares, false, problems);
  const names = new Set([...Object.keys(asObj(b["catalogs"])), ...Object.keys(asObj(a["catalogs"]))]);
  for (const n of names) compareMaps(`${file} catalogs.${n}`, asObj(b["catalogs"])[n], asObj(a["catalogs"])[n], declares, false, problems);
  return problems;
}
