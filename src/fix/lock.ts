// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Reads what `bf fix` needs from npm and pnpm lockfiles: the format version,
// which manifests the lockfile covers and what each of their dependencies
// resolved to, every locked package, and every place packages come from.

import { isMap, parseYaml, str, type YamlMap, type YamlValue } from "../sca/yaml.js";
import { parseLockfile } from "../sca/lockfiles.js";
import { posixJoin } from "../harness/util.js";
import { canonicalJson } from "../hash.js";
import { compareSemver, sameLine } from "../sca/version.js";
import { satisfies } from "./range.js";
import type { NodeManager } from "./types.js";

export interface LockedDependency {
  /** The key in the manifest: the package name, or an alias of it. */
  alias: string;
  version: string;
}

/** What one dependency of a manifest or package resolves to. */
export interface LockEdge {
  /** The dependent: "name@version", or a manifest directory. */
  from: string;
  alias: string;
  /** The real package name. */
  name: string;
  version: string;
}

/** A dependency the lockfile leaves missing, or resolves to a version its range does not allow. */
export interface BrokenEdge {
  from: string;
  /** npm: the path of the dependent in the lockfile. */
  at?: string;
  name: string;
  spec: string;
  got: string | null;
  peer: boolean;
}

export interface LockModel {
  manager: NodeManager;
  lockfileVersion: string;
  /** Directory of each covered manifest, relative to the lockfile, "." for its own. */
  importers: Map<string, LockedDependency[]>;
  /** name -> versions. */
  packages: Map<string, Set<string>>;
  /** Origins ("https://registry.npmjs.org") and non-registry sources, as written in the lockfile. */
  sources: Set<string>;
  /** "name@version" of registry packages recorded without an integrity hash. */
  withoutIntegrity: Set<string>;
  /** "name@version" -> what the lockfile says about that release: its integrity hash and platform limits. */
  facts: Map<string, { integrity?: string; platform: string }>;
  /** pnpm: "from > name@version" references to a package the lockfile has no entry for. */
  dangling: Set<string>;
  edges: LockEdge[];
  broken: BrokenEdge[];
  pnpmfileChecksum: boolean;
}

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/** The origin of an http(s) URL, or the text itself for anything else (git, file, ...). */
export function sourceOf(ref: string): string {
  if (/^https?:\/\//i.test(ref)) {
    try {
      return new URL(ref).origin;
    } catch {
      return ref;
    }
  }
  return ref;
}

export function readLock(manager: NodeManager, path: string, text: string): LockModel {
  const model = manager === "npm" ? readNpm(text) : readPnpm(text);
  for (const p of parseLockfile(path, text).packages) {
    const set = model.packages.get(p.name) ?? new Set<string>();
    set.add(p.version);
    model.packages.set(p.name, set);
  }
  return model;
}

function empty(manager: NodeManager, lockfileVersion: string): LockModel {
  return { manager, lockfileVersion, importers: new Map(), packages: new Map(), sources: new Set(), withoutIntegrity: new Set(), facts: new Map(), dangling: new Set(), edges: [], broken: [], pnpmfileChecksum: false };
}

const SECTIONS = ["dependencies", "devDependencies", "optionalDependencies"] as const;

function readNpm(text: string): LockModel {
  const j = JSON.parse(text.replace(/^\uFEFF/, "")) as unknown;
  if (!isObj(j)) throw new Error("expected a JSON object");
  const m = empty("npm", String(j["lockfileVersion"] ?? "1"));
  const pkgs = j["packages"];
  if (!isObj(pkgs)) return m;
  for (const [key, e] of Object.entries(pkgs)) {
    if (!isObj(e)) continue;
    if (e["link"] !== true) npmEdges(m, pkgs, key, e);
    const nm = key.lastIndexOf("node_modules/");
    if (nm < 0) {
      const deps: LockedDependency[] = [];
      for (const s of SECTIONS) {
        const d = e[s];
        if (!isObj(d)) continue;
        for (const alias of Object.keys(d)) {
          const v = npmResolve(pkgs, key, alias)?.entry;
          if (v && v["link"] !== true && typeof v["version"] === "string") deps.push({ alias, version: v["version"] });
        }
      }
      m.importers.set(key === "" ? "." : key, deps);
      continue;
    }
    if (e["link"] === true) continue;
    const resolved = typeof e["resolved"] === "string" ? e["resolved"] : undefined;
    if (resolved !== undefined) m.sources.add(sourceOf(resolved));
    const id = npmId(key, e);
    if (typeof e["integrity"] !== "string" && e["inBundle"] !== true) m.withoutIntegrity.add(id);
    addFacts(m, id, e["integrity"], e);
  }
  return m;
}

/** "name@version" of a package entry; the directory of a manifest entry. */
function npmId(key: string, e: Obj): string {
  const nm = key.lastIndexOf("node_modules/");
  if (nm < 0) return key === "" ? "." : key;
  return `${typeof e["name"] === "string" ? e["name"] : key.slice(nm + 13)}@${String(e["version"])}`;
}

/** Follows every dependency of one entry the way Node would, and records those that lead nowhere or to a version the range does not allow. */
function npmEdges(m: LockModel, pkgs: Obj, key: string, e: Obj): void {
  const from = npmId(key, e);
  const optionalPeers = isObj(e["peerDependenciesMeta"]) ? e["peerDependenciesMeta"] : {};
  for (const s of [...SECTIONS, "peerDependencies"] as const) {
    const d = e[s];
    // devDependencies of an installed package are not installed.
    if (!isObj(d) || (s === "devDependencies" && key.includes("node_modules/"))) continue;
    const peer = s === "peerDependencies";
    for (const [alias, spec] of Object.entries(d)) {
      if (typeof spec !== "string") continue;
      const hit = npmResolve(pkgs, key, alias)?.entry;
      if (hit?.["link"] === true) continue;
      const got = typeof hit?.["version"] === "string" ? hit["version"] : null;
      const real = aliasTarget(spec);
      if (got !== null && !peer) m.edges.push({ from, alias, name: typeof hit!["name"] === "string" ? hit!["name"] : (real?.name ?? alias), version: got });
      if (got === null) {
        const optional = s === "optionalDependencies" || (peer && isObj(optionalPeers[alias]) && optionalPeers[alias]["optional"] === true);
        if (!optional) m.broken.push({ from, at: key, name: real?.name ?? alias, spec, got, peer });
      } else if (satisfies(got, real?.range ?? spec) === false) m.broken.push({ from, at: key, name: real?.name ?? alias, spec, got, peer });
    }
  }
}

function aliasTarget(spec: string): { name: string; range: string } | undefined {
  const m = /^npm:((?:@[^/@]+\/)?[^@]+)@(.+)$/.exec(spec);
  return m ? { name: m[1]!, range: m[2]! } : undefined;
}

function addFacts(m: LockModel, id: string, integrity: unknown, entry: Record<string, unknown>): void {
  const platform = canonicalJson(["os", "cpu", "libc"].map((k) => (entry[k] === undefined ? null : entry[k])));
  m.facts.set(id, { platform, ...(typeof integrity === "string" ? { integrity } : {}) });
}

/** Node resolution inside the lockfile: the nearest node_modules/<alias> above `dir`. */
function npmResolve(pkgs: Obj, dir: string, alias: string): { key: string; entry: Obj } | undefined {
  let cur = dir;
  for (;;) {
    const key = posixJoin(cur, `node_modules/${alias}`);
    const e = Object.prototype.hasOwnProperty.call(pkgs, key) ? pkgs[key] : undefined;
    if (isObj(e)) return { key, entry: e };
    if (cur === "") return undefined;
    const i = cur.lastIndexOf("/");
    cur = i < 0 ? "" : cur.slice(0, i);
  }
}

/**
 * npm does not look below a workspace link for dependencies that need
 * resolving, so a copy taken out there stays out. Returns root dependencies
 * (name -> locked version) from which it does reach the dependents at `paths`.
 * They change nothing: each is already at the top of the lockfile at that
 * version. Only registry packages, so the name cannot mean something else.
 */
export function npmReach(text: string, paths: readonly string[]): Map<string, string> {
  const pkgs = (JSON.parse(text.replace(/^\uFEFF/, "")) as Obj)["packages"];
  const out = new Map<string, string>();
  if (!isObj(pkgs)) return out;
  const next = (key: string): string[] => {
    const e = pkgs[key];
    if (!isObj(e)) return [];
    return [...SECTIONS, "peerDependencies"].flatMap((s) => (isObj(e[s]) ? Object.keys(e[s]) : [])).flatMap((alias) => npmResolve(pkgs, key, alias)?.key ?? []);
  };
  const walk = (start: string): Set<string> => {
    const seen = new Set([start]);
    for (const k of seen) for (const n of next(k)) seen.add(n);
    return seen;
  };
  const root = isObj(pkgs[""]) ? pkgs[""] : {};
  const declared = (alias: string): boolean => [...SECTIONS, "peerDependencies"].some((s) => isObj(root[s]) && alias in root[s]);
  const missing = new Set(paths);
  const members = Object.keys(pkgs).filter((k) => k !== "" && !k.includes("node_modules/"));
  for (const key of new Set(members.flatMap(next))) {
    const e = pkgs[key];
    const alias = key.slice(13);
    if (missing.size === 0) break;
    if (!isObj(e) || key !== `node_modules/${alias}` || alias.includes("node_modules/") || e["link"] === true || declared(alias)) continue;
    if (e["name"] !== undefined || typeof e["version"] !== "string" || typeof e["resolved"] !== "string" || !/^https?:.*\.tgz$/.test(e["resolved"]) || typeof e["integrity"] !== "string") continue;
    const reached = walk(key);
    if (![...missing].some((p) => reached.has(p))) continue;
    out.set(alias, e["version"]);
    for (const p of reached) missing.delete(p);
  }
  return out;
}

function readPnpm(text: string): LockModel {
  const y = parseYaml(text);
  if (!isMap(y)) throw new Error("expected a YAML mapping");
  const m = empty("pnpm", str(y["lockfileVersion"]) ?? "0");
  m.pnpmfileChecksum = y["pnpmfileChecksum"] !== undefined;
  const importers = y["importers"];
  if (isMap(importers)) {
    for (const [dir, block] of Object.entries(importers)) if (isMap(block)) m.importers.set(dir, pnpmDeps(block));
  } else m.importers.set(".", pnpmDeps(y));
  const pkgs = y["packages"];
  if (isMap(pkgs)) {
    for (const [key, entry] of Object.entries(pkgs)) {
      const res = isMap(entry) ? entry["resolution"] : undefined;
      if (!isMap(entry) || !isMap(res)) continue;
      const id = key.replace(/^\//, "").split("(")[0]!;
      addFacts(m, id, str(res["integrity"]), entry);
      const tarball = str(res["tarball"]);
      const repo = str(res["repo"]);
      if (tarball !== undefined) m.sources.add(sourceOf(tarball));
      if (repo !== undefined) m.sources.add(sourceOf(repo));
      if (str(res["integrity"]) === undefined) m.withoutIntegrity.add(id);
    }
  }
  const snapshots = isMap(y["snapshots"]) ? y["snapshots"] : isMap(pkgs) ? pkgs : {};
  const peerRange = (id: string, alias: string): string | undefined => {
    const e = isMap(pkgs) ? (pkgs[id] ?? pkgs[`/${id}`]) : undefined;
    const peers = isMap(e) ? e["peerDependencies"] : undefined;
    return isMap(peers) ? str(peers[alias]) : undefined;
  };
  const check = (from: string, block: YamlMap): void => {
    for (const s of SECTIONS) {
      const d = block[s];
      if (!isMap(d)) continue;
      for (const [alias, v] of Object.entries(d)) {
        const ref = isMap(v) ? str(v["version"]) : str(v);
        if (ref === undefined || /^(?:link|file|workspace):/.test(ref)) continue;
        const version = pnpmVersion(v)!;
        const at = ref.split("(")[0]!.replace(/^\//, "").lastIndexOf("@");
        const name = at > 0 ? ref.replace(/^\//, "").slice(0, at) : alias;
        const id = from.replace(/^\//, "").split("(")[0]!;
        m.edges.push({ from: id, alias, name, version });
        const peer = peerRange(id, alias);
        if (peer !== undefined && satisfies(version, peer) === false) m.broken.push({ from: id, name, spec: peer, got: version, peer: true });
        if (![`${alias}@${ref}`, `/${alias}@${ref}`, ref].some((k) => Object.prototype.hasOwnProperty.call(snapshots, k))) m.dangling.add(`${from} > ${alias}@${ref}`);
      }
    }
  };
  if (isMap(importers)) for (const [dir, block] of Object.entries(importers)) if (isMap(block)) check(dir, block);
  for (const [key, entry] of Object.entries(snapshots)) if (isMap(entry)) check(key, entry);
  return m;
}

function pnpmDeps(block: YamlMap): LockedDependency[] {
  const out: LockedDependency[] = [];
  for (const s of SECTIONS) {
    const d = block[s];
    if (!isMap(d)) continue;
    for (const [alias, v] of Object.entries(d)) {
      const version = pnpmVersion(v);
      if (version !== undefined) out.push({ alias, version });
    }
  }
  return out;
}

/** "4.17.1(peer@1)" -> "4.17.1"; an alias "real@1.0.0" or "/real@1.0.0" -> "1.0.0". */
function pnpmVersion(v: YamlValue | undefined): string | undefined {
  const raw = typeof v === "string" ? v : isMap(v) ? str(v["version"]) : undefined;
  if (raw === undefined || /^(?:link|file):/.test(raw)) return undefined;
  const bare = raw.split("(")[0]!;
  const at = bare.lastIndexOf("@");
  return at > 0 ? bare.slice(at + 1) : bare;
}

const edgeKey = (e: BrokenEdge): string => `${e.from}\0${e.name}\0${e.spec}\0${e.got === null}`;

/** Dependencies that `after` leaves missing or at a version their range does not allow, and `before` did not. An override that asks for that version explains it. */
export function newlyBroken(before: LockModel, after: LockModel, overridden: (name: string, version: string) => boolean): BrokenEdge[] {
  const old = new Set(before.broken.map(edgeKey));
  return after.broken.filter((e) => !old.has(edgeKey(e)) && !(e.got !== null && overridden(e.name, e.got)));
}

export function describeBroken(e: BrokenEdge): string {
  return `${e.from} needs ${e.name} ${e.spec}, ${e.got === null ? "which is missing" : `not ${e.got}`}`;
}

/**
 * The versions of `name` that the dependents of its copy at `version` use in
 * `after`; empty when the copy just went away. A dependent that is not there
 * any more is followed the same way to what took its place. Undefined when
 * the lockfile does not say who used the copy.
 */
export function movedTo(before: LockModel, after: LockModel, name: string, version: string): string[] | undefined {
  const idOf = (e: LockEdge): string => `${e.name}@${e.version}`;
  const users = new Map<string, LockEdge[]>();
  for (const e of before.edges) users.set(idOf(e), [...(users.get(idOf(e)) ?? []), e]);
  const uses = new Map<string, LockEdge[]>();
  for (const e of after.edges) uses.set(`${e.from}\0${e.alias}`, [...(uses.get(`${e.from}\0${e.alias}`) ?? []), e]);
  const there = new Set(after.edges.flatMap((e) => [e.from, idOf(e)]));
  const known = new Map<string, Set<string>>();
  /** What the dependents of a copy have in its place. */
  const replaced = (id: string): Set<string> => {
    const seen = known.get(id);
    if (seen) return seen;
    const out = new Set<string>();
    known.set(id, out); // a cycle adds nothing
    for (const u of users.get(id) ?? []) {
      // A manifest is nobody's dependency and stays what it is.
      const now = there.has(u.from) || !users.has(u.from) ? [u.from] : replaced(u.from);
      for (const from of now) for (const e of uses.get(`${from}\0${u.alias}`) ?? []) if (e.name === u.name) out.add(idOf(e));
    }
    return out;
  };
  const id = `${name}@${version}`;
  return users.has(id) ? [...replaced(id)].map((x) => x.slice(name.length + 1)).sort(compareSemver) : undefined;
}

export interface EdgeMove {
  from: string;
  was: string;
  now: string[];
}

/**
 * Compares, for every dependent that is in both lockfiles, which versions of
 * `name` it gets. `crossed`: it had an affected version and now gets none on
 * that release line. `lowered`: it had an unaffected version and now gets an
 * older one.
 */
export function edgeMoves(before: LockModel, after: LockModel, name: string, affected: ReadonlySet<string>): { crossed: EdgeMove[]; lowered: EdgeMove[] } {
  const collect = (m: LockModel): Map<string, Set<string>> => {
    const out = new Map<string, Set<string>>();
    for (const e of m.edges) {
      if (e.name !== name) continue;
      const k = `${e.from}\0${e.alias}`;
      out.set(k, (out.get(k) ?? new Set()).add(e.version));
    }
    return out;
  };
  const then = collect(before);
  const crossed: EdgeMove[] = [];
  const lowered: EdgeMove[] = [];
  for (const [k, set] of collect(after)) {
    const now = [...set].sort(compareSemver);
    for (const was of then.get(k) ?? []) {
      const move = { from: k.split("\0")[0]!, was, now };
      const line = now.filter((v) => sameLine(v, was));
      if (affected.has(was)) {
        if (line.length === 0) crossed.push(move);
      } else {
        const top = (line.length > 0 ? line : now).at(-1)!;
        if (compareSemver(top, was) < 0) lowered.push(move);
      }
    }
  }
  return { crossed, lowered };
}

/** Everything in `after` that makes the lockfile fetch from somewhere, or trust something, the base did not. */
export function sourceProblems(before: LockModel, after: LockModel): string[] {
  const out: string[] = [];
  if (before.lockfileVersion !== after.lockfileVersion) out.push(`the lockfile format changed from ${before.lockfileVersion} to ${after.lockfileVersion}`);
  for (const s of after.sources) if (!before.sources.has(s)) out.push(`the lockfile now fetches from ${s.slice(0, 200)}, which the base lockfile does not use`);
  const lost = [...after.withoutIntegrity].filter((k) => !before.withoutIntegrity.has(k));
  if (lost.length > 0) out.push(`lockfile entries without an integrity hash: ${lost.slice(0, 5).join(", ")}`);
  const dangling = [...after.dangling].filter((d) => !before.dangling.has(d));
  if (dangling.length > 0) out.push(`the lockfile refers to packages it has no entry for: ${dangling.slice(0, 5).join(", ")}`);
  const kept = [...after.facts].flatMap(([id, now]) => {
    const was = before.facts.get(id);
    return was ? [{ id, was, now }] : [];
  });
  // The same release never changes its contents, so another hash means another file.
  const swapped = kept.filter(({ was, now }) => was.integrity !== undefined && now.integrity !== undefined && !sharesHash(was.integrity, now.integrity)).map((x) => x.id);
  if (swapped.length > 0) out.push(`the integrity hash changed for the same release of ${swapped.slice(0, 5).join(", ")}`);
  return out;
}

/** Integrity fields may list several hashes. Different algorithms cannot be compared and are not called a change. */
function sharesHash(a: string, b: string): boolean {
  const parse = (s: string): string[] => s.trim().split(/\s+/);
  const algo = (h: string): string => h.slice(0, h.indexOf("-"));
  const x = parse(a);
  const y = parse(b);
  if (x.some((h) => y.includes(h))) return true;
  return !x.some((h) => y.some((k) => algo(h) === algo(k)));
}

/** Releases in both lockfiles whose platform limits (os, cpu, libc) the update dropped or changed. */
export function platformChanges(before: LockModel, after: LockModel): string[] {
  return [...after.facts].filter(([id, now]) => before.facts.has(id) && before.facts.get(id)!.platform !== now.platform).map(([id]) => id).sort();
}

/**
 * Removes the entries of `name` at `versions` from a pnpm lockfile, so that
 * pnpm resolves them again. It otherwise keeps a locked copy that only a peer
 * dependency asks for, whatever the overrides say. pnpm accepts a lockfile
 * with such holes as up to date when nothing else changed, so this is only
 * safe together with a manifest or override change; `dangling` catches the rest.
 */
export function prunePnpmLock(text: string, name: string, versions: Iterable<string>): string {
  const at = text.search(/^packages:/m);
  if (at < 0) return text;
  let body = text.slice(at);
  const q = (s: string): string => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  for (const v of versions) body = body.replace(new RegExp(`^  '?/?${q(`${name}@${v}`)}(?:\\([^\\n]*)?'?:[^\\n]*\\n(?:    [^\\n]*\\n)*\\n?`, "gm"), "");
  return text.slice(0, at) + body;
}

export interface LockDelta {
  added: string[];
  removed: string[];
}

export function lockDelta(before: LockModel, after: LockModel, except: string | ReadonlySet<string>): LockDelta {
  const skip = typeof except === "string" ? new Set([except]) : except;
  const list = (m: LockModel): Set<string> => new Set([...m.packages].flatMap(([n, vs]) => (skip.has(n) ? [] : [...vs].map((v) => `${n}@${v}`))));
  const a = list(before);
  const b = list(after);
  return { added: [...b].filter((x) => !a.has(x)).sort(), removed: [...a].filter((x) => !b.has(x)).sort() };
}

/**
 * Removes locked copies of `name` at `versions` (and what is nested below
 * them) from an npm lockfile, so that npm resolves those edges again. npm
 * otherwise keeps a locked copy that an override no longer allows.
 */
export function pruneNpmLock(text: string, name: string, versions: ReadonlySet<string>): string {
  const j = JSON.parse(text.replace(/^\uFEFF/, "")) as Obj;
  const pkgs = j["packages"];
  if (!isObj(pkgs)) return text;
  const isCopy = (key: string): boolean => {
    const e = pkgs[key];
    const nm = key.lastIndexOf("node_modules/");
    if (nm < 0 || !isObj(e) || e["link"] === true) return false;
    const real = typeof e["name"] === "string" ? e["name"] : key.slice(nm + 13);
    return real === name && typeof e["version"] === "string" && versions.has(e["version"]);
  };
  const doomed = Object.keys(pkgs).filter(isCopy);
  for (const k of Object.keys(pkgs)) if (doomed.some((d) => k === d || k.startsWith(d + "/"))) delete pkgs[k];
  const indent = /\n([ \t]+)"/.exec(text)?.[1] ?? "  ";
  return JSON.stringify(j, null, indent) + "\n";
}
