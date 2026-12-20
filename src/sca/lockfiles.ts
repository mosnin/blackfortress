// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Lockfile parsers. Each parser turns one lockfile into PackageRefs with the
// exact installed versions. Dependencies that have no registry version to
// match against advisories (workspace members, links, local paths, git and
// tarball URLs) are skipped and counted in `unresolved`.

import type { Ecosystem, PackageRef, SourceFile } from "../model.js";
import { isMap, parseYaml, str, type YamlMap, type YamlValue } from "./yaml.js";
import { isTable, parseToml, type TomlTable, type TomlValue } from "./toml.js";
import { compareSemver, parsePep440, parseSemver } from "./version.js";

export type LockfileKind =
  | "npm"
  | "pnpm"
  | "yarn"
  | "bun"
  | "requirements"
  | "pipfile"
  | "poetry"
  | "uv"
  | "gomod"
  | "gosum"
  | "cargo"
  | "gemfile"
  | "composer";

export interface LockfileParseResult {
  packages: PackageRef[];
  errors: string[];
  /** Dependencies seen but not matchable (workspace, link, file, git, url, unpinned). */
  unresolved: number;
  /** Lockfiles that were parsed (successfully or not), in input order. */
  lockfiles: string[];
}

interface ParseOutput {
  packages: PackageRef[];
  unresolved: number;
}

/** Reads a file next to the lockfile, or undefined. Used to tell direct dependencies apart. */
export type SiblingReader = (name: string) => string | undefined;

export function lockfileKind(path: string): LockfileKind | null {
  const base = path.slice(path.lastIndexOf("/") + 1);
  switch (base) {
    case "package-lock.json":
    case "npm-shrinkwrap.json":
      return "npm";
    case "pnpm-lock.yaml":
      return "pnpm";
    case "yarn.lock":
      return "yarn";
    case "bun.lock":
      return "bun";
    case "Pipfile.lock":
      return "pipfile";
    case "poetry.lock":
      return "poetry";
    case "uv.lock":
      return "uv";
    case "go.mod":
      return "gomod";
    case "go.sum":
      return "gosum";
    case "Cargo.lock":
      return "cargo";
    case "Gemfile.lock":
      return "gemfile";
    case "composer.lock":
      return "composer";
  }
  if (isRequirementsPath(path)) return "requirements";
  return null;
}

/**
 * pip requirements files: requirements.txt, requirements-dev.txt,
 * dev-requirements.txt, test_requirements.txt, and any .txt file inside a
 * directory named requirements (requirements/base.txt).
 */
export function isRequirementsPath(path: string): boolean {
  const base = path.slice(path.lastIndexOf("/") + 1);
  if (/^(?:[\w.-]*[-_.])?requirements(?:[-_.][\w.-]*)?\.txt$/i.test(base)) return true;
  return /\.txt$/i.test(base) && /(?:^|\/)requirements\//i.test(path);
}

function dirOf(path: string): string {
  const i = path.lastIndexOf("/");
  return i < 0 ? "" : path.slice(0, i + 1);
}

export function parseLockfiles(files: SourceFile[]): LockfileParseResult {
  const byPath = new Map(files.map((f) => [f.path, f]));
  const result: LockfileParseResult = { packages: [], errors: [], unresolved: 0, lockfiles: [] };
  for (const f of files) {
    const kind = lockfileKind(f.path);
    if (!kind) continue;
    const dir = dirOf(f.path);
    // go.sum on its own only matters when there is no go.mod beside it; a
    // legacy go.mod (go < 1.17) merges it in below.
    if (kind === "gosum" && byPath.has(dir + "go.mod")) continue;
    result.lockfiles.push(f.path);
    const sibling: SiblingReader = (name) => {
      const s = byPath.get(dir + name);
      if (!s) return undefined;
      try {
        return s.read();
      } catch {
        return undefined;
      }
    };
    const include: IncludeReader = (target) => {
      const s = byPath.get(target);
      if (!s) return undefined;
      try {
        return { path: target, text: s.read() };
      } catch {
        return undefined;
      }
    };
    try {
      const out = kind === "requirements" ? parseRequirements(f.path, f.read(), include) : parseLockfile(f.path, f.read(), sibling);
      result.packages.push(...out.packages);
      result.unresolved += out.unresolved;
    } catch (e) {
      result.errors.push(`${f.path}: ${(e as Error).message}`);
    }
  }
  result.packages.sort(comparePackageRefs);
  return result;
}

/** Reads a discovered file by its normalized path relative to the scan root, for -r includes. */
export type IncludeReader = (rootRelativePath: string) => { path: string; text: string } | undefined;

/** Resolves "." and ".." in a relative POSIX path; null when it climbs above the root or is absolute. */
function normalizeRel(p: string): string | null {
  if (p.startsWith("/") || /^[A-Za-z]:/.test(p)) return null;
  const out: string[] = [];
  for (const part of p.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") {
      if (out.length === 0) return null;
      out.pop();
    } else out.push(part);
  }
  return out.join("/");
}

function comparePackageRefs(a: PackageRef, b: PackageRef): number {
  return cmp(a.manifest, b.manifest) || cmp(a.ecosystem, b.ecosystem) || cmp(a.name, b.name) || cmp(a.version, b.version);
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** Parses one lockfile by its file name. Throws on malformed input. */
export function parseLockfile(path: string, text: string, sibling: SiblingReader = () => undefined): ParseOutput {
  const kind = lockfileKind(path);
  switch (kind) {
    case "npm":
      return parseNpmLock(path, text, sibling);
    case "pnpm":
      return parsePnpmLock(path, text);
    case "yarn":
      return /^__metadata:/m.test(text) ? parseYarnBerry(path, text) : parseYarnV1(path, text, sibling);
    case "bun":
      return parseBunLock(path, text);
    case "requirements":
      return parseRequirements(path, text);
    case "pipfile":
      return parsePipfileLock(path, text);
    case "poetry":
      return parsePoetryLock(path, text, sibling);
    case "uv":
      return parseUvLock(path, text);
    case "gomod":
      return parseGoMod(path, text, sibling);
    case "gosum":
      return parseGoSum(path, text);
    case "cargo":
      return parseCargoLock(path, text);
    case "gemfile":
      return parseGemfileLock(path, text);
    case "composer":
      return parseComposerLock(path, text, sibling);
    default:
      throw new Error("not a supported lockfile");
  }
}

// ---------- shared helpers ----------

class Collector {
  private readonly map = new Map<string, PackageRef>();
  unresolved = 0;
  constructor(
    private readonly ecosystem: Ecosystem,
    private readonly manifest: string,
  ) {}

  add(name: string, version: string, direct?: boolean, path?: string[], license?: string): void {
    if (!name || !version) {
      this.unresolved++;
      return;
    }
    const key = name + "@" + version;
    const existing = this.map.get(key);
    if (existing) {
      if (license && existing.license === undefined) existing.license = license;
      if (direct === true) existing.direct = true;
      else if (direct === false && existing.direct === undefined) existing.direct = false;
      if (!existing.path && path && !existing.direct) existing.path = path;
      if (existing.direct) delete existing.path;
      return;
    }
    const ref: PackageRef = { ecosystem: this.ecosystem, name, version, manifest: this.manifest };
    if (direct !== undefined) ref.direct = direct;
    if (license) ref.license = license;
    if (path && path.length > 1 && !direct) ref.path = path;
    this.map.set(key, ref);
  }

  done(): ParseOutput {
    return { packages: [...this.map.values()], unresolved: this.unresolved };
  }
}

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
type JsonObj = { [k: string]: Json };

function isObj(v: unknown): v is JsonObj {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function jstr(v: Json | undefined): string | undefined {
  return typeof v === "string" ? v : undefined;
}

function parseJson(text: string): Json {
  return JSON.parse(text.replace(/^\uFEFF/, "")) as Json;
}

/** PEP 503 normalized project name. */
export function normalizePyPIName(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, "-");
}

function isSemverVersion(v: string): boolean {
  return parseSemver(v) !== null && /^\d/.test(v);
}

function objKeys(...objs: (Json | undefined)[]): string[] {
  const out: string[] = [];
  for (const o of objs) if (isObj(o)) out.push(...Object.keys(o));
  return out;
}

/** Splits an npm install path "a/@s/b/c" into package names ["a", "@s/b", "c"]. */
function splitNpmNames(p: string): string[] {
  const parts = p.split("/").filter(Boolean);
  const out: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i]!;
    if (seg.startsWith("@") && i + 1 < parts.length) {
      out.push(seg + "/" + parts[i + 1]);
      i++;
    } else out.push(seg);
  }
  return out;
}

/** Splits "name@ref" where the name may be scoped ("@s/x@1.0.0"). */
function splitAt(spec: string): { name: string; ref: string } | null {
  const at = spec.indexOf("@", 1);
  if (at <= 0) return null;
  return { name: spec.slice(0, at), ref: spec.slice(at + 1) };
}

function packageJsonDeps(sibling: SiblingReader): Map<string, string> | undefined {
  const raw = sibling("package.json");
  if (raw === undefined) return undefined;
  try {
    const j = parseJson(raw);
    if (!isObj(j)) return undefined;
    const m = new Map<string, string>();
    for (const k of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
      const d = j[k];
      if (isObj(d)) for (const [n, r] of Object.entries(d)) if (typeof r === "string") m.set(n, r);
    }
    return m;
  } catch {
    return undefined;
  }
}

const NON_REGISTRY_REF = /^(file:|link:|portal:|workspace:|git\+|git:|github:|gitlab:|bitbucket:|https?:|ssh:|exec:)/;

// ---------- npm: package-lock.json / npm-shrinkwrap.json ----------

function parseNpmLock(path: string, text: string, sibling: SiblingReader): ParseOutput {
  const j = parseJson(text);
  if (!isObj(j)) throw new Error("expected a JSON object");
  const c = new Collector("npm", path);
  const pkgs = j["packages"];
  if (isObj(pkgs)) {
    // Direct dependencies per install prefix: "" for the root, "packages/a/"
    // for a workspace member. Workspace members' dependencies are direct too;
    // npm hoists them to the root node_modules, so the root prefix takes the
    // union of every member's list.
    const depsOf = (e: Json | undefined): string[] => (isObj(e) ? objKeys(e["dependencies"], e["devDependencies"], e["optionalDependencies"], e["peerDependencies"]) : []);
    const directByPrefix = new Map<string, Set<string>>();
    const rootDirect = new Set(depsOf(pkgs[""]));
    for (const [key, e] of Object.entries(pkgs)) {
      if (key === "" || key.includes("node_modules/") || !isObj(e)) continue;
      const ds = depsOf(e);
      directByPrefix.set(key + "/", new Set(ds));
      for (const d of ds) rootDirect.add(d);
    }
    directByPrefix.set("", rootDirect);
    for (const [key, e] of Object.entries(pkgs)) {
      if (key === "" || !isObj(e)) continue;
      const nm = key.lastIndexOf("node_modules/");
      if (nm < 0 || e["link"] === true) {
        c.unresolved++;
        continue;
      }
      const installName = key.slice(nm + "node_modules/".length);
      const name = jstr(e["name"]) ?? installName;
      const version = jstr(e["version"]);
      const resolved = jstr(e["resolved"]) ?? "";
      if (!version || !isSemverVersion(version) || /^(git|file:|link:|github:)/.test(resolved)) {
        c.unresolved++;
        continue;
      }
      const prefix = key.slice(0, nm);
      const memberDirect = directByPrefix.get(prefix);
      const topLevel = memberDirect !== undefined && !installName.includes("node_modules/");
      const chain = key.startsWith("node_modules/") ? splitNpmNames(key.split("node_modules/").join("/")) : undefined;
      c.add(name, version, topLevel && memberDirect.has(installName), chain);
    }
    return c.done();
  }
  // lockfileVersion 1: nested "dependencies".
  const pj = packageJsonDeps(sibling);
  const walk = (deps: Json | undefined, parents: string[], depth: number): void => {
    if (!isObj(deps) || depth > 64) return;
    for (const [installName, e] of Object.entries(deps)) {
      if (!isObj(e)) continue;
      let name = installName;
      let version = jstr(e["version"]) ?? "";
      if (version.startsWith("npm:")) {
        const s = splitAt(version.slice(4));
        if (s) {
          name = s.name;
          version = s.ref;
        }
      }
      const chain = [...parents, installName];
      if (!isSemverVersion(version) || /^git/.test(jstr(e["resolved"]) ?? "")) c.unresolved++;
      else c.add(name, version, parents.length === 0 && pj ? pj.has(installName) : parents.length > 0 ? false : undefined, chain);
      walk(e["dependencies"], chain, depth + 1);
    }
  };
  walk(j["dependencies"], [], 0);
  return c.done();
}

// ---------- pnpm-lock.yaml (v5 to v9) ----------

function stripPnpmPeers(v: string): string {
  return v.split("(")[0]!.split("_")[0]!;
}

/** Splits a pnpm packages key into name and version, or null for non-registry keys. */
export function parsePnpmKey(rawKey: string, major: number): { name: string; version: string } | null {
  const key = rawKey.startsWith("/") ? rawKey.slice(1) : rawKey;
  let name: string;
  let version: string;
  if (major >= 6 || (major === 0 && /^(@[^/]+\/)?[^/@]+@/.test(key))) {
    const s = splitAt(key);
    if (!s) return null;
    name = s.name;
    version = s.ref.split("(")[0]!;
  } else {
    const parts = key.split("/");
    if (parts[0]?.startsWith("@")) {
      if (parts.length !== 3) return null;
      name = parts[0] + "/" + parts[1];
      version = parts[2]!;
    } else {
      if (parts.length !== 2) return null;
      name = parts[0]!;
      version = parts[1]!;
    }
    version = version.split("_")[0]!.split("(")[0]!;
  }
  if (!isSemverVersion(version)) return null;
  return { name, version };
}

function pnpmDepVersion(v: YamlValue | undefined): string | undefined {
  if (typeof v === "string") return v;
  if (isMap(v)) return str(v["version"]);
  return undefined;
}

function parsePnpmLock(path: string, text: string): ParseOutput {
  const y = parseYaml(text);
  if (!isMap(y)) throw new Error("expected a YAML mapping");
  const lv = str(y["lockfileVersion"]);
  const major = lv ? Math.floor(Number(lv)) || 0 : 0;
  const c = new Collector("npm", path);
  const direct = new Set<string>();
  const importerBlocks: YamlMap[] = [];
  const importers = y["importers"];
  if (isMap(importers)) for (const v of Object.values(importers)) if (isMap(v)) importerBlocks.push(v);
  importerBlocks.push(y);
  for (const block of importerBlocks) {
    for (const section of ["dependencies", "devDependencies", "optionalDependencies"]) {
      const deps = block[section];
      if (!isMap(deps)) continue;
      for (const [name, v] of Object.entries(deps)) {
        const ver = pnpmDepVersion(v);
        if (!ver) continue;
        if (ver.startsWith("link:") || ver.startsWith("file:")) {
          c.unresolved++;
          continue;
        }
        // v5/v6 may store an alias or path as "/name/1.0.0" or "/name@1.0.0".
        if (/^\d/.test(ver)) direct.add(name + "@" + stripPnpmPeers(ver));
        else {
          // An alias or path form: "/real/1.0.0" (v5), "/real@1.0.0" (v6), "real@1.0.0" (v9).
          const k = parsePnpmKey(ver, major);
          if (k) direct.add(k.name + "@" + k.version);
        }
      }
    }
  }
  const pkgs = y["packages"];
  if (isMap(pkgs)) {
    for (const [key, entry] of Object.entries(pkgs)) {
      const k = parsePnpmKey(key, major);
      const res = isMap(entry) ? entry["resolution"] : undefined;
      const resType = isMap(res) ? str(res["type"]) : undefined;
      const nonRegistry = resType === "git" || resType === "directory" || (isMap(res) && str(res["tarball"]) !== undefined && str(res["integrity"]) === undefined);
      if (!k || nonRegistry) {
        c.unresolved++;
        continue;
      }
      const isDirect = direct.has(k.name + "@" + k.version);
      c.add(k.name, k.version, isDirect, undefined);
    }
  }
  return c.done();
}

// ---------- yarn.lock v1 ----------

function unquoteYarn(s: string): string {
  const t = s.trim();
  return t.length >= 2 && t.startsWith('"') && t.endsWith('"') ? t.slice(1, -1) : t;
}

function parseYarnV1(path: string, text: string, sibling: SiblingReader): ParseOutput {
  const c = new Collector("npm", path);
  const pj = packageJsonDeps(sibling);
  const lines = text.split(/\r?\n/);
  let specs: string[] | null = null;
  let version: string | undefined;
  let resolved = "";
  const flush = (): void => {
    if (!specs) return;
    let name: string | undefined;
    let nonRegistry = false;
    let isDirect = false;
    for (const spec of specs) {
      const s = splitAt(spec);
      if (!s) continue;
      let ref = s.ref;
      let n = s.name;
      if (ref.startsWith("npm:")) {
        const inner = ref.slice(4);
        const a = splitAt(inner);
        if (a) {
          n = a.name;
          ref = a.ref;
        } else if (!/^[\^~<>=*\d]/.test(inner)) n = inner;
      }
      if (NON_REGISTRY_REF.test(ref) || ref.includes("/") && !ref.startsWith("npm:")) nonRegistry = true;
      name ??= n;
      if (pj && pj.get(s.name) === s.ref) isDirect = true;
    }
    if (/^(git|file:|github:)/.test(resolved) || /^https?:\/\/codeload\./.test(resolved)) nonRegistry = true;
    if (!name || !version || nonRegistry || !isSemverVersion(version)) c.unresolved++;
    else c.add(name, version, pj ? isDirect : undefined, undefined);
    specs = null;
    version = undefined;
    resolved = "";
  };
  for (const line of lines) {
    if (line.trim() === "" || line.trimStart().startsWith("#")) continue;
    if (!/^\s/.test(line)) {
      flush();
      const head = line.replace(/:\s*$/, "");
      specs = head.split(",").map(unquoteYarn).filter(Boolean);
      continue;
    }
    const m = /^ {2}(version|resolved)\s+(.+)$/.exec(line);
    if (m && specs) {
      if (m[1] === "version") version = unquoteYarn(m[2]!);
      else resolved = unquoteYarn(m[2]!);
    }
  }
  flush();
  return c.done();
}

// ---------- yarn.lock berry (v2+) ----------

function berryResolution(res: string, depth = 0): { name: string; version: string } | null {
  const s = splitAt(res);
  if (!s || depth > 3) return null;
  if (s.ref.startsWith("npm:")) {
    const v = s.ref.slice(4);
    const alias = splitAt(v);
    if (alias) return { name: alias.name, version: alias.ref };
    return { name: s.name, version: v };
  }
  if (s.ref.startsWith("patch:")) {
    const inner = decodeURIComponent(s.ref.slice(6).split("#")[0]!);
    return berryResolution(inner, depth + 1);
  }
  return null;
}

function parseYarnBerry(path: string, text: string): ParseOutput {
  const y = parseYaml(text);
  if (!isMap(y)) throw new Error("expected a YAML mapping");
  const c = new Collector("npm", path);
  const directDescriptors = new Set<string>();
  for (const [, entry] of Object.entries(y)) {
    if (!isMap(entry)) continue;
    const res = str(entry["resolution"]) ?? "";
    const s = splitAt(res);
    if (!s || !s.ref.startsWith("workspace:")) continue;
    for (const sec of ["dependencies", "devDependencies", "peerDependencies"]) {
      const deps = entry[sec];
      if (isMap(deps)) for (const [n, r] of Object.entries(deps)) if (typeof r === "string") directDescriptors.add(n + "@" + (r.includes(":") ? r : "npm:" + r));
    }
  }
  for (const [key, entry] of Object.entries(y)) {
    if (key === "__metadata" || !isMap(entry)) continue;
    const res = str(entry["resolution"]) ?? "";
    const r = berryResolution(res);
    const version = str(entry["version"]) ?? r?.version;
    if (!r || !version || !isSemverVersion(version)) {
      c.unresolved++;
      continue;
    }
    const descriptors = key.split(",").map((d) => d.trim());
    const isDirect = descriptors.some((d) => directDescriptors.has(d));
    c.add(r.name, version, isDirect, undefined);
  }
  return c.done();
}

// ---------- bun.lock (text, JSONC) ----------

/** Removes // and block comments and trailing commas outside strings. */
export function stripJsonc(text: string): string {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const ch = text[i]!;
    if (ch === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (ch === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
    } else if (ch === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end < 0 ? text.length : end + 2;
    } else if (ch === ",") {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j]!)) j++;
      if (text[j] === "}" || text[j] === "]") i++;
      else {
        out += ch;
        i++;
      }
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

function parseBunLock(path: string, text: string): ParseOutput {
  const j = parseJson(stripJsonc(text));
  if (!isObj(j)) throw new Error("expected a JSON object");
  const c = new Collector("npm", path);
  const direct = new Set<string>();
  const ws = j["workspaces"];
  if (isObj(ws)) {
    for (const w of Object.values(ws)) {
      if (isObj(w)) for (const k of objKeys(w["dependencies"], w["devDependencies"], w["optionalDependencies"], w["peerDependencies"])) direct.add(k);
    }
  }
  const pkgs = j["packages"];
  if (isObj(pkgs)) {
    for (const [key, e] of Object.entries(pkgs)) {
      const first = Array.isArray(e) ? jstr(e[0]) : undefined;
      const s = first ? splitAt(first) : null;
      if (!s || NON_REGISTRY_REF.test(s.ref) || !isSemverVersion(s.ref)) {
        c.unresolved++;
        continue;
      }
      const chain = splitNpmNames(key);
      const topLevel = chain.length === 1;
      c.add(s.name, s.ref, topLevel && direct.has(key), chain);
    }
  }
  return c.done();
}

// ---------- requirements*.txt ----------

const MAX_REQUIREMENT_INCLUDES = 32;

function parseRequirements(path: string, text: string, include?: IncludeReader): ParseOutput {
  const c = new Collector("PyPI", path);
  readRequirements(c, path, text, include, new Set([path]), 0);
  return c.done();
}

/**
 * Collects pins from one requirements file, following "-r" and
 * "--requirement" includes relative to the including file. An included file
 * that is itself a requirements file is parsed on its own, so it is not
 * followed here (no duplicate findings). Constraint files (-c) only limit
 * versions, so they are not followed.
 */
function readRequirements(c: Collector, path: string, text: string, include: IncludeReader | undefined, seen: Set<string>, depth: number): void {
  const joined = text.replace(/\\\r?\n/g, " ");
  const dir = path.lastIndexOf("/") >= 0 ? path.slice(0, path.lastIndexOf("/") + 1) : "";
  for (const raw of joined.split(/\r?\n/)) {
    const line = raw.replace(/(^|\s)#.*$/, "").trim();
    if (!line) continue;
    if (/^-(e|-editable)\b/.test(line)) {
      c.unresolved++;
      continue;
    }
    const inc = /^(?:-r|--requirement)(?:\s*=?\s*)(\S+)$/.exec(line);
    if (inc && include) {
      const ref = inc[1]!;
      const target = normalizeRel(dir + ref);
      if (target === null || seen.has(target) || isRequirementsPath(target) || depth >= 8 || seen.size >= MAX_REQUIREMENT_INCLUDES) continue;
      const got = include(target);
      if (!got) continue;
      seen.add(got.path);
      readRequirements(c, got.path, got.text, include, seen, depth + 1);
      continue;
    }
    if (line.startsWith("-")) continue; // -c, --index-url and other options
    const req = line.replace(/\s+--?[a-z][a-z-]*(=\S+|\s+\S+)?/gi, "").trim();
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(===|==)\s*([^\s;,]+)\s*(;.*)?$/.exec(req);
    if (!m || m[4]!.includes("*") || !parsePep440(m[4]!)) {
      // Unpinned ranges, URLs and local paths cannot be matched to one version.
      c.unresolved++;
      continue;
    }
    c.add(normalizePyPIName(m[1]!), m[4]!, true, undefined);
  }
}

// ---------- Pipfile.lock ----------

function parsePipfileLock(path: string, text: string): ParseOutput {
  const j = parseJson(text);
  if (!isObj(j)) throw new Error("expected a JSON object");
  const c = new Collector("PyPI", path);
  for (const section of ["default", "develop"]) {
    const deps = j[section];
    if (!isObj(deps)) continue;
    for (const [name, e] of Object.entries(deps)) {
      if (!isObj(e)) continue;
      const v = jstr(e["version"]);
      if (!v || !v.startsWith("==") || e["git"] !== undefined || e["path"] !== undefined || e["file"] !== undefined) {
        c.unresolved++;
        continue;
      }
      c.add(normalizePyPIName(name), v.replace(/^===?/, ""), undefined, undefined);
    }
  }
  return c.done();
}

// ---------- poetry.lock ----------

function pyprojectDirect(sibling: SiblingReader): Set<string> | undefined {
  const raw = sibling("pyproject.toml");
  if (raw === undefined) return undefined;
  let t: TomlTable;
  try {
    t = parseToml(raw);
  } catch {
    return undefined;
  }
  const out = new Set<string>();
  const addKeys = (v: TomlValue | undefined): void => {
    if (isTable(v)) for (const k of Object.keys(v)) if (k.toLowerCase() !== "python") out.add(normalizePyPIName(k));
  };
  const addReqs = (v: TomlValue | undefined): void => {
    if (!Array.isArray(v)) return;
    for (const r of v) {
      const m = typeof r === "string" ? /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(r) : null;
      if (m) out.add(normalizePyPIName(m[1]!));
    }
  };
  const tool = t["tool"];
  const poetry = isTable(tool) ? tool["poetry"] : undefined;
  if (isTable(poetry)) {
    addKeys(poetry["dependencies"]);
    addKeys(poetry["dev-dependencies"]);
    const groups = poetry["group"];
    if (isTable(groups)) for (const g of Object.values(groups)) if (isTable(g)) addKeys(g["dependencies"]);
  }
  const project = t["project"];
  if (isTable(project)) {
    addReqs(project["dependencies"]);
    const opt = project["optional-dependencies"];
    if (isTable(opt)) for (const v of Object.values(opt)) addReqs(v);
  }
  return out;
}

function tomlPackages(t: TomlTable): TomlTable[] {
  const p = t["package"];
  return Array.isArray(p) ? p.filter(isTable) : [];
}

function tstr(v: TomlValue | undefined): string | undefined {
  return typeof v === "string" ? v : undefined;
}

function parsePoetryLock(path: string, text: string, sibling: SiblingReader): ParseOutput {
  const t = parseToml(text);
  const c = new Collector("PyPI", path);
  const direct = pyprojectDirect(sibling);
  for (const p of tomlPackages(t)) {
    const name = tstr(p["name"]);
    const version = tstr(p["version"]);
    const src = p["source"];
    const srcType = isTable(src) ? tstr(src["type"]) : undefined;
    if (!name || !version || (srcType && srcType !== "legacy") || !parsePep440(version)) {
      c.unresolved++;
      continue;
    }
    const n = normalizePyPIName(name);
    c.add(n, version, direct ? direct.has(n) : undefined, undefined);
  }
  return c.done();
}

// ---------- uv.lock ----------

function parseUvLock(path: string, text: string): ParseOutput {
  const t = parseToml(text);
  const c = new Collector("PyPI", path);
  const pkgs = tomlPackages(t);
  const direct = new Set<string>();
  let haveRoot = false;
  const depNames = (v: TomlValue | undefined): void => {
    if (!Array.isArray(v)) return;
    for (const d of v) if (isTable(d) && typeof d["name"] === "string") direct.add(normalizePyPIName(d["name"]));
  };
  for (const p of pkgs) {
    const src = p["source"];
    if (isTable(src) && (src["editable"] !== undefined || src["virtual"] !== undefined)) {
      haveRoot = true;
      depNames(p["dependencies"]);
      for (const key of ["optional-dependencies", "dev-dependencies"]) {
        const groups = p[key];
        if (isTable(groups)) for (const g of Object.values(groups)) depNames(g);
      }
    }
  }
  for (const p of pkgs) {
    const name = tstr(p["name"]);
    const version = tstr(p["version"]);
    const src = p["source"];
    const fromRegistry = isTable(src) && src["registry"] !== undefined;
    if (!name || !version || !fromRegistry || !parsePep440(version)) {
      c.unresolved++;
      continue;
    }
    const n = normalizePyPIName(name);
    c.add(n, version, haveRoot ? direct.has(n) : undefined, undefined);
  }
  return c.done();
}

// ---------- go.mod / go.sum ----------

function goTokens(line: string): string[] {
  const out: string[] = [];
  const re = /"((?:[^"\\]|\\.)*)"|`([^`]*)`|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line))) out.push(m[1] ?? m[2] ?? m[3]!);
  return out;
}

function isGoLocalPath(p: string): boolean {
  return p.startsWith("./") || p.startsWith("../") || p.startsWith("/") || /^[A-Za-z]:[\\/]/.test(p);
}

/**
 * True when the go directive is missing or older than 1.17. Before 1.17,
 * go.mod lists only direct requirements, so the transitive build list is
 * visible only through go.sum.
 */
export function goModIsLegacy(text: string): boolean {
  const m = /^\s*go\s+(\d+)\.(\d+)/m.exec(text);
  if (!m) return true;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  return major < 1 || (major === 1 && minor < 17);
}

function parseGoMod(path: string, text: string, sibling: SiblingReader = () => undefined): ParseOutput {
  const c = new Collector("Go", path);
  const reqs: { mod: string; version: string; direct: boolean }[] = [];
  const replaces: { old: string; oldVersion?: string; mod: string; version?: string }[] = [];
  let block: string | null = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const commentAt = rawLine.indexOf("//");
    const comment = commentAt >= 0 ? rawLine.slice(commentAt + 2) : "";
    const line = (commentAt >= 0 ? rawLine.slice(0, commentAt) : rawLine).trim();
    if (!line) continue;
    let directive: string;
    let rest: string;
    if (block) {
      if (line === ")") {
        block = null;
        continue;
      }
      directive = block;
      rest = line;
    } else {
      const m = /^(\w+)\s*(.*)$/.exec(line);
      if (!m) continue;
      directive = m[1]!;
      rest = m[2]!.trim();
      if (rest === "(") {
        block = directive;
        continue;
      }
    }
    const toks = goTokens(rest);
    if (directive === "require" && toks.length >= 2) {
      reqs.push({ mod: toks[0]!, version: toks[1]!, direct: !/\bindirect\b/.test(comment) });
    } else if (directive === "replace") {
      const arrow = toks.indexOf("=>");
      if (arrow < 1) continue;
      replaces.push({ old: toks[0]!, oldVersion: arrow === 2 ? toks[1] : undefined, mod: toks[arrow + 1] ?? "", version: toks[arrow + 2] });
    }
  }
  for (const r of reqs) {
    const rep = replaces.find((x) => x.old === r.mod && (!x.oldVersion || x.oldVersion === r.version));
    let mod = r.mod;
    let version = r.version;
    if (rep) {
      if (!rep.version || isGoLocalPath(rep.mod)) {
        c.unresolved++;
        continue;
      }
      mod = rep.mod;
      version = rep.version;
    }
    if (!/^v\d/.test(version)) {
      c.unresolved++;
      continue;
    }
    c.add(mod, version, r.direct, undefined);
  }
  if (goModIsLegacy(text)) {
    const sum = sibling("go.sum");
    if (sum !== undefined) {
      const listed = new Set(reqs.map((r) => r.mod));
      for (const rep of replaces) listed.add(rep.old);
      // Highest version per module that go.mod does not already pin: transitive modules.
      for (const [mod, ver] of goSumBest(sum)) if (!listed.has(mod)) c.add(mod, ver, false, undefined);
    }
  }
  return c.done();
}

function goSumBest(text: string): Map<string, string> {
  const best = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim().split(/\s+/);
    if (t.length < 3) continue;
    const [mod, ver] = t as [string, string];
    if (ver.endsWith("/go.mod") || !/^v\d/.test(ver)) continue;
    const prev = best.get(mod);
    if (!prev || compareSemver(ver, prev) > 0) best.set(mod, ver);
  }
  return best;
}

function parseGoSum(path: string, text: string): ParseOutput {
  const c = new Collector("Go", path);
  for (const [mod, ver] of goSumBest(text)) c.add(mod, ver, undefined, undefined);
  return c.done();
}

// ---------- Cargo.lock ----------

function parseCargoLock(path: string, text: string): ParseOutput {
  const t = parseToml(text);
  const c = new Collector("crates.io", path);
  const pkgs = tomlPackages(t);
  const direct = new Set<string>();
  let haveRoot = false;
  for (const p of pkgs) {
    if (p["source"] !== undefined) continue;
    haveRoot = true;
    const deps = p["dependencies"];
    if (Array.isArray(deps)) for (const d of deps) if (typeof d === "string") direct.add(d.split(" ")[0]!);
  }
  for (const p of pkgs) {
    const name = tstr(p["name"]);
    const version = tstr(p["version"]);
    const source = tstr(p["source"]);
    if (!name || !version || !source || !/^(registry|sparse)\+/.test(source) || !isSemverVersion(version)) {
      c.unresolved++;
      continue;
    }
    c.add(name, version, haveRoot ? direct.has(name) : undefined, undefined);
  }
  return c.done();
}

// ---------- Gemfile.lock ----------

function parseGemfileLock(path: string, text: string): ParseOutput {
  const c = new Collector("RubyGems", path);
  let section = "";
  const specs: { name: string; version: string; local: boolean }[] = [];
  const direct = new Set<string>();
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    if (/^\S/.test(line)) {
      section = line.trim();
      continue;
    }
    if (section === "GEM" || section === "GIT" || section === "PATH") {
      const m = /^ {4}([^\s(]+) \(([^)]+)\)$/.exec(line);
      if (m) specs.push({ name: m[1]!, version: m[2]!, local: section !== "GEM" });
    } else if (section === "DEPENDENCIES") {
      const m = /^ {2}([^\s(!]+)/.exec(line);
      if (m) direct.add(m[1]!);
    }
  }
  for (const s of specs) {
    // Platform-specific gems carry a suffix such as "-x86_64-linux" or "-java".
    const version = s.version.replace(/-[a-z].*$/i, "");
    if (s.local || !/^\d/.test(version)) {
      c.unresolved++;
      continue;
    }
    c.add(s.name, version, direct.size > 0 ? direct.has(s.name) : undefined, undefined);
  }
  return c.done();
}

// ---------- composer.lock ----------

/** composer.lock "license": an array of SPDX ids, any of which may be chosen. */
function composerLicense(v: Json | undefined): string | undefined {
  const list = Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.trim() !== "") : typeof v === "string" && v.trim() ? [v] : [];
  if (list.length === 0) return undefined;
  const parts = list.map((x) => x.trim()).map((x) => (/\s/.test(x) && list.length > 1 ? `(${x})` : x));
  return parts.join(" OR ");
}

function parseComposerLock(path: string, text: string, sibling: SiblingReader): ParseOutput {
  const j = parseJson(text);
  if (!isObj(j)) throw new Error("expected a JSON object");
  const c = new Collector("Packagist", path);
  let direct: Set<string> | undefined;
  const raw = sibling("composer.json");
  if (raw !== undefined) {
    try {
      const cj = parseJson(raw);
      if (isObj(cj)) direct = new Set(objKeys(cj["require"], cj["require-dev"]).map((n) => n.toLowerCase()));
    } catch {
      direct = undefined;
    }
  }
  for (const section of ["packages", "packages-dev"]) {
    const list = j[section];
    if (!Array.isArray(list)) continue;
    for (const p of list) {
      if (!isObj(p)) continue;
      const name = jstr(p["name"]);
      let version = jstr(p["version"]);
      const distType = isObj(p["dist"]) ? jstr(p["dist"]["type"]) : undefined;
      if (!name || !version || /^dev-|-dev$|\.x-dev$/i.test(version) || distType === "path") {
        c.unresolved++;
        continue;
      }
      version = version.replace(/^v(?=\d)/i, "");
      if (!/^\d/.test(version)) {
        c.unresolved++;
        continue;
      }
      c.add(name.toLowerCase(), version, direct ? direct.has(name.toLowerCase()) : undefined, undefined, composerLicense(p["license"]));
    }
  }
  return c.done();
}
