// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Lockfile parsers. Each parser turns one lockfile into PackageRefs with the
// exact installed versions. Dependencies that have no registry version to
// match against advisories (workspace members, links, local paths, git and
// tarball URLs) are skipped and counted in `unresolved`. Whatever suggests
// that the file holds more than was read (an unknown format version, a
// truncated file, an entry without a readable version) becomes a gap: the
// packages found still count, but the file does not pass as fully read.
//
// What an npm lockfile installs is decided by the download URL, not by the
// version written beside it, so both are read and a difference is a gap.

import type { Ecosystem, PackageRef, SourceFile, UncomparedPackage, UnreadFile } from "../model.js";
import { isMap, parseYaml, str, type YamlMap, type YamlValue } from "./yaml.js";
import { isTable, parseToml, type TomlTable, type TomlValue } from "./toml.js";
import { bareVersion, composerDownload, isPythonArchive, normalizePyPIName, npmDownload, PUBLIC_REGISTRY, pypiDownload, type Release } from "./download.js";
import { compareSemver, parsePep440, parseSemver } from "./version.js";

export { normalizePyPIName } from "./download.js";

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
  /** Files that were not read completely, parse errors included, in input order. */
  gaps: UnreadFile[];
  /** Registry requirements without an exact version, per requirements file. */
  unpinned: { path: string; names: string[] }[];
  /** What comes from a git or web address, and what downloads from an address that is not of the release it states. */
  notCompared: UncomparedPackage[];
  wrongDownloads: WrongDownload[];
}

/** An entry whose download address does not belong to the package and version it states. */
export interface WrongDownload extends Release {
  ecosystem: Ecosystem;
  /** The lockfile. */
  path: string;
  /** The address the lockfile gives. It can hold a credential. */
  address: string;
  /** The string in the lockfile that the address is part of, when it does not stand alone. */
  within?: string;
  /** The release the address names instead, when it names one. */
  names?: Release;
  /** 1-based, when the address was found in the text. */
  line?: number;
  direct?: boolean;
}

interface ParseOutput {
  packages: PackageRef[];
  unresolved: number;
  /** Why the file may hold more than was read. `path` when the problem is another file. */
  gaps: { reason: string; path?: string }[];
  /** Registry requirements without an exact version. */
  unpinned: string[];
  notCompared: Omit<UncomparedPackage, "path">[];
  wrong: Omit<WrongDownload, "path" | "line">[];
  /** Files this one includes, relative to the scan root. */
  includes?: string[];
  /** A text file that only its directory makes look like a requirements file. */
  prose?: boolean;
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
    case "gems.locked":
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
  return isRequirementsName(path) || /\.txt$/i.test(path) && /(?:^|\/)requirements\//i.test(path);
}

function isRequirementsName(path: string): boolean {
  return /^(?:[\w.-]*[-_.])?requirements(?:[-_.][\w.-]*)?\.txt$/i.test(path.slice(path.lastIndexOf("/") + 1));
}

function dirOf(path: string): string {
  const i = path.lastIndexOf("/");
  return i < 0 ? "" : path.slice(0, i + 1);
}

/** Parses every lockfile among `files`. `beside` holds manifests that are not scanned, to compare lockfiles with. */
export function parseLockfiles(files: SourceFile[], beside: readonly SourceFile[] = []): LockfileParseResult {
  const byPath = new Map([...beside, ...files].map((f) => [f.path, f]));
  /** Package names below a directory, for lockfiles that leave out the members of their own workspace. */
  const membersOf = (dir: string): ReadonlySet<string> => {
    const names = new Set<string>();
    for (const [path, f] of byPath) {
      if (!path.startsWith(dir) || !/(?:^|\/)package\.json$/.test(path)) continue;
      try {
        const j = parseJson(f.read());
        if (isObj(j) && typeof j["name"] === "string") names.add(j["name"]);
      } catch {
        // Not a manifest anything could install from.
      }
    }
    return names;
  };
  const included = new Set<string>();
  const prose = new Map<string, ParseOutput>();
  const result: LockfileParseResult = { packages: [], errors: [], unresolved: 0, lockfiles: [], gaps: [], unpinned: [], notCompared: [], wrongDownloads: [] };
  for (const f of files) {
    const kind = lockfileKind(f.path);
    if (!kind) continue;
    const dir = dirOf(f.path);
    // go.sum on its own only matters when there is no go.mod beside it; a
    // legacy go.mod (go < 1.17) merges it in below.
    if (kind === "gosum" && byPath.has(dir + "go.mod")) continue;
    const sibling: SiblingReader = (name) => {
      const path = normalizeRel(dir + name);
      const s = path === null ? undefined : byPath.get(path);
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
      const text = f.read();
      if (hasConflictMarkers(text)) throw new Error("the file holds merge conflict markers");
      const out = kind === "requirements" ? parseRequirements(f.path, text, include) : parseLockfile(f.path, text, sibling, () => membersOf(dir));
      for (const i of out.includes ?? []) included.add(i);
      if (out.prose) {
        prose.set(f.path, out);
        continue;
      }
      result.lockfiles.push(f.path);
      for (const p of out.packages) result.packages.push(p);
      result.unresolved += out.unresolved;
      for (const g of out.gaps) result.gaps.push({ path: g.path ?? f.path, reason: g.reason });
      for (const n of out.notCompared) result.notCompared.push({ path: f.path, ...n });
      if (out.wrong.length > 0) {
        const lines = linesOf(text, new Set(out.wrong.map((w) => w.within ?? w.address)));
        for (const w of out.wrong) {
          const line = lines.get(w.within ?? w.address)?.next().value;
          result.wrongDownloads.push({ ...w, path: f.path, ...(line === undefined ? {} : { line }) });
        }
      }
      if (out.unpinned.length > 0) result.unpinned.push({ path: f.path, names: out.unpinned });
    } catch (e) {
      const why = (e as Error).message;
      result.lockfiles.push(f.path);
      result.errors.push(`${f.path}: ${why}`);
      result.gaps.push({ path: f.path, reason: `failed to parse: ${oneLine(why)}` });
    }
  }
  // Text in a directory named requirements is a requirements file after all when one includes it.
  for (const [path, out] of prose) {
    if (!included.has(path)) continue;
    result.lockfiles.push(path);
    result.gaps.push(...out.gaps.map((g) => ({ path: g.path ?? path, reason: g.reason })));
  }
  result.packages.sort(comparePackageRefs);
  return result;
}

function hasConflictMarkers(text: string): boolean {
  return /^<{7}(?: |$)/m.test(text) && /^>{7}(?: |$)/m.test(text);
}

/** The lines on which each of `values` stands as a string of its own, in order. One pass over the text. */
function linesOf(text: string, values: ReadonlySet<string>): Map<string, Iterator<number, undefined>> {
  const found = new Map<string, number[]>();
  for (const [i, line] of text.split(/\r\n|\n|\r/).entries()) {
    for (const [token] of line.matchAll(/"(?:[^"\\]|\\.)*"?|'[^']*'?|[^\s"',{}]+/g)) {
      let value = token.replace(/^['"]|['"]$/g, "");
      if (token.startsWith('"') && token.includes("\\")) {
        try {
          value = String(JSON.parse(token));
        } catch {
          // Not a complete string; the text as it stands is the best there is.
        }
      }
      if (!values.has(value)) continue;
      const at = found.get(value);
      if (at) at.push(i + 1);
      else found.set(value, [i + 1]);
    }
  }
  return new Map([...found].map(([value, lines]) => [value, lines.values()]));
}

/** Parser messages can quote the file; keep them short and on one line. */
function oneLine(s: string): string {
  const t = s.replace(/[\s\p{Cc}]+/gu, " ").trim();
  return t.length > 120 ? t.slice(0, 117) + "..." : t;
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
export function parseLockfile(path: string, text: string, sibling: SiblingReader = () => undefined, members: () => ReadonlySet<string> = () => new Set()): ParseOutput {
  const kind = lockfileKind(path);
  switch (kind) {
    case "npm":
      return parseNpmLock(path, text, sibling);
    case "pnpm":
      return parsePnpmLock(path, text);
    case "yarn":
      return /^__metadata:/m.test(text) ? parseYarnBerry(path, text) : parseYarnV1(path, text, sibling, members);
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
      return parseCargoLock(path, text, sibling);
    case "gemfile":
      return parseGemfileLock(path, text, sibling);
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
  /** Entries that look like registry packages but whose version cannot be read. */
  unreadable = 0;
  readonly unpinned: string[] = [];
  readonly includes = new Set<string>();
  private readonly fromAddress = new Map<string, Omit<UncomparedPackage, "path">>();
  /** Entries that state one release and download another. */
  private readonly mismatched: string[] = [];
  private readonly wrong: Omit<WrongDownload, "path" | "line">[] = [];
  private readonly gaps: { reason: string; path?: string }[] = [];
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

  /** Adds an npm release as the lockfile states it and, when its download URL names another one, that one too. */
  addNpm(name: string, version: string, url: string | undefined, direct?: boolean, path?: string[], within?: string): void {
    this.add(name, version, direct, path);
    const from = registryTarball(url);
    if (url !== undefined && !npmDownload(url, { name, version })) this.misdirected({ name, version }, url, direct, from ?? undefined, within);
    if (from) this.compare({ name, version }, from, direct, path);
    else if (url !== undefined && PUBLIC_REGISTRY.test(url)) this.mismatched.push(`${name} ${version} from ${url}`);
  }

  /** `got` is what gets installed under the name of `stated`. */
  compare(stated: Release, got: Release, direct?: boolean, path?: string[]): void {
    if (sameRelease(stated, got)) return;
    this.add(got.name, got.version, direct, path);
    this.mismatched.push(`${stated.name} ${stated.version} is really ${got.name} ${got.version}`);
  }

  /** Records an entry whose download address does not belong to the release it states. Nothing is known about what it installs. */
  misdirected(stated: Release, address: string, direct?: boolean, names?: Release, within?: string): void {
    this.wrong.push({ ecosystem: this.ecosystem, name: stated.name, version: stated.version, address, ...(within === undefined ? {} : { within }), ...(names ? { names } : {}), ...(direct === undefined ? {} : { direct }) });
    this.uncompared(stated.name, shownAddress(address));
  }

  /** Counts a dependency no advisory can be matched to, and names it when it comes from a git or web address. */
  skip(name?: string, source?: string): void {
    this.unresolved++;
    this.uncompared(name, webAddress(source));
  }

  uncompared(name: string | undefined, from: string | null): void {
    if (from === null) return;
    const entry = { name: oneLine(name || from), from };
    this.fromAddress.set(`${entry.name}\u0000${from}`, entry);
  }

  gap(reason: string, path?: string): void {
    this.gaps.push(path === undefined ? { reason } : { reason, path });
  }

  /** Records a gap for a format version newer (or older) than this parser knows. */
  version(found: number, min: number, max: number): void {
    if (!(found >= min && found <= max)) this.gap(`lockfile format version ${Number.isNaN(found) ? "unreadable" : found} is not supported`);
  }

  /** Records names the file refers to but does not list, which means that part of it is gone. */
  missing(names: Iterable<string>): void {
    const list = [...new Set(names)];
    if (list.length > 0) this.gap(`incomplete: it refers to ${list.length} ${list.length === 1 ? "package" : "packages"} it does not list (${list.slice(0, 3).map(oneLine).join(", ")}${list.length > 3 ? ", ..." : ""})`);
  }

  get size(): number {
    return this.map.size;
  }

  done(): ParseOutput {
    const wrong = this.mismatched;
    if (wrong.length > 0) this.gap(`${wrong.length} ${wrong.length === 1 ? "entry does" : "entries do"} not download the release it states (${wrong.slice(0, 3).map(oneLine).join(", ")}${wrong.length > 3 ? ", ..." : ""})`);
    if (this.unreadable > 0) this.gap(`${this.unreadable} ${this.unreadable === 1 ? "entry" : "entries"} without a readable version`);
    return { packages: [...this.map.values()], unresolved: this.unresolved, gaps: this.gaps, unpinned: this.unpinned, notCompared: [...this.fromAddress.values()], wrong: this.wrong, includes: [...this.includes] };
  }
}

const HOSTS: Record<string, string> = { github: "github.com", gitlab: "gitlab.com", bitbucket: "bitbucket.org" };

/**
 * Host and path of a git or web address, without the parts that can hold a
 * credential (user, query and fragment). Null for a local path and for anything
 * else that is not an address.
 */
export function webAddress(source: string | undefined): string | null {
  if (source === undefined) return null;
  const short = /^(github|gitlab|bitbucket):([^\s?#]+)/.exec(source);
  if (short) return oneLine(`${HOSTS[short[1]!]}/${short[2]!}`);
  const url = /^(?:(?:git|hg|svn|bzr)\+)?(?:https?|ssh|git):\/\/(?:[^/\s?#]*@)?([^/\s?#@]+\/[^\s?#]*)/i.exec(source);
  if (url) return oneLine(url[1]!);
  const scp = /^(?:[\w.-]+@)([\w.-]+):(?!\/\/)([^\s?#]+)/.exec(source);
  return scp ? oneLine(`${scp[1]!}/${scp[2]!}`) : null;
}

/** An address as a report may show it: without credentials, and short. */
export function shownAddress(address: string): string {
  return webAddress(address) ?? oneLine(address.replace(/^[a-z+]+:\/\/[^/]*@/i, "").split(/[?#]/)[0]!);
}

/** The release an npm registry download URL names (".../lodash/-/lodash-4.17.4.tgz"), or null when it does not have that form. */
export function registryTarball(url: string | undefined): Release | null {
  if (url === undefined || !/^https?:/i.test(url)) return null;
  let path: string;
  try {
    path = decodeURIComponent(new URL(url).pathname);
  } catch {
    return null;
  }
  const parts = path.split("/").filter(Boolean);
  const file = /^(.+)\.tgz$/i.exec(parts.at(-1) ?? "")?.[1];
  // Some registries repeat the scope before the file name; "download" is an older form of "-".
  const at = parts.length - (parts.at(-2)?.startsWith("@") ? 3 : 2);
  const base = parts[at - 1];
  if (file === undefined || base === undefined || (parts[at] !== "-" && parts[at] !== "download")) return null;
  if (!file.toLowerCase().startsWith(base.toLowerCase() + "-")) return null;
  const version = file.slice(base.length + 1);
  const scope = parts[at - 2];
  return isSemverVersion(version) ? { name: scope?.startsWith("@") ? `${scope}/${base}` : base, version } : null;
}

function sameRelease(a: Release, b: Release): boolean {
  return a.name.toLowerCase() === b.name.toLowerCase() && bareVersion(a.version) === bareVersion(b.version);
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

const DIRECT_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

function packageJsonDeps(sibling: SiblingReader, sections: readonly string[] = DIRECT_SECTIONS): Map<string, string> | undefined {
  const raw = sibling("package.json");
  if (raw === undefined) return undefined;
  try {
    const j = parseJson(raw);
    if (!isObj(j)) return undefined;
    const m = new Map<string, string>();
    for (const k of sections) {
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

/**
 * Dependencies of the project, a workspace member or an installed package that
 * have no entry where npm would look for them. npm itself leaves out what an
 * optional package needs, and what a linked directory outside the project
 * needs: the lockfile of that directory pins it, when `elsewhere` knows one.
 */
function npmMissing(pkgs: JsonObj, elsewhere: (dir: string) => boolean): string[] {
  const out: string[] = [];
  for (const [key, e] of Object.entries(pkgs)) {
    if (!isObj(e) || e["link"] === true || e["optional"] === true) continue;
    if (key.includes("node_modules/") && (jstr(e["version"]) === undefined || e["extraneous"] === true)) continue;
    if (key.startsWith("../") && elsewhere(key.split("/node_modules/")[0]!)) continue;
    const optional = new Set(objKeys(e["optionalDependencies"], e["peerDependencies"]));
    for (const name of objKeys(e["dependencies"], e["devDependencies"])) {
      if (optional.has(name)) continue;
      let dir = key;
      while (pkgs[(dir === "" ? "" : dir + "/") + "node_modules/" + name] === undefined && dir !== "") dir = dir.slice(0, Math.max(0, dir.lastIndexOf("/")));
      if (pkgs[(dir === "" ? "" : dir + "/") + "node_modules/" + name] === undefined) out.push(name);
    }
  }
  return out;
}

function parseNpmLock(path: string, text: string, sibling: SiblingReader): ParseOutput {
  const j = parseJson(text);
  if (!isObj(j)) throw new Error("expected a JSON object");
  const c = new Collector("npm", path);
  const pkgs = j["packages"];
  const lv = j["lockfileVersion"];
  if (lv !== undefined) c.version(Number(lv), 1, 3);
  if (!isObj(pkgs) && !isObj(j["dependencies"]) && lv !== 1) throw new Error("no packages section");
  if (isObj(pkgs)) {
    if (!isObj(pkgs[""])) c.gap("incomplete: no entry for the project itself");
    c.missing(npmMissing(pkgs, (dir) => sibling(`${dir}/package.json`) !== undefined));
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
    // What a manifest in the lockfile asks for by address: such an entry says itself where it comes from.
    const byAddress = new Set<string>();
    for (const e of Object.values(pkgs)) {
      for (const section of isObj(e) ? DIRECT_SECTIONS : []) {
        const deps = (e as JsonObj)[section];
        if (isObj(deps)) for (const [n, v] of Object.entries(deps)) if (typeof v === "string" && /^https?:/i.test(v)) byAddress.add(`${n}\u0000${v}`);
      }
    }
    for (const [key, e] of Object.entries(pkgs)) {
      if (key === "" || !isObj(e)) continue;
      const nm = key.lastIndexOf("node_modules/");
      if (nm < 0 || e["link"] === true) {
        c.skip();
        continue;
      }
      const installName = key.slice(nm + "node_modules/".length);
      const name = jstr(e["name"]) || installName;
      const version = jstr(e["version"]);
      const resolved = jstr(e["resolved"]) ?? "";
      if (!version || !isSemverVersion(version) || /^(git|file:|link:|github:)/.test(resolved)) {
        const from = registryTarball(resolved);
        // npm itself leaves the version out of optional and peer entries it did not install.
        if (version ? !isSemverVersion(version) && !/[:/]/.test(version) : !resolved && e["optional"] !== true && e["peer"] !== true && e["extraneous"] !== true) c.unreadable++;
        else if (!from) c.skip(name, resolved || version);
        if (from) c.add(from.name, from.version);
        continue;
      }
      const prefix = key.slice(0, nm);
      const memberDirect = directByPrefix.get(prefix);
      const topLevel = memberDirect !== undefined && !installName.includes("node_modules/");
      const chain = key.startsWith("node_modules/") ? splitNpmNames(key.split("node_modules/").join("/")) : undefined;
      const archive = !registryTarball(resolved) && byAddress.has(`${installName}\u0000${resolved}`);
      if (archive) c.uncompared(name, webAddress(resolved));
      c.addNpm(name, version, archive ? undefined : resolved || undefined, topLevel && memberDirect.has(installName), chain);
    }
    return c.done();
  }
  // lockfileVersion 1: nested "dependencies".
  const pj = packageJsonDeps(sibling);
  const walk = (deps: Json | undefined, parents: string[], depth: number): void => {
    if (!isObj(deps)) return;
    if (depth > 64) return c.gap("nested too deep to read");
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
      const from = registryTarball(version);
      if (from) ({ name, version } = from);
      if (!isSemverVersion(version) && !/[:/]/.test(version) && e["optional"] !== true) c.unreadable++;
      else if (!isSemverVersion(version) || /^git/.test(jstr(e["resolved"]) ?? "")) c.skip(name, isSemverVersion(version) ? jstr(e["resolved"]) : version);
      else c.addNpm(name, version, jstr(e["resolved"]), parents.length === 0 && pj ? pj.has(installName) : parents.length > 0 ? false : undefined, chain);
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

/** pnpm 11 and later may put a second document, holding pnpm itself and config dependencies, before the project's own. */
export function yamlDocuments(text: string): string[] {
  return text
    .replace(/^\uFEFF/, "")
    .split(/^---[ \t]*\r?$/m)
    .filter((d) => /^[^\s#]/m.test(d));
}

function parsePnpmLock(path: string, text: string): ParseOutput {
  const c = new Collector("npm", path);
  const docs = yamlDocuments(text);
  if (docs.length === 0) throw new Error("the file is empty");
  for (const d of docs) readPnpmDocument(c, d);
  return c.done();
}

const PNPM_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "configDependencies", "packageManagerDependencies"];

function readPnpmDocument(c: Collector, text: string): void {
  const y = parseYaml(text);
  if (!isMap(y)) throw new Error("expected a YAML mapping");
  const lv = str(y["lockfileVersion"]);
  if (lv === undefined) throw new Error("no lockfileVersion");
  // Some pnpm 7 releases wrote a suffix: "5.4-inlineSpecifiers".
  const version = parseFloat(lv);
  const major = Math.floor(version) || 0;
  c.version(version, 5, 9.99);
  const direct = new Set<string>();
  /** name@version of everything another entry points at. */
  const wanted = new Set<string>();
  const importerBlocks: YamlMap[] = [];
  const importers = y["importers"];
  if (isMap(importers)) for (const v of Object.values(importers)) if (isMap(v)) importerBlocks.push(v);
  importerBlocks.push(y);
  /** The package a dependency value names: "1.0.0", or an alias or path such as "/real/1.0.0" (v5), "/real@1.0.0" (v6), "real@1.0.0" (v9). */
  const target = (name: string, ver: string): string | null => {
    if (/^\d/.test(ver)) return name + "@" + stripPnpmPeers(ver);
    const k = parsePnpmKey(ver, major);
    return k && k.name + "@" + k.version;
  };
  for (const block of importerBlocks) {
    for (const section of PNPM_SECTIONS) {
      const deps = block[section];
      if (!isMap(deps)) continue;
      for (const [name, v] of Object.entries(deps)) {
        const ver = pnpmDepVersion(v);
        if (!ver) continue;
        if (ver.startsWith("link:") || ver.startsWith("file:")) {
          c.skip();
          continue;
        }
        const t = target(name, ver);
        if (t) direct.add(t);
      }
    }
  }
  for (const d of direct) wanted.add(d);
  const want = (entry: YamlValue | undefined): void => {
    if (!isMap(entry)) return;
    for (const section of ["dependencies", "optionalDependencies"]) {
      const deps = entry[section];
      if (isMap(deps)) for (const [name, v] of Object.entries(deps)) {
        const t = typeof v === "string" ? target(name, v) : null;
        if (t) wanted.add(t);
      }
    }
  };
  const listed = new Set<string>();
  const pkgs = y["packages"];
  if (isMap(pkgs)) {
    for (const [key, entry] of Object.entries(pkgs)) {
      const k = parsePnpmKey(key, major);
      const res = isMap(entry) ? entry["resolution"] : undefined;
      const resType = isMap(res) ? str(res["type"]) : undefined;
      const tarball = isMap(res) ? str(res["tarball"]) : undefined;
      const integrity = isMap(res) ? str(res["integrity"]) : undefined;
      if (k) listed.add(k.name + "@" + k.version);
      // From lockfile version 9 on, the dependencies of each package are under "snapshots".
      want(entry);
      if (k) {
        // The key states a registry release; a repository or folder under it is another package.
        const elsewhere = isMap(res) ? (str(res["repo"]) ?? str(res["directory"])) : undefined;
        c.addNpm(k.name, k.version, tarball ?? elsewhere, direct.has(k.name + "@" + k.version));
        continue;
      }
      // The key of a package from another registry starts with its host (pnpm 7 and older), and the entry names the release.
      const from = registryTarball(tarball);
      const name = isMap(entry) ? str(entry["name"]) : undefined;
      const release = isMap(entry) ? str(entry["version"]) : undefined;
      // An integrity hash without a URL of its own means a registry package.
      const registry = integrity !== undefined && resType === undefined && (tarball === undefined || (isMap(res) && res["registry"] !== undefined));
      if (name && release && isSemverVersion(release) && (from || registry)) c.addNpm(name, release, tarball);
      else if (from) c.add(from.name, from.version);
      else if (registry) c.unreadable++;
      else c.skip(name ?? splitAt(key)?.name, tarball ?? (isMap(res) ? str(res["repo"]) : undefined));
    }
  }
  const snapshots = y["snapshots"];
  if (isMap(snapshots)) {
    for (const [key, entry] of Object.entries(snapshots)) {
      const k = parsePnpmKey(key, major);
      if (k) wanted.add(k.name + "@" + k.version);
      want(entry);
    }
  } else if (major >= 9 && listed.size > 0) c.gap("incomplete: the snapshots section is missing");
  c.missing([...wanted].filter((w) => !listed.has(w)));
}

// ---------- yarn.lock v1 ----------

function unquoteYarn(s: string): string {
  const t = s.trim();
  return t.length >= 2 && t.startsWith('"') && t.endsWith('"') ? t.slice(1, -1) : t;
}

function parseYarnV1(path: string, text: string, sibling: SiblingReader, members: () => ReadonlySet<string>): ParseOutput {
  const c = new Collector("npm", path);
  const pj = packageJsonDeps(sibling);
  const lines = text.split(/\r?\n/);
  let specs: string[] | null = null;
  let version: string | undefined;
  let resolved = "";
  const names = new Set<string>();
  const wanted = new Set<string>();
  let last = "";
  let inDeps = false;
  const flush = (): void => {
    if (!specs) return;
    /** Names of the registry packages the entry stands for; yarn lists all the ranges it covers. */
    const stated = new Set<string>();
    let readable = false;
    let isDirect = false;
    /** One of the ranges asks for an address, so the entry says itself where it comes from. */
    let byAddress = false;
    for (const spec of specs) {
      const s = splitAt(spec);
      if (!s) continue;
      readable = true;
      names.add(s.name);
      last = s.name;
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
      if (!NON_REGISTRY_REF.test(ref) && (!ref.includes("/") || ref.startsWith("npm:"))) stated.add(n);
      else byAddress = true;
      if (pj && pj.get(s.name) === s.ref) isDirect = true;
    }
    if (byAddress && (/^(git|file:|github:)/.test(resolved) || /^https?:\/\/codeload\./.test(resolved))) stated.clear();
    const from = registryTarball(resolved);
    const known = pj ? isDirect : undefined;
    // An alias in the key can stand beside the ranges it replaces ("a@^1", "a@npm:b@2"): what is installed is the alias.
    const real = version === undefined ? [] : [...stated].filter((n) => npmDownload(resolved, { name: n, version: version! }));
    if (real.length > 0) {
      stated.clear();
      for (const n of real) stated.add(n);
    }
    const archive = byAddress && !from && resolved !== "";
    if (archive && stated.size > 0) c.uncompared(last, webAddress(resolved));
    if (!readable || !version || (stated.size > 0 && !isSemverVersion(version))) c.unreadable++;
    else if (stated.size > 0) for (const n of stated) c.addNpm(n, version, archive ? undefined : resolved || undefined, known);
    else if (!from) c.skip(last, resolved);
    if (from && stated.size === 0) c.add(from.name, from.version, known);
    specs = null;
    version = undefined;
    resolved = "";
  };
  for (const line of lines) {
    if (line.trim() === "" || line.trimStart().startsWith("#")) continue;
    if (!/^\s/.test(line)) {
      flush();
      inDeps = false;
      if (!/:\s*$/.test(line)) throw new Error("not a yarn lockfile: an entry line does not end in a colon");
      const head = line.replace(/:\s*$/, "");
      specs = head.split(",").map(unquoteYarn).filter(Boolean);
      continue;
    }
    const m = /^ {2}(version|resolved)\s+(.+)$/.exec(line);
    if (m && specs) {
      if (m[1] === "version") version = unquoteYarn(m[2]!);
      else resolved = unquoteYarn(m[2]!);
    }
    if (/^ {2}\S/.test(line)) inDeps = /^ {2}(?:dependencies|optionalDependencies):\s*$/.test(line);
    else if (inDeps) {
      const d = /^ {4}("[^"]+"|\S+)\s/.exec(line);
      if (d) wanted.add(unquoteYarn(d[1]!));
    }
  }
  flush();
  // yarn 1 does not list the packages of its own workspace. Without the
  // manifests there is no telling them apart, except that the entries are
  // sorted: in a truncated file, what is missing comes after the last one.
  for (const [n, ref] of packageJsonDeps(sibling, ["dependencies", "devDependencies"]) ?? []) if (!/^(?:workspace|link|portal):/.test(ref)) wanted.add(n);
  let missing = [...wanted].filter((n) => !names.has(n));
  if (missing.length > 0 && pj) {
    const own = members();
    missing = missing.filter((n) => !own.has(n));
  }
  if (pj || missing.every((n) => n > last)) c.missing(missing);
  return c.done();
}

// ---------- yarn.lock berry (v2+) ----------

/** `url` is set when the package comes from another place than the registry would say. */
function berryResolution(res: string, depth = 0): (Release & { url?: string }) | null {
  const s = splitAt(res);
  if (!s || depth > 3) return null;
  if (s.ref.startsWith("npm:")) {
    const [v, bindings] = s.ref.slice(4).split("::") as [string, string?];
    const alias = splitAt(v);
    const url = new URLSearchParams(bindings ?? "").get("__archiveUrl") ?? undefined;
    return { name: alias?.name ?? s.name, version: alias?.ref ?? v, ...(url === undefined ? {} : { url }) };
  }
  if (s.ref.startsWith("patch:")) {
    const inner = decodeURIComponent(s.ref.slice(6).split("#")[0]!);
    return berryResolution(inner, depth + 1);
  }
  return null;
}

/** The package a descriptor in the key of an entry asks for: "a@npm:^1", an alias "a@npm:b@^1", or a patch of either. */
function berryName(descriptor: string, depth = 0): string | null {
  const s = splitAt(descriptor);
  if (!s || depth > 3) return null;
  if (s.ref.startsWith("npm:")) return splitAt(s.ref.slice(4))?.name ?? s.name;
  if (!s.ref.startsWith("patch:")) return s.name;
  try {
    return berryName(decodeURIComponent(s.ref.slice(6).split("#")[0]!), depth + 1);
  } catch {
    return null;
  }
}

function parseYarnBerry(path: string, text: string): ParseOutput {
  const y = parseYaml(text);
  if (!isMap(y)) throw new Error("expected a YAML mapping");
  const c = new Collector("npm", path);
  const meta = y["__metadata"];
  c.version(Number(isMap(meta) ? str(meta["version"]) : NaN), 1, 10);
  const names = new Set<string>();
  const wanted = new Set<string>();
  const directDescriptors = new Set<string>();
  for (const [key, entry] of Object.entries(y)) {
    if (key === "__metadata" || !isMap(entry)) continue;
    for (const d of key.split(",")) {
      const n = splitAt(d.trim())?.name;
      if (n) names.add(n);
    }
    const own = entry["dependencies"];
    if (isMap(own)) for (const n of Object.keys(own)) wanted.add(n);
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
    const version = str(entry["version"]);
    const descriptors = key.split(",").map((d) => d.trim());
    const isDirect = descriptors.some((d) => directDescriptors.has(d));
    if (!r) {
      const at = splitAt(res);
      const from = registryTarball(at?.ref);
      if (from) c.add(from.name, from.version, isDirect);
      else if (at) c.skip(at.name, at.ref);
      else c.unreadable++;
      continue;
    }
    // yarn fetches what `resolution` names; `version` only repeats it.
    const stated = version !== undefined && isSemverVersion(version);
    if (stated) c.add(r.name, version, isDirect);
    if (!isSemverVersion(r.version) || (version !== undefined && !stated)) c.unreadable++;
    if (!isSemverVersion(r.version)) continue;
    c.addNpm(r.name, r.version, r.url, isDirect, undefined, res);
    if (stated) c.compare({ name: r.name, version }, r, isDirect);
    const asked = descriptors.map(berryName).filter((n) => n !== null);
    if (asked.length > 0 && !asked.includes(r.name)) {
      const shown = { name: asked[0]!, version: version ?? r.version };
      c.add(shown.name, shown.version, isDirect);
      c.misdirected(shown, res, isDirect, r);
    } else if (stated && r.url === undefined && !sameRelease({ name: r.name, version }, r)) c.misdirected({ name: r.name, version }, res, isDirect, r);
  }
  // Every berry lockfile has an entry for the project at its root.
  if (!Object.values(y).some((e) => isMap(e) && /@workspace:\.$/.test(str(e["resolution"]) ?? ""))) c.gap("incomplete: no entry for the project itself");
  c.missing([...wanted].filter((n) => !names.has(n)));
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
  c.version(Number(j["lockfileVersion"]), 0, 2);
  const direct = new Set<string>();
  const wanted = new Set<string>();
  const ws = j["workspaces"];
  if (isObj(ws)) {
    for (const w of Object.values(ws)) {
      if (isObj(w)) for (const k of objKeys(w["dependencies"], w["devDependencies"])) wanted.add(k);
      if (isObj(w)) for (const k of objKeys(w["dependencies"], w["devDependencies"], w["optionalDependencies"], w["peerDependencies"])) direct.add(k);
    }
  }
  const pkgs = j["packages"];
  const lost: string[] = [];
  if (isObj(pkgs)) {
    for (const [key, e] of Object.entries(pkgs)) {
      const first = Array.isArray(e) ? jstr(e[0]) : undefined;
      const s = first ? splitAt(first) : null;
      const info = Array.isArray(e) ? e.find(isObj) : undefined;
      // bun looks for a dependency below the package first, then below each package around it.
      const around = splitNpmNames(key);
      for (const d of s && info ? objKeys(info["dependencies"]) : []) {
        if (!around.concat("").some((_, i) => pkgs[[...around.slice(0, i), d].join("/")] !== undefined)) lost.push(d);
      }
      const from = registryTarball(s?.ref);
      if (from) {
        c.add(from.name, from.version, around.length === 1 && direct.has(key));
        continue;
      }
      if (!s || NON_REGISTRY_REF.test(s.ref) || !isSemverVersion(s.ref)) {
        if (!s || !/[:/]/.test(s.ref)) c.unreadable++;
        else c.skip(s.name, s.ref);
        continue;
      }
      const url = Array.isArray(e) ? jstr(e[1]) : undefined;
      // Empty for the public registry, or else the address of the archive.
      c.addNpm(s.name, s.ref, url || undefined, around.length === 1 && direct.has(key), around);
    }
  }
  c.missing([...[...wanted].filter((n) => !isObj(pkgs) || pkgs[n] === undefined), ...lost]);
  return c.done();
}

// ---------- requirements*.txt ----------

const MAX_REQUIREMENT_INCLUDES = 32;

function parseRequirements(path: string, text: string, include?: IncludeReader): ParseOutput {
  const c = new Collector("PyPI", path);
  readRequirements(c, path, text, include, new Set([path]), 0);
  // Nothing in it is a pin, a range or an option, and pip would refuse it.
  const prose = !isRequirementsName(path) && c.unreadable > 0 && c.size === 0 && !requirementLines(text).some((l) => /^--?[A-Za-z]/.test(l) || /[\w\]]\s*(?:[=~!<>]=|[<>])\s*\d|\$\{/.test(l));
  return { ...c.done(), ...(prose ? { prose } : {}) };
}

/** Everything Python's str.splitlines() breaks a line at, which is how pip reads the file. */
const PYTHON_LINES = /\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/;

/** The logical lines of a requirements file, joined and stripped of comments in the order pip does it. */
function requirementLines(text: string): string[] {
  const out: string[] = [];
  let pending = "";
  for (const line of text.replace(/^\uFEFF/, "").split(PYTHON_LINES)) {
    // A backslash at the end of a comment continues nothing.
    const comment = line.trimStart().startsWith("#");
    if (!comment && line.endsWith("\\")) {
      let end = line.length;
      while (end > 0 && line[end - 1] === "\\") end--;
      pending += line.slice(0, end);
      continue;
    }
    out.push(pending + (comment ? " " : "") + line);
    pending = "";
  }
  out.push(pending);
  return out.map((l) => l.replace(/(^|\s)#.*$/, "").trim()).filter((l) => l !== "");
}

/** Splits like a POSIX shell. Null when a quote is not closed. */
function shellWords(text: string): string[] | null {
  const out: string[] = [];
  let word: string | null = null;
  let quote = "";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (quote !== "") {
      if (ch === quote) quote = "";
      else if (ch === "\\" && quote === '"' && /["\\]/.test(text[i + 1] ?? "")) word += text[++i]!;
      else word += ch;
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      word ??= "";
    } else if (ch === "\\") word = (word ?? "") + (text[++i] ?? "");
    else if (/\s/.test(ch)) {
      if (word !== null) out.push(word);
      word = null;
    } else word = (word ?? "") + ch;
  }
  if (quote !== "") return null;
  if (word !== null) out.push(word);
  return out;
}

/** The options pip reads in a requirements file, also ones it only knew in the past. True: takes a value. */
const PIP_OPTIONS: Readonly<Record<string, boolean>> = {
  "--requirement": true, "--constraint": true, "--editable": true, "--index-url": true, "--pypi-url": true, "--extra-index-url": true, "--find-links": true, "--trusted-host": true, "--no-binary": true, "--only-binary": true,
  "--use-feature": true, "--hash": true, "--config-settings": true, "--config-setting": true, "--global-option": true, "--install-option": true, "--allow-external": true, "--allow-unverified": true,
  "--no-index": false, "--prefer-binary": false, "--require-hashes": false, "--pre": false, "--use-wheel": false, "--no-use-wheel": false, "--process-dependency-links": false, "--allow-all-external": false, "--always-unzip": false,
};
const PIP_SHORT: Readonly<Record<string, string>> = { r: "--requirement", c: "--constraint", e: "--editable", i: "--index-url", f: "--find-links", C: "--config-settings", Z: "--always-unzip" };

/** Reads an option line. Null when pip would refuse it, or when an option is not known here. */
function pipOptions(text: string): { name: string; value: string }[] | null {
  const words = shellWords(text);
  if (words === null) return null;
  const out: { name: string; value: string }[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    // pip ignores what is not an option.
    if (!/^-./.test(w)) continue;
    let name: string | undefined;
    let value: string | undefined;
    if (w.startsWith("--")) {
      const eq = w.indexOf("=");
      const typed = eq < 0 ? w : w.slice(0, eq);
      if (eq >= 0) value = w.slice(eq + 1);
      // Any unambiguous beginning of a name will do.
      const fits = Object.keys(PIP_OPTIONS).filter((o) => o.startsWith(typed));
      name = fits.includes(typed) ? typed : fits.length === 1 ? fits[0] : undefined;
    } else {
      name = Object.hasOwn(PIP_SHORT, w[1]!) ? PIP_SHORT[w[1]!] : undefined;
      if (w.length > 2) value = w.slice(2);
    }
    if (name === undefined) return null;
    if (PIP_OPTIONS[name]) value ??= words[++i];
    if (PIP_OPTIONS[name] && value === undefined) return null;
    out.push({ name, value: value ?? "" });
  }
  return out;
}

/**
 * Collects pins from one requirements file, following "-r" and
 * "--requirement" includes relative to the including file. An included file
 * that is itself a requirements file is parsed on its own, so it is not
 * followed here (no duplicate findings). Constraint files (-c) only limit
 * versions, so they are not followed.
 */
function readRequirements(c: Collector, path: string, text: string, include: IncludeReader | undefined, seen: Set<string>, depth: number): void {
  const dir = path.lastIndexOf("/") >= 0 ? path.slice(0, path.lastIndexOf("/") + 1) : "";
  const follow = (refs: readonly string[], include: IncludeReader): void => {
    for (const ref of refs) {
      if (ref.includes("${")) {
        c.gap("it includes a file whose name comes from the environment", path);
        continue;
      }
      const target = /^[a-z][a-z0-9+.-]*:\/\//i.test(ref) ? null : normalizeRel(dir + ref);
      if (target === null) {
        c.gap("it includes a requirements file from outside the scanned directory", path);
        continue;
      }
      if (seen.has(target)) continue;
      const got = include(target);
      if (!got) {
        c.gap(`included by ${path}, but missing or not read`, target);
        continue;
      }
      c.includes.add(target);
      if (isRequirementsPath(target)) continue; // parsed on its own
      if (depth >= 8 || seen.size >= MAX_REQUIREMENT_INCLUDES) {
        c.gap("it includes more files than are followed");
        continue;
      }
      seen.add(got.path);
      readRequirements(c, got.path, got.text, include, seen, depth + 1);
    }
  };
  for (const line of requirementLines(text)) {
    // What comes before the first option is the requirement; without one, the line is options only.
    const at = line.search(/(?:^|[ \t])-/);
    const req = (at < 0 ? line : line.slice(0, at)).trim();
    if (req === "") {
      const options = pipOptions(line);
      if (options === null) c.gap(`it has an option line that was not understood (${oneLine(line)})`, path);
      else for (const o of options.filter((o) => o.name === "--editable")) skipRequirement(c, o.value);
      if (include) follow((options ?? []).filter((o) => o.name === "--requirement").map((o) => o.value), include);
      continue;
    }
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*\[[^\]]*\])?\s*===?\s*([^\s;,]+)\s*(?:;.*)?$/.exec(req);
    if (!m || m[2]!.includes("*") || !parsePep440(m[2]!)) {
      // Unpinned ranges, URLs and local paths cannot be matched to one version.
      const range = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*\[[^\]]*\])?\s*(?:(?:\(\s*)?[<>=!~][^;]*)?(?:;.*)?$/.exec(req);
      const local = /[/\\]|\s@\s|^[\w.+-]+@|^\.|\.(?:whl|zip|tar\.\w+|tgz)$/i.test(req.split(";")[0]!.trim());
      if (range && !local) c.unpinned.push(normalizePyPIName(range[1]!));
      if (range || local) skipRequirement(c, req);
      else c.unreadable++;
      continue;
    }
    c.add(normalizePyPIName(m[1]!), m[2]!, true, undefined);
  }
}

/** "name @ address", a bare address, or an address that names the package after "#egg=". */
function skipRequirement(c: Collector, text: string): void {
  const named = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*\[[^\]]*\])?\s*@\s*(\S+)/.exec(text);
  const source = webAddress(text) === null && named ? named[2]! : text;
  const name = source === text ? /[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(text)?.[1] : named?.[1];
  c.skip(name && normalizePyPIName(name), source);
}

// ---------- Pipfile.lock ----------

function parsePipfileLock(path: string, text: string): ParseOutput {
  const j = parseJson(text);
  if (!isObj(j)) throw new Error("expected a JSON object");
  const c = new Collector("PyPI", path);
  if (!isObj(j["_meta"]) && !isObj(j["default"]) && !isObj(j["develop"])) throw new Error("not a Pipfile.lock: no _meta, default or develop section");
  const spec = isObj(j["_meta"]) ? j["_meta"]["pipfile-spec"] : undefined;
  if (spec !== undefined) c.version(Number(spec), 1, 6);
  // Besides default and develop, each category of the Pipfile is a section of its own.
  for (const [section, deps] of Object.entries(j)) {
    if (section === "_meta" || !isObj(deps)) continue;
    for (const [name, e] of Object.entries(deps)) {
      if (!isObj(e)) continue;
      const v = jstr(e["version"]);
      if (!v || !v.startsWith("==") || e["git"] !== undefined || e["path"] !== undefined || e["file"] !== undefined) {
        if (["git", "hg", "svn", "bzr", "path", "file"].some((k) => e[k] !== undefined)) c.skip(name, jstr(e["git"] ?? e["hg"] ?? e["svn"] ?? e["bzr"] ?? e["file"]));
        else c.unreadable++;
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

/** Names that package entries depend on but that no entry defines (Cargo.lock and uv.lock list every one). */
function tomlMissing(pkgs: readonly TomlTable[]): string[] {
  const listed = new Set(pkgs.map((p) => p["name"]));
  const out: string[] = [];
  for (const p of pkgs) {
    const deps = p["dependencies"];
    if (!Array.isArray(deps)) continue;
    for (const d of deps) {
      const name = typeof d === "string" ? d.split(" ")[0] : isTable(d) ? tstr(d["name"]) : undefined;
      if (name !== undefined && !listed.has(name)) out.push(name);
    }
  }
  return out;
}

function tstr(v: TomlValue | undefined): string | undefined {
  return typeof v === "string" ? v : undefined;
}

function parsePoetryLock(path: string, text: string, sibling: SiblingReader): ParseOutput {
  const t = parseToml(text);
  const c = new Collector("PyPI", path);
  const direct = pyprojectDirect(sibling);
  // poetry writes this section last, so without it the end of the file is gone.
  const meta = t["metadata"];
  if (!isTable(meta)) c.gap("incomplete: the metadata section at the end is missing");
  else if (meta["lock-version"] !== undefined) c.version(Math.floor(Number(meta["lock-version"])), 0, 2);
  for (const p of tomlPackages(t)) {
    const name = tstr(p["name"]);
    const version = tstr(p["version"]);
    const src = p["source"];
    const srcType = isTable(src) ? tstr(src["type"]) : undefined;
    if (!name || !version || (srcType && srcType !== "legacy") || !parsePep440(version)) {
      if (srcType && srcType !== "legacy") c.skip(name, isTable(src) ? tstr(src["url"]) : undefined);
      else c.unreadable++;
      continue;
    }
    const n = normalizePyPIName(name);
    c.add(n, version, direct ? direct.has(n) : undefined, undefined);
    // A source is the address of an index. An archive there, or a file with an address of its own, has to be this release.
    const index = isTable(src) ? tstr(src["url"]) : undefined;
    const files = Array.isArray(p["files"]) ? p["files"].filter(isTable).map((f) => tstr(f["url"])) : [];
    checkPython(c, { name: n, version }, [index !== undefined && isPythonArchive(index) ? index : undefined, ...files], direct?.has(n));
  }
  return c.done();
}

/** Reports the first address among those of one entry that does not belong to its release. */
function checkPython(c: Collector, stated: Release, addresses: readonly (string | undefined)[], direct?: boolean): void {
  const wrong = addresses.find((a) => a !== undefined && !pypiDownload(a, stated));
  if (wrong !== undefined) c.misdirected(stated, wrong, direct);
}

// ---------- uv.lock ----------

function parseUvLock(path: string, text: string): ParseOutput {
  const t = parseToml(text);
  const c = new Collector("PyPI", path);
  const pkgs = tomlPackages(t);
  c.version(Number(t["version"]), 1, 1);
  c.missing(tomlMissing(pkgs));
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
      if (fromRegistry || !isTable(src)) c.unreadable++;
      else c.skip(name, tstr(src["git"]) ?? tstr(src["url"]));
      continue;
    }
    const n = normalizePyPIName(name);
    c.add(n, version, haveRoot ? direct.has(n) : undefined, undefined);
    const files = [p["sdist"], ...(Array.isArray(p["wheels"]) ? p["wheels"] : [])].filter(isTable);
    checkPython(c, { name: n, version }, files.map((f) => tstr(f["url"])), haveRoot ? direct.has(n) : undefined);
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
  let haveModule = false;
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
    if (directive === "module") haveModule = true;
    if (directive === "require" && toks.length < 2) c.unreadable++;
    else if (directive === "require") {
      reqs.push({ mod: toks[0]!, version: toks[1]!, direct: !/\bindirect\b/.test(comment) });
    } else if (directive === "replace") {
      const arrow = toks.indexOf("=>");
      if (arrow < 1) continue;
      replaces.push({ old: toks[0]!, oldVersion: arrow === 2 ? toks[1] : undefined, mod: toks[arrow + 1] ?? "", version: toks[arrow + 2] });
    }
  }
  if (!haveModule) throw new Error("not a go.mod: no module line");
  if (block) c.gap("incomplete: a block is not closed");
  for (const r of reqs) {
    const rep = replaces.find((x) => x.old === r.mod && (!x.oldVersion || x.oldVersion === r.version));
    let mod = r.mod;
    let version = r.version;
    if (rep) {
      if (!rep.version || isGoLocalPath(rep.mod)) {
        c.skip();
        continue;
      }
      mod = rep.mod;
      version = rep.version;
    }
    if (!/^v\d/.test(version)) {
      c.unreadable++;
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
    } else if (reqs.length > 0) c.gap("it predates go 1.17 and has no go.sum beside it, so indirect modules are unknown");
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
  for (const line of text.split(/\r?\n/)) if (line.trim() !== "" && line.trim().split(/\s+/).length !== 3) c.unreadable++;
  for (const [mod, ver] of goSumBest(text)) c.add(mod, ver, undefined, undefined);
  return c.done();
}

// ---------- Cargo.lock ----------

/** The package name in the Cargo.toml beside the lockfile. */
function cargoPackageName(sibling: SiblingReader): string | undefined {
  try {
    const pkg = parseToml(sibling("Cargo.toml") ?? "")["package"];
    return isTable(pkg) ? tstr(pkg["name"]) : undefined;
  } catch {
    return undefined;
  }
}

function parseCargoLock(path: string, text: string, sibling: SiblingReader): ParseOutput {
  const t = parseToml(text);
  const c = new Collector("crates.io", path);
  const pkgs = tomlPackages(t);
  if (t["version"] !== undefined) c.version(Number(t["version"]), 1, 4);
  if (pkgs.length === 0) c.gap("it lists no packages, not even the project itself");
  c.missing(tomlMissing(pkgs));
  const own = cargoPackageName(sibling);
  if (own !== undefined && !pkgs.some((p) => p["name"] === own)) c.gap(`incomplete: it does not list ${oneLine(own)}, the package beside it`);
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
      if (!name || !version || (source && /^(registry|sparse)\+/.test(source))) c.unreadable++;
      else c.skip(name, source);
      continue;
    }
    c.add(name, version, haveRoot ? direct.has(name) : undefined, undefined);
  }
  return c.done();
}

// ---------- Gemfile.lock ----------

/** Gems a Gemfile asks for only on some platforms. Bundler lists them under DEPENDENCIES, but locks no version on others. */
function platformGems(gemfile: string): Set<string> {
  const out = new Set<string>();
  const blocks: boolean[] = [];
  for (const line of gemfile.split(/\r?\n/)) {
    const conditional = /^[^#]*\b(?:platforms?|install_if)\b/.test(line);
    const gem = /^\s*gem[\s(]+["']([^"']+)["']/.exec(line);
    if (gem && (conditional || blocks.includes(true))) out.add(gem[1]!);
    if (/\bdo\s*(?:\|[^|]*\|\s*)?(?:#.*)?$/.test(line)) blocks.push(conditional);
    else if (/^\s*(?:if|unless|case)\b/.test(line)) blocks.push(false);
    else if (/^\s*end\b/.test(line)) blocks.pop();
  }
  return out;
}

function parseGemfileLock(path: string, text: string, sibling: SiblingReader): ParseOutput {
  const c = new Collector("RubyGems", path);
  let section = "";
  const specs: { name: string; version: string; local: boolean; remote?: string }[] = [];
  let remote: string | undefined;
  const direct = new Set<string>();
  const wanted = new Set<string>();
  let haveDependencies = false;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    if (/^\S/.test(line)) {
      section = line.trim();
      remote = undefined;
      if (section === "DEPENDENCIES") haveDependencies = true;
      continue;
    }
    if (section === "GEM" || section === "GIT" || section === "PATH" || section === "PLUGIN SOURCE") {
      const m = /^ {4}([^\s(]+) \(([^)]+)\)\s*$/.exec(line);
      const needs = /^ {6}([^\s(!]+)(?: \([^)]*\))?!?\s*$/.exec(line);
      if (m) specs.push({ name: m[1]!, version: m[2]!, local: section !== "GEM", ...(remote === undefined ? {} : { remote }) });
      else if (needs) wanted.add(needs[1]!);
      else if (/^ {2}remote: /.test(line)) remote = line.slice(10).trim();
      else if (!/^ {2}\S/.test(line)) c.unreadable++;
    } else if (section === "DEPENDENCIES") {
      const m = /^ {2}([^\s(!]+)/.exec(line);
      if (m) direct.add(m[1]!);
    }
  }
  // Bundler writes DEPENDENCIES after every gem, so without it the end of the file is gone.
  if (!haveDependencies) c.gap("incomplete: the DEPENDENCIES section is missing");
  const listed = new Set(specs.map((s) => s.name));
  const missing = [...direct, ...wanted].filter((n) => !listed.has(n) && n !== "bundler");
  const elsewhere = missing.length > 0 ? platformGems(sibling(path.endsWith("gems.locked") ? "gems.rb" : "Gemfile") ?? "") : new Set<string>();
  c.missing(missing.filter((n) => !elsewhere.has(n)));
  for (const s of specs) {
    // Platform-specific gems carry a suffix such as "-x86_64-linux" or "-java".
    const version = s.version.replace(/-[a-z].*$/i, "");
    if (s.local || !/^\d/.test(version)) {
      if (s.local) c.skip(s.name, s.remote);
      else c.unreadable++;
      continue;
    }
    c.add(s.name, version, direct.size > 0 ? direct.has(s.name) : undefined, undefined);
  }
  return c.done();
}

// ---------- composer.lock ----------

/** Where composer gets a package from: its git repository, or else its archive. */
function sourceUrl(p: { [key: string]: Json }): string | undefined {
  const at = [p["source"], p["dist"]].find(isObj);
  return at && jstr(at["url"]);
}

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
  if (!Array.isArray(j["packages"])) throw new Error("no packages section");
  let direct: Set<string> | undefined;
  /** Archives composer.json defines a package by. Such an entry says itself where it comes from. */
  const defined = new Set<string>();
  const raw = sibling("composer.json");
  if (raw !== undefined) {
    try {
      const cj = parseJson(raw);
      if (isObj(cj)) {
        direct = new Set(objKeys(cj["require"], cj["require-dev"]).map((n) => n.toLowerCase()));
        const repositories = cj["repositories"];
        for (const r of Array.isArray(repositories) ? repositories : isObj(repositories) ? Object.values(repositories) : []) {
          if (!isObj(r) || r["type"] !== "package") continue;
          for (const p of [r["package"]].flat()) if (isObj(p) && isObj(p["dist"])) defined.add(`${jstr(p["name"])?.toLowerCase()}\u0000${jstr(p["dist"]["url"])}`);
        }
      }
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
        if (name && version) c.skip(name, sourceUrl(p));
        else c.unreadable++;
        continue;
      }
      version = version.replace(/^v(?=\d)/i, "");
      if (!/^\d/.test(version)) {
        c.skip(name, sourceUrl(p));
        continue;
      }
      const n = name.toLowerCase();
      const isDirect = direct ? direct.has(n) : undefined;
      c.add(n, version, isDirect, undefined, composerLicense(p["license"]));
      const dist = isObj(p["dist"]) ? p["dist"] : {};
      const source = isObj(p["source"]) ? p["source"] : {};
      const url = jstr(dist["url"]);
      // A preferred mirror is asked before the address itself.
      const mirrors = Array.isArray(dist["mirrors"]) ? dist["mirrors"].filter(isObj).map((m) => jstr(m["url"])) : [];
      const from = webAddress(jstr(source["url"]));
      const [reference, sourceReference] = [jstr(dist["reference"]), jstr(source["reference"])];
      const byAddress = url !== undefined && defined.has(`${n}\u0000${url}`);
      if (byAddress) c.uncompared(n, webAddress(url));
      const entry = { name: n, version, ...(reference ? { reference } : {}), ...(from === null ? {} : { source: from }), ...(sourceReference ? { sourceReference } : {}) };
      const wrong = [byAddress ? undefined : url, ...mirrors].find((a) => a && !composerDownload({ ...entry, url: a }));
      if (wrong) c.misdirected({ name: n, version }, wrong, isDirect);
    }
  }
  return c.done();
}
