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
//
// An address of another kind (git, a folder, an archive somewhere) is what it
// says when somebody asked for it: the key of the entry, a manifest, an
// override or an installed package. Otherwise the entry is a wrong download.

import type { Ecosystem, PackageRef, SourceFile, UncomparedPackage, UnreadFile } from "../model.js";
import { isMap, parseYaml, str, type YamlMap, type YamlValue } from "./yaml.js";
import { isTable, parseToml, type TomlTable, type TomlValue } from "./toml.js";
import { archivedRepository, bareVersion, composerDownload, isOwnRepository, isPythonArchive, MAX_ADDRESS, MAX_FILE_NAME, normalizePyPIName, npmDownload, plainRepository, PUBLIC_REGISTRY, pypiDownload, pypiFile, type Release } from "./download.js";
import { compileGlob, MAX_GLOB_LENGTH } from "../glob.js";
import { posix } from "node:path";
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
  /** Every package.json below a directory, for lockfiles that leave out the members of their own workspace. */
  const manifestsBelow = (dir: string): JsonObj[] => {
    const out: JsonObj[] = [];
    for (const [path, f] of byPath) {
      if (!path.startsWith(dir) || !/(?:^|\/)package\.json$/.test(path)) continue;
      try {
        const j = parseJson(f.read());
        if (isObj(j)) out.push(j);
      } catch {
        // Not a manifest anything could install from.
      }
    }
    return out;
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
      const out = kind === "requirements" ? parseRequirements(f.path, text, include) : parseLockfile(f.path, text, sibling, () => manifestsBelow(dir));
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

/** The package.json files of the project a lockfile belongs to. */
type ManifestsBelow = () => readonly JsonObj[];

/** Parses one lockfile by its file name. Throws on malformed input. */
export function parseLockfile(path: string, text: string, sibling: SiblingReader = () => undefined, manifests: ManifestsBelow = () => []): ParseOutput {
  const kind = lockfileKind(path);
  switch (kind) {
    case "npm":
      return parseNpmLock(path, text, sibling);
    case "pnpm":
      return parsePnpmLock(path, text, sibling);
    case "yarn":
      return /^__metadata:/m.test(text) ? parseYarnBerry(path, text) : parseYarnV1(path, text, sibling, manifests);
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

  add(name: string, version: string, direct?: boolean, path?: string[], license?: string, conditional?: true): void {
    if (!name || !version) {
      this.unresolved++;
      return;
    }
    const key = name + "@" + version;
    const existing = this.map.get(key);
    if (existing) {
      if (license && existing.license === undefined) existing.license = license;
      if (!conditional) delete existing.conditional;
      if (direct === true) existing.direct = true;
      else if (direct === false && existing.direct === undefined) existing.direct = false;
      if (!existing.path && path && !existing.direct) existing.path = path;
      if (existing.direct) delete existing.path;
      return;
    }
    const ref: PackageRef = { ecosystem: this.ecosystem, name, version, manifest: this.manifest };
    if (direct !== undefined) ref.direct = direct;
    if (license) ref.license = license;
    if (conditional) ref.conditional = true;
    if (path && path.length > 1 && !direct) ref.path = path;
    this.map.set(key, ref);
  }

  /** Adds an npm release as the lockfile states it and, when its download URL names another one, that one too. */
  addNpm(name: string, version: string, url: string | undefined, direct?: boolean, path?: string[], within?: string): void {
    this.add(name, version, direct, path);
    const from = registryTarball(url);
    if (url !== undefined && !npmDownload(url, { name, version })) this.misdirected({ name, version }, url, { direct, names: from, within });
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
  misdirected(stated: Release, address: string, more: { direct?: boolean | undefined; names?: Release | null; within?: string | undefined } = {}): void {
    const within = more.within ?? innerAddress(address) ?? (address.length > MAX_ADDRESS ? address : undefined);
    const short = address.slice(0, MAX_ADDRESS);
    this.wrong.push({ ecosystem: this.ecosystem, name: stated.name, version: stated.version, address: short, ...(within === undefined ? {} : { within }), ...(more.names ? { names: more.names } : {}), ...(more.direct === undefined ? {} : { direct: more.direct }) });
    this.uncompared(stated.name, shownAddress(short));
  }

  /** The package `asked` for by name in a range is installed from another one. Both count as installed. */
  replaced(asked: Release, real: Release, more: { direct?: boolean | undefined; within?: string | undefined }): void {
    this.add(asked.name, asked.version, more.direct);
    this.misdirected(asked, `npm:${real.name}@${real.version}`, { ...more, names: real });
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

/**
 * What an address field holds, or undefined when it is empty. Package managers
 * may follow other types too: npm takes ["https://..."] for the address in it.
 * No registry writes that, so the text returned for one belongs to no release.
 */
function addressIn(v: unknown): string | undefined {
  if (v === undefined || v === null || v === false || v === "") return undefined;
  return typeof v === "string" ? v : JSON.stringify(v);
}

/** True for what asks a registry: a range, a tag, or an alias. */
function isRegistryRef(ref: string): boolean {
  return ref.startsWith("npm:") || ref.startsWith("catalog:") || !/[/:]/.test(ref);
}

/** The package an alias such as "npm:real@^1" stands for. */
function aliased(ref: string): string | undefined {
  return ref.startsWith("npm:") ? (splitAt(ref.slice(4))?.name ?? (/^[\^~<>=*\d]/.test(ref.slice(4)) ? undefined : ref.slice(4))) : undefined;
}

/** Host and path of the git repository an address or a short form such as "owner/name" stands for, or null. */
function repositoryOf(ref: string): string | null {
  const bare = ref.split("#")[0]!.replace(/^gist:(?:[^/]*\/)?/, "git+https://gist.github.com/");
  if (/^[\w-][\w.-]*\/[\w.-]+$/.test(bare)) return `github.com/${plainRepository(bare)}`.toLowerCase();
  const web = /^https?:/i.test(bare);
  const repo = (web ? archivedRepository(bare) : null) ?? webAddress(bare);
  if (repo === null) return null;
  // "host:owner/name" is a path at the host, unless it is a port.
  const plain = plainRepository(repo.replace(/^([^/:]+):(?!\d+\/)/, "$1/")).toLowerCase();
  // Of web addresses only those a git client takes.
  return !web || bare.endsWith(".git") || archivedRepository(bare) !== null || /^(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org)\/[^/]+\/[^/]+$/.test(plain) ? plain.replace(/^www\./, "") : null;
}

const LOCAL_REF = /^(?:file|link|portal|exec):|^\.{0,2}\/|^~\//;

const ABSOLUTE = /^(?:[a-z]+:)?[/~]/;

/** The path a local reference leads to, from the directory `dir` it is written in. Of an absolute one, which a lockfile writes down as a relative one, only the last part stays the same. */
function localPath(ref: string, dir: string): string {
  const path = ref.replace(/^[a-z]+:/, "").split(/#|::/)[0]!;
  return ABSOLUTE.test(ref) ? posix.basename(path) : posix.normalize(posix.join(dir, path));
}

/**
 * What `spec`, as somebody wrote it in `dir`, leads to. It asks for an address
 * when the two have one of these in common, so that a set of them stands for
 * any number of specifiers.
 */
function targetsAsked(spec: string, dir = ""): string[] {
  if (isRegistryRef(spec)) return [];
  if (!LOCAL_REF.test(spec)) return [`=${spec.split("#")[0]}`, ...repositoryTarget(spec)];
  const path = localPath(spec, dir);
  return [`=${spec.split("#")[0]}`, `path:${path}`, ...(ABSOLUTE.test(spec) ? [`base:${path}`] : [])];
}

/** The same for an address in a lockfile. */
function targetsOf(address: string): string[] {
  if (address.length > MAX_ADDRESS) return [];
  if (!LOCAL_REF.test(address)) return [`=${address.split("#")[0]}`, ...repositoryTarget(address)];
  const path = localPath(address, "");
  return [`=${address.split("#")[0]}`, `path:${path}`, `base:${posix.basename(path)}`];
}

function repositoryTarget(ref: string): string[] {
  const repo = repositoryOf(ref);
  return repo === null ? [] : [`repository:${repo}`];
}

/** Whether `spec`, as somebody wrote it in `dir`, asks for what `address` in a lockfile leads to. */
function asksFor(spec: string, address: string, dir = ""): boolean {
  const targets = targetsAsked(spec, dir);
  return targets.length > 0 && targetsOf(address).some((target) => targets.includes(target));
}

/** The first address in a list or an object, which stands for all of it. */
function innerAddress(address: string): string | undefined {
  return /^[[{]/.test(address) ? /https?:\/\/[^"\\]*/i.exec(address)?.[0] : undefined;
}

/** An address as a report may show it: without credentials, and short. */
export function shownAddress(address: string): string {
  return webAddress(innerAddress(address) ?? address) ?? oneLine(address.replace(/[a-z+]+:\/\/[^/]*@/gi, "").split(/[?#]/)[0]!);
}

/** The release an npm registry download URL names (".../lodash/-/lodash-4.17.4.tgz"), or null when it does not have that form. */
export function registryTarball(url: string | undefined): Release | null {
  if (url === undefined || url.length > MAX_ADDRESS || !/^https?:/i.test(url)) return null;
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
  return v.length <= MAX_FILE_NAME && parseSemver(v) !== null && /^\d/.test(v);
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

/** Which folders the "workspaces" of a package.json take in. yarn 1 lockfiles do not name them. */
export function workspaceMember(packageJson: unknown): (dir: string) => boolean {
  const ws = isObj(packageJson) ? packageJson["workspaces"] : undefined;
  return matchesAny(Array.isArray(ws) ? ws : isObj(ws) && Array.isArray(ws["packages"]) ? ws["packages"] : []);
}

/** Steps that comparing folders with globs may take: a few seconds. A folder after that counts as no member. */
const MAX_GLOB_STEPS = 5e8;

/** More globs than a project has. */
const MAX_GLOBS = 10_000;

/** "packages/{app,lib}" as "packages/app" and "packages/lib", one pair of braces at a time. */
function withoutBraces(globs: readonly string[]): readonly string[] {
  const next = globs.flatMap((g) => {
    const at = g.length > MAX_GLOB_LENGTH ? undefined : [...g.matchAll(/\{([^{}]*)\}/g)].find((m) => m[1]!.includes(","));
    return at === undefined ? [g] : at[1]!.split(",", MAX_GLOBS).map((part) => g.slice(0, at.index) + part + g.slice(at.index + at[0].length));
  });
  return next.length === globs.length || next.length > MAX_GLOBS ? globs : withoutBraces(next);
}

export function matchesAny(globs: readonly unknown[]): (dir: string) => boolean {
  const rules = withoutBraces(globs.filter((g): g is string => typeof g === "string")).map((g) => ({ negate: g.startsWith("!"), glob: compileGlob(g.replace(/^!/, "").replace(/^\.\//, "").replace(/\/+$/, "")), size: g.length }));
  const size = rules.reduce((n, r) => n + r.size, 0);
  let steps = 0;
  return (dir) => (steps += size * dir.length) <= MAX_GLOB_STEPS && rules.some((r) => !r.negate && r.glob.test(dir)) && !rules.some((r) => r.negate && r.glob.test(dir));
}

const DIRECT_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

/** A JSON manifest beside the lockfile or in a folder of its project, when it is there and can be read. */
function manifestAt(sibling: SiblingReader, path: string): JsonObj | undefined {
  const raw = sibling(path);
  if (raw === undefined) return undefined;
  try {
    const j = parseJson(raw);
    return isObj(j) ? j : undefined;
  } catch {
    return undefined;
  }
}

function depsOf(j: Json | undefined, sections: readonly string[] = DIRECT_SECTIONS): Map<string, string> {
  const m = new Map<string, string>();
  for (const k of sections) {
    const d = isObj(j) ? j[k] : undefined;
    if (isObj(d)) for (const [n, r] of Object.entries(d)) if (typeof r === "string") m.set(n, r);
  }
  return m;
}

/** For each package, everything the "overrides" of a package.json put in its place, at any depth: {"a": {"b@1": "npm:c@2"}} replaces b. */
type Overrides = ReadonlyMap<string, ReadonlySet<string>>;

function overridesOf(j: JsonObj | undefined): Overrides {
  const out = new Map<string, Set<string>>();
  const direct = depsOf(j);
  const visit = (o: Json | undefined, parent: string, depth: number): void => {
    if (!isObj(o) || depth > MAX_DEPTH) return;
    for (const [key, v] of Object.entries(o)) {
      const name = key === "." ? parent : (splitAt(key)?.name ?? key);
      if (typeof v !== "string") {
        visit(v, name, depth + 1);
        continue;
      }
      // "$name" stands for what the project itself asks for.
      const spec = v.startsWith("$") ? (direct.get(v.slice(1)) ?? v) : v;
      const real = aliased(spec);
      const found = out.get(name) ?? new Set();
      out.set(name, found);
      for (const target of real === undefined ? targetsAsked(spec) : [`npm:${real}`]) found.add(target);
    }
  };
  visit(j?.["overrides"], "", 0);
  return out;
}

/** Whether an override puts `real` in the place of `name`: a package by its name, or what an address leads to. */
function overridden(overrides: Overrides, name: string, real: string): boolean {
  const found = overrides.get(name);
  return found !== undefined && [`npm:${real}`, ...targetsOf(real)].some((target) => found.has(target));
}

/** How deep packages can stand in one another. No package manager gets near it. */
const MAX_DEPTH = 64;

/** Whether a key is not read because it is nested too deep. Whoever looks around an entry takes a step for each folder it is in. */
export function nestedTooDeep(key: string): boolean {
  return splitNpmNames(key.replaceAll("node_modules/", "")).length > MAX_DEPTH;
}

/** `pkgs` without what is nested too deep, which holds the scan. */
function withoutDeep(c: Collector, pkgs: JsonObj): JsonObj {
  const kept = Object.entries(pkgs).filter(([key]) => !nestedTooDeep(key));
  if (kept.length === Object.keys(pkgs).length) return pkgs;
  c.gap("nested too deep to read");
  return Object.fromEntries(kept);
}

const NON_REGISTRY_REF = /^(file:|link:|portal:|workspace:|git\+|git:|github:|gitlab:|bitbucket:|https?:|ssh:|exec:)/;

// ---------- npm: package-lock.json / npm-shrinkwrap.json ----------

/** The entry npm finds for `name` when it looks from `key`: below it first, then around it. */
function npmEntry(pkgs: JsonObj, key: string, name: string): string | undefined {
  for (let dir = key; ; dir = dir.slice(0, Math.max(0, dir.lastIndexOf("/")))) {
    const at = (dir === "" ? "" : dir + "/") + "node_modules/" + name;
    if (pkgs[at] !== undefined) return at;
    if (dir === "") return undefined;
  }
}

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
      if (!optional.has(name) && npmEntry(pkgs, key, name) === undefined) out.push(name);
    }
  }
  return out;
}

/** Somebody who asks for an entry: the specifier, the directory it is written in, and whether that is a manifest of the project. */
interface Ask {
  spec: string;
  dir: string;
  own: boolean;
}

/**
 * Who asks for each entry. What the project asks for is read from its
 * package.json files, which npm compares the lockfile with. A folder the
 * lockfile names without such a file asks for nothing. Only for a lockfile
 * that stands alone its own word is taken.
 */
function npmAsks(pkgs: JsonObj, sibling: SiblingReader, alone: boolean): Map<string, Ask[]> {
  const asks = new Map<string, Ask[]>();
  const queue: { key: string; deps: Map<string, string>; own: boolean }[] = [];
  for (const [key, e] of Object.entries(pkgs)) {
    if (key.includes("node_modules/")) continue;
    const manifest = alone ? e : manifestAt(sibling, posix.join(key, "package.json"));
    if (isObj(manifest)) queue.push({ key, deps: depsOf(manifest), own: true });
  }
  const seen = new Set(queue.map((q) => q.key));
  for (const { key, deps, own } of queue) {
    for (const [name, spec] of deps) {
      const to = npmEntry(pkgs, key, name);
      if (to === undefined) continue;
      const ask = { spec, dir: own ? key : "", own };
      if (!asks.get(to)?.push(ask)) asks.set(to, [ask]);
      if (seen.has(to)) continue;
      seen.add(to);
      queue.push({ key: to, deps: depsOf(pkgs[to], ["dependencies", "optionalDependencies", "peerDependencies"]), own: false });
    }
  }
  return asks;
}

function parseNpmLock(path: string, text: string, sibling: SiblingReader): ParseOutput {
  const j = parseJson(text);
  if (!isObj(j)) throw new Error("expected a JSON object");
  const c = new Collector("npm", path);
  const pkgs = isObj(j["packages"]) ? withoutDeep(c, j["packages"]) : undefined;
  const lv = j["lockfileVersion"];
  if (lv !== undefined) c.version(Number(lv), 1, 3);
  if (!pkgs && !isObj(j["dependencies"]) && lv !== 1) throw new Error("no packages section");
  const manifest = manifestAt(sibling, "package.json");
  const overrides = overridesOf(manifest);
  if (pkgs) {
    if (!isObj(pkgs[""])) c.gap("incomplete: no entry for the project itself");
    c.missing(npmMissing(pkgs, (dir) => sibling(`${dir}/package.json`) !== undefined));
    // Direct dependencies per install prefix: "" for the root, "packages/a/"
    // for a workspace member. Workspace members' dependencies are direct too;
    // npm hoists them to the root node_modules, so the root prefix takes the
    // union of every member's list.
    const directByPrefix = new Map<string, Set<string>>();
    const rootDirect = new Set(depsOf(pkgs[""]).keys());
    for (const [key, e] of Object.entries(pkgs)) {
      if (key === "" || key.includes("node_modules/") || !isObj(e)) continue;
      const ds = depsOf(e);
      directByPrefix.set(key + "/", new Set(ds.keys()));
      for (const d of ds.keys()) rootDirect.add(d);
    }
    directByPrefix.set("", rootDirect);
    const asks = npmAsks(pkgs, sibling, manifest === undefined);
    /** What the project asks for decides. Only where it does not ask itself, the installed packages do. */
    const askers = (key: string): Ask[] => {
      const all = asks.get(key) ?? [];
      const own = all.filter((a) => a.own);
      return own.length > 0 ? own : all;
    };
    const isMember = workspaceMember(manifest ?? pkgs[""]);
    for (const [key, e] of Object.entries(pkgs)) {
      if (key === "" || !isObj(e)) continue;
      const nm = key.lastIndexOf("node_modules/");
      const installName = key.slice(nm + "node_modules/".length);
      if (nm < 0 || e["link"] === true) {
        c.skip();
        const folder = nm < 0 ? undefined : addressIn(e["resolved"]);
        const specs = askers(key).map((a) => a.spec);
        // npm links the members of a workspace for a range too.
        if (folder !== undefined && specs.length > 0 && specs.every(isRegistryRef) && !isMember(folder) && !overridden(overrides, installName, `file:${folder}`)) {
          c.misdirected({ name: installName, version: specs[0]! }, folder, { direct: directByPrefix.get(key.slice(0, nm))?.has(installName) });
        }
        continue;
      }
      const name = jstr(e["name"]) || installName;
      const version = jstr(e["version"]);
      const resolved = addressIn(e["resolved"]);
      if (!version || !isSemverVersion(version)) {
        const from = registryTarball(resolved);
        // npm itself leaves the version out of optional and peer entries it did not install.
        if (version ? !/[:/]/.test(version) : !resolved && e["optional"] !== true && e["peer"] !== true && e["extraneous"] !== true) c.unreadable++;
        else if (!from) c.skip(name, resolved ?? version);
        if (from) c.add(from.name, from.version);
        continue;
      }
      const prefix = key.slice(0, nm);
      const memberDirect = directByPrefix.get(prefix);
      const topLevel = memberDirect !== undefined && !installName.includes("node_modules/");
      const chain = key.startsWith("node_modules/") ? splitNpmNames(key.split("node_modules/").join("/")) : undefined;
      const direct = topLevel && memberDirect.has(installName);
      const asked = askers(key);
      const elsewhere = resolved !== undefined && !npmDownload(resolved, { name, version }) && !registryTarball(resolved);
      if (elsewhere && (asked.some((a) => asksFor(a.spec, resolved, a.dir)) || overridden(overrides, installName, resolved) || (manifest === undefined && NOT_WEB.test(resolved)))) {
        // Somebody asked for just that. No advisory says anything about it.
        if (NOT_WEB.test(resolved)) c.unresolved++;
        else c.add(name, version, direct, chain);
        c.uncompared(name, shownAddress(resolved));
        continue;
      }
      if (name !== installName && manifest !== undefined && !elsewhere && asked.length > 0 && !asked.some((a) => aliased(a.spec) === name || !isRegistryRef(a.spec)) && !overridden(overrides, installName, name)) {
        c.replaced({ name: installName, version }, { name, version }, { direct, within: key });
      }
      c.addNpm(name, version, resolved, direct, chain);
    }
  }
  // Nested "dependencies": all there is in lockfile version 1, and what npm 6 installs from whatever else the file holds.
  const twin = pkgs !== undefined;
  const pj = manifest && depsOf(manifest);
  const walk = (deps: Json | undefined, parents: string[], prefix: string, depth: number): void => {
    if (!isObj(deps)) return;
    if (depth > MAX_DEPTH) return c.gap("nested too deep to read");
    for (const [installName, e] of Object.entries(deps)) {
      if (!isObj(e)) continue;
      const key = `${prefix}node_modules/${installName}`;
      const main = twin && isObj(pkgs[key]) ? pkgs[key] : undefined;
      const spec = parents.length === 0 ? pj?.get(installName) : undefined;
      const written = jstr(e["version"]) ?? "";
      let name = installName;
      let version = written;
      if (version.startsWith("npm:")) {
        const s = splitAt(version.slice(4));
        if (s) {
          name = s.name;
          version = s.ref;
          if (spec !== undefined && isRegistryRef(spec) && aliased(spec) !== name && !overridden(overrides, installName, name)) c.replaced({ name: installName, version }, { name, version }, { direct: true, within: written });
        }
      }
      const chain = [...parents, installName];
      const from = registryTarball(version);
      if (from) ({ name, version } = from);
      const resolved = addressIn(e["resolved"]);
      const direct = twin ? undefined : parents.length === 0 && pj ? pj.has(installName) : parents.length > 0 ? false : undefined;
      if (!isSemverVersion(version)) {
        const stated = main && main["link"] !== true ? { name: jstr(main["name"]) || installName, version: jstr(main["version"]) ?? "" } : undefined;
        const at = addressIn(main?.["resolved"]);
        if (!/[:/]/.test(version) && e["optional"] !== true) c.unreadable++;
        // The other half of the file states a release of the registry.
        else if (stated && isSemverVersion(stated.version) && (at === undefined || npmDownload(at, stated))) c.misdirected(stated, version);
        else if (!twin) {
          c.skip(name, version);
          if (spec !== undefined && isRegistryRef(spec) && !overridden(overrides, installName, version)) c.misdirected({ name: installName, version: spec }, version, { direct: true });
        }
      } else if (resolved !== undefined && !npmDownload(resolved, { name, version }) && !registryTarball(resolved) && ((spec !== undefined && asksFor(spec, resolved)) || overridden(overrides, installName, resolved) || (manifest === undefined && NOT_WEB.test(resolved)))) {
        c.unresolved += twin ? 0 : 1;
        c.uncompared(name, shownAddress(resolved));
      } else c.addNpm(name, version, resolved, direct, twin ? undefined : chain);
      walk(e["dependencies"], chain, main?.["link"] === true ? `${jstr(main["resolved"]) ?? ""}/` : `${key}/`, depth + 1);
    }
  };
  walk(j["dependencies"], [], "", 0);
  return c.done();
}

/** Git, a file or a folder, in the forms npm and yarn 1 write. */
const NOT_WEB = /^(?:git(?:\+[a-z]+)?:|git@|ssh:|github:|gitlab:|bitbucket:|gist:|file:|link:)/i;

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

function parsePnpmLock(path: string, text: string, sibling: SiblingReader): ParseOutput {
  const c = new Collector("npm", path);
  const docs = yamlDocuments(text);
  if (docs.length === 0) throw new Error("the file is empty");
  for (const d of docs) readPnpmDocument(c, d, sibling);
  return c.done();
}

const PNPM_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "configDependencies", "packageManagerDependencies"];

function readPnpmDocument(c: Collector, text: string, sibling: SiblingReader): void {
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
  const importers = isMap(y["importers"]) ? y["importers"] : undefined;
  const importerBlocks: [string, YamlMap][] = Object.entries(importers ?? {}).filter((e): e is [string, YamlMap] => isMap(e[1]));
  importerBlocks.push([".", y]);
  /** What an importer asks for: written beside the version from lockfile version 6 on, and in a section of its own before. */
  const specOf = (block: YamlMap, name: string, v: YamlValue): string | undefined => {
    const spec = isMap(v) ? str(v["specifier"]) : isMap(block["specifiers"]) ? str(block["specifiers"][name]) : undefined;
    if (!spec?.startsWith("catalog:")) return spec;
    const catalog = isMap(y["catalogs"]) ? y["catalogs"][spec.slice(8).trim() || "default"] : undefined;
    const entry = isMap(catalog) ? catalog[name] : undefined;
    return isMap(entry) ? str(entry["specifier"]) : undefined;
  };
  /** Workspace members are linked for a range too. Without importers the lockfile knows only its own project, and the folder itself has to say what it is. */
  const isMember = (dir: string, name: string): boolean => (importers ? Object.hasOwn(importers, dir) : manifestAt(sibling, posix.join(dir, "package.json"))?.["name"] === name);
  /** The package a dependency value names: "1.0.0", or an alias or path such as "/real/1.0.0" (v5), "/real@1.0.0" (v6), "real@1.0.0" (v9). */
  const target = (name: string, ver: string): string | null => {
    if (/^\d/.test(ver)) return name + "@" + stripPnpmPeers(ver);
    const k = parsePnpmKey(ver, major);
    return k && k.name + "@" + k.version;
  };
  for (const [dir, block] of importerBlocks) {
    for (const section of PNPM_SECTIONS) {
      const deps = block[section];
      if (!isMap(deps)) continue;
      for (const [name, v] of Object.entries(deps)) {
        const ver = pnpmDepVersion(v);
        if (!ver) continue;
        const spec = specOf(block, name, v);
        const range = spec !== undefined && isRegistryRef(spec) ? spec : undefined;
        if (ver.startsWith("link:") || ver.startsWith("file:")) {
          c.skip();
          const folder = posix.join(ver.startsWith("link:") ? dir : ".", ver.slice(5));
          if (range !== undefined && !isMember(folder, name) && !isMember(stripPnpmPeers(folder), name)) c.misdirected({ name, version: range }, ver, { direct: true });
          continue;
        }
        const t = target(name, ver);
        if (t) direct.add(t);
        if (range === undefined) continue;
        const real = t && splitAt(t);
        if (!real) c.misdirected({ name, version: range }, ver, { direct: true });
        else if (real.name !== name && aliased(range) !== real.name) c.replaced({ name, version: real.ref }, { name: real.name, version: real.ref }, { direct: true, within: ver });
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
  const read = (key: string, entry: YamlValue): void => {
    const k = parsePnpmKey(key, major);
    const res = isMap(entry) ? entry["resolution"] : undefined;
    const resType = isMap(res) ? str(res["type"]) : undefined;
    const written = isMap(res) ? addressIn(res["tarball"]) : undefined;
    // Below a registry of one's own, pnpm 7 leaves the registry out.
    const relative = written !== undefined && !/^(?:[a-z][a-z\d+.-]*:|[[{])/i.test(written);
    const tarball = relative && URL.canParse(written, "https://registry.invalid/") ? new URL(written, "https://registry.invalid/").href : written;
    const integrity = isMap(res) ? str(res["integrity"]) : undefined;
    const name = isMap(entry) ? str(entry["name"]) : undefined;
    const release = isMap(entry) ? str(entry["version"]) : undefined;
    if (k) {
      // The key states a registry release. Anything but its archive is another package: a repository, a folder, a binary.
      const elsewhere = isMap(res) && Object.keys(res).some((f) => !["integrity", "tarball", "registry"].includes(f)) ? (str(res["repo"]) ?? str(res["directory"]) ?? str(res["url"]) ?? JSON.stringify(res)) : undefined;
      const isDirect = direct.has(k.name + "@" + k.version);
      c.addNpm(k.name, k.version, elsewhere ?? tarball, isDirect, undefined, elsewhere === undefined && relative ? written : undefined);
      // pnpm installs what these two fields say.
      c.compare(k, { name: name ?? k.name, version: release ?? k.version }, isDirect);
      return;
    }
    // The key of a package from another registry starts with its host (pnpm 7 and older), and the entry names the release.
    const from = registryTarball(tarball);
    // An integrity hash without a URL of its own means a registry package.
    const registry = integrity !== undefined && resType === undefined && (tarball === undefined || (isMap(res) && res["registry"] !== undefined));
    if (name && release && isSemverVersion(release) && (from || registry)) c.addNpm(name, release, tarball, undefined, undefined, relative ? written : undefined);
    else if (from) c.add(from.name, from.version);
    else if (registry) c.unreadable++;
    else c.skip(name ?? splitAt(key)?.name, tarball ?? (isMap(res) ? str(res["repo"]) : undefined));
  };
  const pkgs = y["packages"];
  if (isMap(pkgs)) {
    for (const [key, entry] of Object.entries(pkgs)) {
      const k = parsePnpmKey(key, major);
      if (k) listed.add(k.name + "@" + k.version);
      // From lockfile version 9 on, the dependencies of each package are under "snapshots".
      want(entry);
      read(key, entry);
    }
  }
  const snapshots = y["snapshots"];
  if (isMap(snapshots)) {
    for (const [key, entry] of Object.entries(snapshots)) {
      const k = parsePnpmKey(key, major);
      if (k) wanted.add(k.name + "@" + k.version);
      want(entry);
      // pnpm reads this section and "packages" as one. It writes these fields in the other.
      if (isMap(entry) && ["resolution", "name", "version"].some((f) => entry[f] !== undefined)) read(key, entry);
    }
  } else if (major >= 9 && listed.size > 0) c.gap("incomplete: the snapshots section is missing");
  c.missing([...wanted].filter((w) => !listed.has(w)));
}

// ---------- yarn.lock v1 ----------

function unquoteYarn(s: string): string {
  if (!s.startsWith('"')) return s;
  try {
    return String(JSON.parse(s));
  } catch {
    return s.slice(1, -1);
  }
}

/** One string as yarn 1 writes it. Its parser takes more: other spacing, colons, several fields on a line. */
const YARN_WORD = String.raw`(?:"[^"\\]*(?:\\.[^"\\]*)*"|[A-Za-z/.-][^\s",:]*)`;
const YARN_WORDS = new RegExp(YARN_WORD, "g");
const YARN_KEY = new RegExp(`^${YARN_WORD}(?:, ${YARN_WORD})*:$`);
const YARN_FIELD = new RegExp(`^ {2}([A-Za-z]+) (${YARN_WORD})$`);
const YARN_DEPENDENCY = new RegExp(`^ {4}(${YARN_WORD}) (${YARN_WORD})$`);

function parseYarnV1(path: string, text: string, sibling: SiblingReader, manifests: ManifestsBelow): ParseOutput {
  const c = new Collector("npm", path);
  const root = manifestAt(sibling, "package.json");
  const pj = root && depsOf(root);
  const entries: { specs: string[]; version?: string; resolved?: string }[] = [];
  let entry: (typeof entries)[number] | undefined;
  const wanted = new Set<string>();
  let inDeps = false;
  /** Lines yarn does not write. It may read a field in them that is not seen here. */
  let odd = /\r(?!\n)/.test(text) ? 1 : 0;
  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === "" || line.trimStart().startsWith("#")) continue;
    if (!/^\s/.test(line)) {
      inDeps = false;
      if (!/:\s*$/.test(line)) throw new Error("not a yarn lockfile: an entry line does not end in a colon");
      if (!YARN_KEY.test(line)) odd++;
      entry = { specs: (line.match(YARN_WORDS) ?? []).map(unquoteYarn).filter(Boolean) };
      entries.push(entry);
      continue;
    }
    const field = YARN_FIELD.exec(line);
    const dependency = inDeps ? YARN_DEPENDENCY.exec(line) : null;
    if (field && entry) {
      inDeps = false;
      if (field[1] === "version" || field[1] === "resolved") entry[field[1]] = unquoteYarn(field[2]!);
    } else if (/^ {2}(?:dependencies|optionalDependencies):$/.test(line)) inDeps = true;
    else if (dependency) {
      wanted.add(unquoteYarn(dependency[1]!));
    } else odd++;
  }
  if (odd > 0) c.gap(`${odd} ${odd === 1 ? "line" : "lines"} in it that yarn does not write`);

  /** What "resolutions" of the project put in place. yarn adds it to the key of the entry it replaces. */
  const replacements = new Set(depsOf(root, ["resolutions"]).values());
  const names = new Set<string>();
  let last = "";
  for (const { specs, version, resolved } of entries) {
    /** For each name the key asks for, the registry packages that may stand for it. yarn lists all the ranges an entry covers. */
    const stated = new Map<string, Map<string, string>>();
    const addresses: string[] = [];
    let isDirect = false;
    let readable = false;
    for (const spec of specs) {
      const s = splitAt(spec);
      if (!s) continue;
      readable = true;
      names.add(s.name);
      last = s.name;
      if (isRegistryRef(s.ref)) {
        const real = stated.get(s.name) ?? new Map<string, string>();
        stated.set(s.name, real.set(aliased(s.ref) ?? s.name, s.ref));
      } else addresses.push(s.ref);
      if (pj && pj.get(s.name) === s.ref) isDirect = true;
    }
    const known = pj ? isDirect : undefined;
    if (!readable || !version || (stated.size > 0 && !isSemverVersion(version))) {
      c.unreadable++;
      continue;
    }
    const from = registryTarball(resolved);
    if (resolved !== undefined && addresses.length > 0 && !addresses.some((a) => asksFor(a, resolved)) && ![...stated.values()].some((real) => [...real.keys()].some((n) => npmDownload(resolved, { name: n, version })))) {
      // The key gives an address, and it is not this one.
      c.add(last, version, known);
      c.misdirected({ name: last, version }, resolved, { direct: known, names: from });
      continue;
    }
    if (addresses.length > 0 && !from && resolved !== undefined) {
      if (NOT_WEB.test(resolved) || stated.size === 0 || /^https?:\/\/codeload\./.test(resolved)) c.skip(last, resolved);
      else {
        c.uncompared(last, shownAddress(resolved));
        for (const real of stated.values()) for (const n of real.keys()) c.add(n, version, known);
      }
      continue;
    }
    if (stated.size === 0) {
      if (from) c.add(from.name, from.version, known);
      else c.skip(last, resolved);
      continue;
    }
    const added = new Set<string>();
    for (const [name, real] of stated) {
      // An alias can stand beside the ranges it replaces ("a@^1", "a@npm:b@2"): what is installed is the alias.
      const got = resolved === undefined ? undefined : [...real.keys()].find((n) => npmDownload(resolved, { name: n, version }));
      if (root !== undefined && got !== undefined && got !== name && real.has(name) && !replacements.has(real.get(got)!)) c.replaced({ name, version }, { name: got, version }, { direct: known, within: resolved });
      for (const n of got === undefined ? real.keys() : [got]) {
        if (added.has(n)) continue;
        added.add(n);
        c.addNpm(n, version, resolved, known);
      }
    }
  }
  // yarn 1 does not list the packages of its own workspace. Without the
  // manifests there is no telling them apart, except that the entries are
  // sorted: in a truncated file, what is missing comes after the last one.
  for (const [n, ref] of depsOf(root, ["dependencies", "devDependencies"])) if (!/^(?:workspace|link|portal):/.test(ref)) wanted.add(n);
  let missing = [...wanted].filter((n) => !names.has(n));
  if (missing.length > 0 && pj) {
    const own = new Set(manifests().map((m) => m["name"]));
    missing = missing.filter((n) => !own.has(n));
  }
  if (pj || missing.every((n) => n > last)) c.missing(missing);
  return c.done();
}

// ---------- yarn.lock berry (v2+) ----------

/** Name and reference of a descriptor or a resolution; for a patch, of what it patches. */
function berryInner(text: string, depth = 0): { name: string; ref: string } | null {
  const s = splitAt(text);
  if (!s || depth > 3 || !s.ref.startsWith("patch:")) return depth > 3 ? null : s;
  try {
    return berryInner(decodeURIComponent(s.ref.slice(6).split("#")[0]!), depth + 1);
  } catch {
    return null;
  }
}

/** The release a resolution names. `url` is set when the package comes from another place than the registry would say. */
function berryResolution(res: string): (Release & { url?: string }) | null {
  const s = berryInner(res);
  if (!s?.ref.startsWith("npm:")) return null;
  // Everything after the first "::" is one query string.
  const cut = s.ref.indexOf("::");
  const v = s.ref.slice(4, cut < 0 ? undefined : cut);
  const urls = cut < 0 ? [] : new URLSearchParams(s.ref.slice(cut + 2)).getAll("__archiveUrl");
  const alias = splitAt(v);
  return { name: alias?.name ?? s.name, version: alias?.ref ?? v, ...(urls.length === 0 ? {} : { url: urls.length === 1 ? urls[0]! : JSON.stringify(urls) }) };
}

/** The package a descriptor in the key of an entry asks for: "a@npm:^1", an alias "a@npm:b@^1", or a patch of either. */
function berryName(descriptor: string): string | null {
  const s = berryInner(descriptor);
  return s && ((s.ref.startsWith("npm:") ? splitAt(s.ref.slice(4))?.name : undefined) ?? s.name);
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
      const at = berryInner(res);
      const from = registryTarball(at?.ref);
      const asked = descriptors.map((d) => berryInner(d)).filter((d) => d !== null);
      if (at && version !== undefined && asked.length > 0 && !at.ref.startsWith("workspace:") && !asked.some((d) => asksFor(d.ref, at.ref))) {
        // The key asks for something else than the resolution leads to.
        c.add(asked[0]!.name, version, isDirect);
        c.misdirected({ name: asked[0]!.name, version }, at.ref, { direct: isDirect, names: from, within: res });
        continue;
      }
      if (from) c.add(from.name, from.version, isDirect);
      else if (at) {
        c.skip(at.name, at.ref);
        if (at.ref.startsWith("file:")) c.uncompared(at.name, shownAddress(at.ref));
      }
      else c.unreadable++;
      continue;
    }
    // yarn fetches what `resolution` names; `version` only repeats it.
    const stated = version !== undefined && isSemverVersion(version);
    if (stated) c.add(r.name, version, isDirect);
    if (!isSemverVersion(r.version) || (version !== undefined && !stated)) c.unreadable++;
    if (!isSemverVersion(r.version)) continue;
    c.addNpm(r.name, r.version, r.url || undefined, isDirect, undefined, res);
    if (stated) c.compare({ name: r.name, version }, r, isDirect);
    const asked = descriptors.map((d) => berryName(d)).filter((n) => n !== null);
    if (asked.length > 0 && !asked.includes(r.name)) {
      const shown = { name: asked[0]!, version: version ?? r.version };
      c.add(shown.name, shown.version, isDirect);
      c.misdirected(shown, res, { direct: isDirect, names: r });
    } else if (stated && r.url === undefined && !sameRelease({ name: r.name, version }, r)) c.misdirected({ name: r.name, version }, res, { direct: isDirect, names: r });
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
      while (i < text.length && !/[\n\r\u2028\u2029]/.test(text[i]!)) i++;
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

/** Keys that JSON gives twice at its top level. bun reads the first, JSON.parse the last. */
function repeatedKeys(json: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  let depth = 0;
  for (const m of json.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"(\s*:)?|[{}[\]]/g)) {
    if (m[0] === "{" || m[0] === "[") depth++;
    else if (m[0] === "}" || m[0] === "]") depth--;
    else if (depth === 1 && m[1] !== undefined) {
      const key = String(JSON.parse(m[0].slice(0, -m[1].length)));
      if (seen.has(key)) out.push(key);
      seen.add(key);
    }
  }
  return out;
}

function parseBunLock(path: string, text: string): ParseOutput {
  const json = stripJsonc(text);
  const j = parseJson(json);
  if (!isObj(j)) throw new Error("expected a JSON object");
  const c = new Collector("npm", path);
  c.version(Number(j["lockfileVersion"]), 0, 3);
  const repeated = repeatedKeys(json);
  if (repeated.length > 0) c.gap(`it has the section ${oneLine(repeated[0]!)} more than once`);
  const direct = new Set<string>();
  const wanted = new Set<string>();
  const pkgs = isObj(j["packages"]) ? withoutDeep(c, j["packages"]) : {};
  /** For each entry, the specifiers of those that ask for it. */
  const asks = new Map<string, string[]>();
  const ask = (name: string, key: string, spec: string): void => {
    const catalog = /^catalog:(.*)$/s.exec(spec)?.[1]!.trim();
    const from = catalog === undefined ? undefined : catalog === "" ? j["catalog"] : isObj(j["catalogs"]) ? j["catalogs"][catalog] : undefined;
    const real = isObj(from) ? (jstr(from[name]) ?? spec) : spec;
    if (!asks.get(key)?.push(real)) asks.set(key, [real]);
  };
  const ws = j["workspaces"];
  if (isObj(ws)) {
    for (const w of Object.values(ws)) {
      if (isObj(w)) for (const k of objKeys(w["dependencies"], w["devDependencies"])) wanted.add(k);
      for (const [k, spec] of depsOf(w)) {
        direct.add(k);
        const own = isObj(w) ? `${jstr(w["name"])}/${k}` : k;
        ask(k, pkgs[own] !== undefined ? own : k, spec);
      }
    }
  }
  const lost: string[] = [];
  for (const [key, e] of Object.entries(pkgs)) {
    const info = Array.isArray(e) ? e.find(isObj) : undefined;
    // bun looks for a dependency below the package first, then below each package around it.
    const around = splitNpmNames(key);
    for (const [d, spec] of Array.isArray(e) && jstr(e[0]) !== undefined ? depsOf(info, ["dependencies"]) : []) {
      let size = around.length;
      const at = (): string => [...around.slice(0, size), d].join("/");
      while (size > 0 && pkgs[at()] === undefined) size--;
      if (pkgs[at()] === undefined) lost.push(d);
      else ask(d, at(), spec);
    }
  }
  const overrides = overridesOf(j);
  for (const [key, e] of Object.entries(pkgs)) {
    const first = Array.isArray(e) ? jstr(e[0]) : undefined;
    const s = first ? splitAt(first) : null;
    const around = splitNpmNames(key);
    const isDirect = around.length === 1 && direct.has(key);
    const asked = asks.get(key) ?? [];
    const name = around.at(-1) ?? key;
    const isRange = (real: string): boolean => asked.length > 0 && asked.every(isRegistryRef) && !overridden(overrides, name, real);
    if (s && !isRegistryRef(s.ref) && isRange(s.ref) && !(s.ref.startsWith("workspace:") && isObj(ws) && Object.hasOwn(ws, s.ref.slice(10)))) {
      c.misdirected({ name, version: asked[0]! }, s.ref, { direct: isDirect, names: registryTarball(s.ref), within: first });
    }
    const from = registryTarball(s?.ref);
    if (from) {
      c.add(from.name, from.version, isDirect);
      continue;
    }
    if (!s || NON_REGISTRY_REF.test(s.ref) || !isSemverVersion(s.ref)) {
      if (!s || !/[:/]/.test(s.ref)) c.unreadable++;
      else c.skip(s.name, s.ref);
      continue;
    }
    if (s.name !== name && isRange(s.name) && !asked.some((a) => aliased(a) === s.name)) c.replaced({ name, version: s.ref }, { name: s.name, version: s.ref }, { direct: isDirect, within: first });
    // Empty for the public registry, or else the address of the archive.
    c.addNpm(s.name, s.ref, addressIn((e as Json[])[1]), isDirect, around);
  }
  c.missing([...[...wanted].filter((n) => pkgs[n] === undefined), ...lost]);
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
    // With a marker behind it, only some environments install it.
    c.add(normalizePyPIName(m[1]!), m[2]!, true, undefined, undefined, req.includes(";") || undefined);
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

/**
 * What a pyproject.toml depends on: for each name, whether all it says is a
 * range for an index. Undefined when it is not there or cannot be read.
 */
function pyprojectDirect(sibling: SiblingReader): Map<string, boolean> | undefined {
  const raw = sibling("pyproject.toml");
  if (raw === undefined) return undefined;
  let t: TomlTable;
  try {
    t = parseToml(raw);
  } catch {
    return undefined;
  }
  const out = new Map<string, boolean>();
  const add = (name: string, range: boolean): void => {
    const n = normalizePyPIName(name);
    out.set(n, range && out.get(n) !== false);
  };
  const isRange = (v: TomlValue | undefined): boolean => (Array.isArray(v) ? v.every(isRange) : !isTable(v) || !["git", "hg", "svn", "bzr", "path", "file", "url"].some((k) => v[k] !== undefined));
  const addKeys = (v: TomlValue | undefined): void => {
    if (isTable(v)) for (const [k, d] of Object.entries(v)) if (k.toLowerCase() !== "python") add(k, isRange(d));
  };
  const addReqs = (v: TomlValue | undefined): void => {
    if (!Array.isArray(v)) return;
    for (const r of v) {
      const m = typeof r === "string" ? /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\]\s*)?(@)?/.exec(r) : null;
      if (m) add(m[1]!, m[2] === undefined);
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
  for (const groups of [isTable(project) ? project["optional-dependencies"] : undefined, t["dependency-groups"]]) if (isTable(groups)) for (const v of Object.values(groups)) addReqs(v);
  if (isTable(project)) addReqs(project["dependencies"]);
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
    const n = normalizePyPIName(name ?? "");
    if (!name || !version || (srcType && srcType !== "legacy") || !parsePep440(version)) {
      if (srcType && srcType !== "legacy") elsewhere(c, { name: n, version }, isTable(src) ? tstr(src["url"]) : undefined, direct?.get(n) === true);
      else c.unreadable++;
      continue;
    }
    c.add(n, version, direct ? direct.has(n) : undefined, undefined);
    // A source is the address of an index. An archive there, or a file with an address of its own, has to be this release.
    const index = isTable(src) ? addressIn(src["url"]) : undefined;
    const files = Array.isArray(p["files"]) ? p["files"].filter(isTable).map((f) => addressIn(f["url"])) : [];
    checkPython(c, { name: n, version }, [index !== undefined && isPythonArchive(index) ? index : undefined, ...files], direct?.has(n));
  }
  return c.done();
}

/** Reports the first address among those of one entry that does not belong to its release. */
function checkPython(c: Collector, stated: Release, addresses: readonly (string | undefined)[], direct?: boolean): void {
  const wrong = addresses.find((a) => a !== undefined && !pypiDownload(a, stated));
  if (wrong !== undefined) c.misdirected(stated, wrong, { direct });
}

/** An entry that says itself that it comes from git, a file or a folder. That holds unless the project asks an index for the package. */
function elsewhere(c: Collector, stated: { name: string; version: string | undefined }, address: string | undefined, asksIndex: boolean): void {
  if (asksIndex && stated.name !== "" && address !== undefined) {
    c.misdirected({ name: stated.name, version: stated.version ?? "" }, address, { direct: true });
    return;
  }
  c.unresolved++;
  if (address !== undefined) c.uncompared(stated.name, shownAddress(address));
}

// ---------- uv.lock ----------

/** Where uv says that a package does not come from an index. */
const UV_ADDRESS = ["git", "url", "path", "directory", "editable", "virtual"];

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
  /** What the members of the project ask for, as uv wrote it down: for each name, whether all of it is a range for an index. */
  const ranges = new Map<string, boolean>();
  const requires = (v: TomlValue | undefined): void => {
    if (!Array.isArray(v)) return;
    for (const d of v) {
      const name = isTable(d) ? tstr(d["name"]) : undefined;
      if (name !== undefined) ranges.set(normalizePyPIName(name), !UV_ADDRESS.some((k) => (d as TomlTable)[k] !== undefined) && ranges.get(normalizePyPIName(name)) !== false);
    }
  };
  requires(isTable(t["manifest"]) ? t["manifest"]["overrides"] : undefined);
  for (const p of pkgs) {
    const src = p["source"];
    if (isTable(src) && (src["editable"] !== undefined || src["virtual"] !== undefined)) {
      haveRoot = true;
      const metadata = p["metadata"];
      if (isTable(metadata)) {
        requires(metadata["requires-dist"]);
        if (isTable(metadata["requires-dev"])) for (const g of Object.values(metadata["requires-dev"])) requires(g);
      }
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
    const n = normalizePyPIName(name ?? "");
    if (!name || !version || !fromRegistry || !parsePep440(version)) {
      if (fromRegistry || !isTable(src)) c.unreadable++;
      else elsewhere(c, { name: n, version }, src["editable"] !== undefined || src["virtual"] !== undefined ? undefined : UV_ADDRESS.map((k) => tstr(src[k])).find((a) => a !== undefined), ranges.get(n) === true);
      continue;
    }
    c.add(n, version, haveRoot ? direct.has(n) : undefined, undefined);
    const files = [p["sdist"], ...(Array.isArray(p["wheels"]) ? p["wheels"] : [])].filter(isTable);
    // An index in a folder gives paths instead of addresses.
    const path = files.map((f) => addressIn(f["path"])).find((f) => f !== undefined && !pypiFile(f, { name: n, version }));
    if (path !== undefined) c.misdirected({ name: n, version }, path, { direct: haveRoot ? direct.has(n) : undefined });
    checkPython(c, { name: n, version }, files.map((f) => addressIn(f["url"])), haveRoot ? direct.has(n) : undefined);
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
  return at && addressIn(at["url"]);
}

/** The addresses of the mirrors composer asks before the address itself. It reads a list and an object alike. */
function mirrorsOf(at: JsonObj): string[] {
  const mirrors = at["mirrors"];
  return mirrors !== null && typeof mirrors === "object" ? Object.values(mirrors).map((m) => (isObj(m) ? addressIn(m["url"]) : addressIn(m)) ?? "a mirror without an address") : [];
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
  if (!j["packages"] || typeof j["packages"] !== "object") throw new Error("no packages section");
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
    if (list === null || typeof list !== "object") continue;
    // composer takes an object for a list.
    for (const p of Object.values(list)) {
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
      const url = addressIn(dist["url"]);
      const repository = addressIn(source["url"]);
      const from = repository === undefined ? null : webAddress(repository);
      const [reference, sourceReference] = [jstr(dist["reference"]), jstr(source["reference"])];
      const byAddress = url !== undefined && defined.has(`${n}\u0000${url}`);
      if (byAddress) c.uncompared(n, webAddress(url));
      const entry = { name: n, version, ...(reference ? { reference } : {}), ...(from === null ? {} : { source: from }), ...(sourceReference ? { sourceReference } : {}) };
      const own = repository === undefined ? null : repositoryOf(repository);
      const wrong = [byAddress ? undefined : url, ...mirrorsOf(dist)].find((a) => a !== undefined && !composerDownload({ ...entry, url: a })) ?? mirrorsOf(source).find((m) => own === null || repositoryOf(m) !== own);
      if (wrong !== undefined) c.misdirected({ name: n, version }, wrong, { direct: isDirect });
      // composer clones the source when it is told to, and when the archive is missing. A repository of another name says nothing about the package.
      else if (repository !== undefined && !isOwnRepository(own ?? (from && plainRepository(from)), n) && (url === undefined || own === null || archivedRepository(url)?.toLowerCase() !== own)) c.uncompared(n, shownAddress(repository));
    }
  }
  return c.done();
}
