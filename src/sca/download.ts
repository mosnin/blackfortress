// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Whether the address a lockfile entry downloads belongs to the package and
// version the entry states. Package managers follow the address, and only the
// stated version is compared with advisories, so the two have to agree.
//
// Companies run registries of their own, so any host is taken when its address
// has a form registries use and names the package and the version. That says
// nothing about who runs the host or what the archive holds.

import type { Finding } from "../model.js";
import { comparePep440, parsePep440 } from "./version.js";

export interface Release {
  name: string;
  version: string;
}

/** The finding for an entry whose download address belongs to another release, or to none. */
export const WRONG_DOWNLOAD_RULE_ID = "BF-SCA-WRONG-DOWNLOAD";

/** A dependency finding with a published advisory behind it, which is what upgrades and advisory databases are about. */
export function isAdvisory(f: Pick<Finding, "kind" | "ruleId">): boolean {
  return f.kind === "dependency" && f.ruleId !== WRONG_DOWNLOAD_RULE_ID;
}

/** An address split where it is safe to read: the path is decoded, and an escaped slash separates like any other. */
interface Address {
  host: string;
  segments: string[];
  query: URLSearchParams;
}

/** Longer than any address of a real release. Nothing longer belongs to one, which keeps the work linear in the size of the lockfile. */
export const MAX_ADDRESS = 4096;

function readAddress(url: string): Address | null {
  if (url.length > MAX_ADDRESS || !/^https?:\/\//i.test(url)) return null;
  try {
    const u = new URL(url);
    const segments = decodeURIComponent(u.pathname).split("/").filter(Boolean);
    return segments.includes("..") ? null : { host: u.hostname.toLowerCase(), segments, query: u.searchParams };
  } catch {
    return null;
  }
}

/** Longer than any file name or version of a real release, for the same reason. */
export const MAX_FILE_NAME = 512;

/** Whether something in front of a release is an archive itself. A server can give that one out, and take what follows it for a parameter. */
const inArchive = (front: string[]): boolean => front.some((s) => /\.(?:zip|rar|7z|phar|t[gbx]z2?|tar|gz|bz2|xz|zst|whl|egg)(?![\w-])/i.test(s));

// ---------- npm ----------

/** Hosts whose download URLs always name the package and version. */
export const PUBLIC_REGISTRY = /^https?:\/\/(?:[^/@]*@)?registry\.(?:npmjs\.org|yarnpkg\.com|npmmirror\.com)(?:[:/]|$)/i;

/** Registries leave build metadata out of file names, and old releases wrote zeros in front of a number. */
export function bareVersion(v: string): string {
  return v.split("+")[0]!.toLowerCase().replace(/(^|[.-])0+(?=\d)/g, "$1");
}

/**
 * The forms npm registries give a download, after what the registry itself is
 * mounted at. `name` is "base" or "@scope/base":
 *   name/-/base-1.0.0.tgz                 npm, Verdaccio, Nexus, Artifactory, Azure Artifacts, CodeArtifact
 *   @scope/base/-/@scope/base-1.0.0.tgz   GitLab, Artifactory
 *   name/download/base-1.0.0.tgz          an older form of "-"
 *   name/-/1.0.0/base-1.0.0.tgz           Gitea, Cloudsmith; without "-" on mirrors
 *   name/1.0.0.tgz                        JSR
 *   download/name/1.0.0/<hash>            GitHub Packages
 */
export function npmDownload(url: string, want: Release): boolean {
  if (url.length > MAX_ADDRESS || want.version.length > MAX_FILE_NAME) return false;
  const name = want.name.split("/");
  const base = name.at(-1)!;
  const version = bareVersion(want.version);
  const isVersion = (s: string | undefined): boolean => s !== undefined && s.length <= MAX_FILE_NAME && bareVersion(s) === version;
  const isFile = (s: string | undefined): boolean => s !== undefined && s.startsWith(`${base}-`) && s.endsWith(".tgz") && isVersion(s.slice(base.length + 1, -4));
  // yarn 1 writes the bare file name when it keeps the archives in a folder (yarn-offline-mirror).
  const [bare = ""] = url.split("#");
  if (!/[/:\\]/.test(bare)) return bare.startsWith(`${want.name.replace("/", "-")}-`) && bare.endsWith(".tgz") && isVersion(bare.slice(want.name.length + 1, -4));
  const at = readAddress(url);
  if (at === null) return false;
  const { segments } = at;
  // A public registry has nothing in front of the name; elsewhere at most three segments follow it.
  const end = segments.length - name.length;
  const own = PUBLIC_REGISTRY.test(url);
  for (let i = own ? 0 : Math.max(0, end - 3); i < (own ? Math.min(1, end) : end); i++) {
    if (name.some((part, k) => segments[i + k] !== part)) continue;
    // Under a scope it is another package.
    if (name.length === 1 && segments[i - 1]?.startsWith("@")) continue;
    if (inArchive(segments.slice(0, i))) return false;
    const rest = segments.slice(i + name.length);
    if (rest.length === 1 && rest[0]!.endsWith(".tgz") && isVersion(rest[0]!.slice(0, -4))) return true;
    if (rest.length === 2 && segments[i - 1] === "download" && isVersion(rest[0]) && /^[0-9a-f]{32,}$/i.test(rest[1]!)) return true;
    const mark = rest[0] === "-" || rest[0] === "download";
    if (mark) rest.shift();
    const file = rest.pop();
    if (!isFile(file)) continue;
    if (rest.length === 0 ? mark : rest.length === 1 && (isVersion(rest[0]) || (mark && name.length === 2 && rest[0] === name[0]))) return true;
  }
  return false;
}

// ---------- PyPI ----------

/** PEP 503 normalized project name. */
export function normalizePyPIName(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, "-");
}

const SDIST = /\.(?:tar\.(?:gz|bz2|xz|zst)|tgz|tbz|zip)$/i;

/** True for an address that ends in the file name of a Python distribution. */
export function isPythonArchive(url: string): boolean {
  const file = readAddress(url)?.segments.at(-1);
  return file !== undefined && (SDIST.test(file) || /\.(?:whl|egg)$/i.test(file));
}

/**
 * Every index hands out files under their standard names ("name-1.0-py3-none-any.whl",
 * "name-1.0.tar.gz"), whatever the path before them, and installers read name
 * and version from there.
 */
export function pypiDownload(url: string, want: Release): boolean {
  const { segments = [] } = readAddress(url) ?? {};
  return !inArchive(segments.slice(0, -1)) && pypiFile(segments.at(-1), want);
}

/** The same for a file name or a path on disk, which is what an index in a folder gives. */
export function pypiFile(path: string | undefined, want: Release): boolean {
  const file = path?.split(/[\\/]/).at(-1);
  if (file === undefined || file.length > MAX_FILE_NAME || want.version.length > MAX_FILE_NAME) return false;
  const name = normalizePyPIName(want.name);
  const same = (n: string, v: string): boolean => normalizePyPIName(n) === name && parsePep440(v) !== null && comparePep440(v, want.version) === 0;
  if (/\.(?:whl|egg)$/i.test(file)) {
    const [n, v] = file.slice(0, -4).split("-");
    return n !== undefined && v !== undefined && same(n, v);
  }
  if (!SDIST.test(file)) return false;
  const stem = file.replace(SDIST, "");
  for (let i = stem.indexOf("-"); i >= 0; i = stem.indexOf("-", i + 1)) if (same(stem.slice(0, i), stem.slice(i + 1))) return true;
  return false;
}

// ---------- Packagist ----------

/** A composer.lock entry, as far as it says where the package comes from. */
export interface ComposerEntry extends Release {
  /** dist.url and dist.reference. */
  url: string;
  reference?: string;
  /** Host and path of source.url, and source.reference. */
  source?: string;
  sourceReference?: string;
}

/** The repository and the commit or tag an archive address of a git host names. */
function repositoryArchive(at: Address): { repo: string; ref: string } | null {
  const { host, segments: s } = at;
  const archive = (ref: string[]): string => ref.join("/").replace(/^refs\/tags\//, "").replace(/\.(?:zip|tar\.gz|tar\.bz2|tar)$/i, "");
  const ball = (x: string | undefined): boolean => x === "zipball" || x === "tarball";
  if (host === "api.github.com" && s[0] === "repos" && ball(s[3])) return { repo: `github.com/${s[1]}/${s[2]}`, ref: archive(s.slice(4)) };
  // GitHub Enterprise.
  if (s[0] === "api" && s[1] === "v3" && s[2] === "repos" && ball(s[5])) return { repo: `${host}/${s[3]}/${s[4]}`, ref: archive(s.slice(6)) };
  if (host === "codeload.github.com" && /^(?:legacy\.)?(?:zip|tar\.gz)$/.test(s[2] ?? "")) return { repo: `github.com/${s[0]}/${s[1]}`, ref: archive(s.slice(3)) };
  // Gitea and Forgejo.
  if (s[0] === "api" && s[1] === "v1" && s[2] === "repos" && s[5] === "archive") return { repo: `${host}/${s[3]}/${s[4]}`, ref: archive(s.slice(6)) };
  // GitLab, which can be mounted below a path.
  const end = s.length - 2;
  const api = s.findIndex((x, i) => x === "api" && s[i + 1] === "v4" && s[i + 2] === "projects");
  if (api >= 0 && !inArchive(s.slice(0, end - 1)) && s[end] === "repository" && /^archive(?:\.|$)/.test(s[end + 1]!)) return { repo: [host, ...s.slice(0, api), ...s.slice(api + 3, end)].join("/"), ref: only(at.query, "sha") };
  if (s[2] === "archive" || s[2] === "get" || (host === "github.com" && ball(s[2]))) return { repo: `${host}/${s[0]}/${s[1]}`, ref: archive(s.slice(3)) };
  return null;
}

/** The repository and the tag of a file somebody attached to a release at GitHub. */
function releaseAsset({ host, segments: s }: Address): { repo: string; ref: string } | null {
  return host === "github.com" && s.length === 6 && s[2] === "releases" && s[3] === "download" ? { repo: `${host}/${s[0]}/${s[1]}`, ref: s[4]! } : null;
}

/** Hosts where anyone can put any path, so that only the forms above say whose archive it is. */
const GIT_HOSTS = /^(?:[\w-]+\.)*(?:github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|codeberg\.org)$/;

const escape = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** What composer reads as the same word behind the numbers of a version. */
const STAGES = ["a(?:lpha)?", "b(?:eta)?", "p(?:l|atch)?", "rc"];

/**
 * A regular expression for a whole composer version, as addresses write it:
 * "2.4.0" is also 2.4 or 2.4.0.0, and "2.4.0-p1" is 2.4.0.0-patch1.
 */
function versionForms(version: string): string {
  const v = version.split("+")[0]!.toLowerCase();
  // Composer counts a branch as the highest version there can be: "2.x-dev" is 2.9999999.9999999.9999999-dev.
  const branch = /^(?:v?(\d+(?:\.\d+)*\.)x-dev|dev-(?:master|trunk|default))$/.exec(v);
  if (branch) return `(?:${escape(v)}|${escape(branch[1] ?? "")}9999999(?:\\.9999999)*-dev)`;
  const [, numbers = v, rest = ""] = /^v?(\d+(?:\.\d+)*)[-._]?(.*)$/.exec(v) ?? [];
  const [, word = "", number = ""] = /^([a-z]+)[-.]?(\d*)$/.exec(rest) ?? [];
  const stage = STAGES.find((s) => new RegExp(`^${s}$`).test(word));
  const end = rest === "" ? "" : `[-._]?${stage === undefined ? escape(rest) : `${stage}[-.]?${number}`}`;
  return `v?${escape(numbers.replace(/(?:\.0)+$/, ""))}(?:\\.0)*${end}`;
}

/** The value of a query key. Servers disagree about which one counts when it is there twice. */
function only(query: URLSearchParams, key: string): string {
  const all = query.getAll(key);
  return all.length === 1 ? all[0]! : "";
}

/** The product, the version and the license key, and what the registry of the vendor and an older installer write beside them. */
const isAcfQuery = (query: URLSearchParams): boolean => [...query].every(([key, value]) => query.getAll(key).length === 1 && (/^[ptk]$/.test(key) || ["s=composer", "a=download"].includes(`${key}=${value}`)));

const ARCHIVE = String.raw`\.(?:zip|tgz|tar(?:\.(?:gz|bz2|xz))?)`;

/**
 * Whether the path names the package and, behind it, this release and no
 * other. Every segment behind the name has to be the version, the commit, a
 * file named after the package and one of them, or a word without a digit, in
 * which no other version can hide. Only the last one of the whole path can be an
 * archive, because a server can take what follows an archive for a parameter.
 *   dists/acme/tool/2.4.0.0/r<commit>.zip         Private Packagist, Repman
 *   dist/acme/tool/acme-tool-2.4.0-1a2b3c.zip     Satis, also acme-tool-<commit>-zip-1a2b3c.zip
 *   archives/acme/tool/acme-tool-2.4.0.0.zip      Magento
 *   files/acme/tool/2.4.0/acme-tool.2.4.0.zip     Gitea, Artifactory, Nexus, Cloudsmith
 */
function namesRelease(path: string, [vendor, base]: [string, string], version: string, reference: string | undefined): boolean {
  // Archive names have a dash for each other sign.
  const word = (s: string): string => escape(s).replace(/\\\.|[-_]/g, "[-_.]");
  const at = new RegExp(`(?:^|/)${word(vendor)}[-_./]${word(base)}(?![a-z0-9])`).exec(path);
  if (at === null || inArchive(path.slice(0, at.index).split("/"))) return false;
  const behind = path.slice(at.index + at[0].length).split("/");
  const commit = reference !== undefined && COMMIT.test(reference) ? `|r?${reference.toLowerCase()}` : "";
  const name = `(?:${word(vendor)}[-_.])?${word(base)}`;
  const release = `(?:${version}${commit})(?:-zip|-tar)?(?:-[0-9a-f]{6})?`;
  const names = (part: string, last: boolean, first: boolean): RegExp => new RegExp(`^${first ? "[-_.~]" : `(?:${name}[-_.])?`}${part}${last ? `(?:${ARCHIVE})?` : ""}$`);
  let found = false;
  return (
    behind.every((s, i) => {
      const last = i === behind.length - 1;
      if (names(release, last, i === 0).test(s)) return (found = true);
      return i === 0 ? s === "" : new RegExp(`^(?:[a-z_-]+|${name})${last ? `(?:${ARCHIVE})?` : ""}$`).test(s);
    }) && found
  );
}

/**
 * Packagist lists packages whose archive a git host builds. Such an address
 * names a repository and a commit, not the package: it belongs when both are
 * the ones the entry gives as its source, or when the repository has the name
 * of the package. Other registries name the package, and the version or the
 * commit; see namesRelease. No query counts, because a server can ignore it,
 * except where a form below is known to need it.
 */
export function composerDownload(e: ComposerEntry): boolean {
  const [vendor, base] = e.name.toLowerCase().split("/");
  if (!vendor || !base || e.url.length > MAX_ADDRESS || [e.name, e.version, e.reference ?? ""].some((x) => x.length > MAX_FILE_NAME)) return false;
  // composer fills these in itself when it downloads.
  const url = e.url.replace(/%(package|prettyVersion|version|reference|type)%/g, (_, k: string) => (k === "package" ? e.name : k === "reference" ? (e.reference ?? "") : k === "type" ? "zip" : e.version));
  // asset-packagist.org: "scope--name" is @scope/name at npm.
  // People list packages of npm by hand as well: @acme/tool as acme/tool, and tool as tool/tool.
  const atNpm = vendor === "npm-asset" ? (base.includes("--") ? `@${base.replace("--", "/")}` : base) : vendor === base ? base : `@${vendor}/${base}`;
  if ((vendor === "npm-asset" || PUBLIC_REGISTRY.test(url)) && npmDownload(url, { name: atNpm, version: e.version.replace(/^v/i, "") })) return true;
  const at = readAddress(url);
  if (at === null) return false;
  const reference = e.reference || e.sourceReference;
  const asset = releaseAsset(at);
  const archive = asset ?? repositoryArchive(at);
  if (archive !== null) {
    const bare = (v: string): string => v.replace(/^v/i, "").toLowerCase();
    const known = e.source === undefined ? `${archive.repo.split("/")[0]}/${e.name}` : plainRepository(e.source);
    // Anything but a commit can be the tag of another version.
    const oneCommit = asset === null && COMMIT.test(archive.ref) && archive.ref === reference && (e.sourceReference === undefined || e.sourceReference === reference);
    return known.toLowerCase() === archive.repo.toLowerCase() && (oneCommit || bare(archive.ref) === bare(e.version));
  }
  const version = versionForms(e.version);
  const segments = at.segments.map((x) => x.toLowerCase());
  const path = segments.join("/");
  const isVersion = (s: string): boolean => new RegExp(`^${version}$`).test(s.toLowerCase());
  // The package registry of GitLab. What people put at gitlab.com can have any other path.
  if (/(?:^|\/)api\/v4\/projects\/[^/]+\/packages\/composer\/archives\//.test(path)) return !inArchive(segments.slice(0, -2)) && path.endsWith(`/archives/${vendor}/${base}.zip`) && COMMIT.test(reference ?? "") && only(at.query, "sha") === reference;
  if (GIT_HOSTS.test(at.host)) return false;
  // Vendors whose addresses say less, because everything on the host is theirs.
  if (at.host === "connect.advancedcustomfields.com") return base === "advanced-custom-fields-pro" && isAcfQuery(at.query) && only(at.query, "p") === "pro" && isVersion(only(at.query, "t"));
  if (/^downloads\.(?:wordpress|w)\.org$/.test(at.host)) {
    // translation/core/6.1/en_GB.zip, translation/plugin/NAME/1.0/en_GB.zip
    const [, of, stated, language] = /^translation\/(?:\w+\/)?([\w.-]+)\/([\w.-]+)\/(\w+)\.zip$/.exec(path) ?? [];
    if (language !== undefined) return (base === `${of}-${language}` || (of === "core" && base === language)) && isVersion(stated!);
    const core = WORDPRESS_CORE.exec(e.name.toLowerCase());
    if (core !== null) {
      const kinds = core[1] === undefined ? "(?:-(?:no-content|new-bundled))?" : core[1] === "full" ? "" : `-${core[1]}`;
      return new RegExp(`^release/wordpress-${version}${kinds}\\.(?:zip|tar\\.gz)$`).test(path);
    }
    const kind = wordPressKind(vendor);
    return kind !== undefined && new RegExp(`^${kind}/${escape(base)}\\.${version}\\.zip$`).test(path);
  }
  // "1.9.0" is also "8.x-1.9" at Drupal.
  if (at.host === "ftp.drupal.org") return vendor === "drupal" && new RegExp(`^files/projects/${escape(base)}-(?:\\d+\\.x-)?${version}\\.(?:zip|tar\\.gz)$`).test(path);
  return namesRelease(path, [vendor, base], version, reference);
}

/** Packages that are WordPress itself, and which of its archives they are when the name says it. */
const WORDPRESS_CORE = /^(?=.*wordpress)[\w.-]+\/(?:wordpress)?-?(full|no-content|new-bundled)?$/;

/** What wpackagist.org and wp-packages.org give out below a vendor: a "plugin" or a "theme" of wordpress.org. */
const wordPressKind = (vendor: string): string | undefined => /^(?:wpackagist|wp)-(plugin|theme)$/.exec(vendor)?.[1];

/** Whether a repository has the name of the package, or is where Drupal, WordPress and its plugins and themes are kept. */
export function isOwnRepository(repository: string | null, name: string): boolean {
  const [vendor = "", base] = name.split("/");
  const kind = wordPressKind(vendor);
  if (vendor === "drupal" && repository === `git.drupalcode.org/project/${base}`) return true;
  if (kind !== undefined && repository === `${kind}s.svn.wordpress.org/${base}`) return true;
  if (WORDPRESS_CORE.test(name) && repository === "github.com/wordpress/wordpress") return true;
  return repository !== null && repository.endsWith(`/${name}`);
}

const COMMIT = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/i;

/** Host and path of a repository, as `webAddress` gives them, without the port and what else differs between two ways to write it. */
export function plainRepository(source: string): string {
  return source.replace(/^([^/:]+):\d+(?=\/)/, "$1").replace(/\.git\/?$|\/$/, "");
}

/** The repository whose archive an address downloads, or null when it does not have the form of one. */
export function archivedRepository(url: string): string | null {
  const at = readAddress(url);
  return at === null ? null : (repositoryArchive(at)?.repo ?? null);
}
