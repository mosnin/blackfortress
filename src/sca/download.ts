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

function readAddress(url: string): Address | null {
  if (!/^https?:\/\//i.test(url)) return null;
  try {
    const u = new URL(url);
    const segments = decodeURIComponent(u.pathname).split("/").filter(Boolean);
    return segments.includes("..") ? null : { host: u.hostname.toLowerCase(), segments, query: u.searchParams };
  } catch {
    return null;
  }
}

/** Longer than any file name of a real release. It keeps the comparisons below linear in the size of the lockfile. */
const MAX_FILE_NAME = 512;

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
  const file = readAddress(url)?.segments.at(-1);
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
  if (host === "api.github.com" && s[0] === "repos" && (s[3] === "zipball" || s[3] === "tarball")) return { repo: `github.com/${s[1]}/${s[2]}`, ref: archive(s.slice(4)) };
  if (host === "codeload.github.com" && /^(?:legacy\.)?(?:zip|tar\.gz)$/.test(s[2] ?? "")) return { repo: `github.com/${s[0]}/${s[1]}`, ref: archive(s.slice(3)) };
  // Gitea and Forgejo.
  if (s[0] === "api" && s[1] === "v1" && s[2] === "repos" && s[5] === "archive") return { repo: `${host}/${s[3]}/${s[4]}`, ref: archive(s.slice(6)) };
  const end = s.length - 2;
  if (s[0] === "api" && s[1] === "v4" && s[2] === "projects" && s[end] === "repository" && /^archive(?:\.|$)/.test(s[end + 1]!)) return { repo: `${host}/${s.slice(3, end).join("/")}`, ref: at.query.get("sha") ?? "" };
  if (s[2] === "archive" || s[2] === "get" || (host === "github.com" && (s[2] === "zipball" || s[2] === "tarball"))) return { repo: `${host}/${s[0]}/${s[1]}`, ref: archive(s.slice(3)) };
  return null;
}

/** Hosts where anyone can put any path, so that only the forms above say whose archive it is. */
const GIT_HOSTS = /^(?:[\w-]+\.)*(?:github\.com|githubusercontent\.com|bitbucket\.org|codeberg\.org)$/;

/** True when the words of `word` stand in `text` with nothing of the same kind next to them, at or after `from`. */
function indexOfWord(text: string, word: string, from: number): number {
  for (let i = text.indexOf(word, from); i >= 0; i = text.indexOf(word, i + 1)) {
    if (!/[a-z0-9]/.test(text[i - 1] ?? "") && !/[a-z0-9]/.test(text[i + word.length] ?? "")) return i + word.length;
  }
  return -1;
}

const escape = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Finds a composer version in an address: "2.4.0" is also written 2.4 or 2.4.0.0, and "1.9.0" is "8.x-1.9" at Drupal. */
function versionPattern(version: string): RegExp {
  const [, numbers, rest] = /^v?(\d+(?:\.\d+)*)[-._]?(.*)$/i.exec(version.split("+")[0]!) ?? [, version, ""];
  const core = numbers!.replace(/(?:\.0)+$/, "");
  const end = rest ? `[-._]?${escape(rest.toLowerCase())}(?![a-z0-9]|\\.\\d)` : "(?!\\.?[\\dx]|[-._]?(?:alpha|beta|rc|dev|[ab]\\d))";
  return new RegExp(`(?<!\\d)(?<!\\d\\.)${escape(core)}(?:\\.0)*${end}`);
}

/**
 * Packagist lists packages whose archive a git host builds. Such an address
 * names a repository and a commit, not the package: it belongs when both are
 * the ones the entry gives as its source, or when the repository has the name
 * of the package. Other registries name the package, and the version or the commit.
 */
export function composerDownload(e: ComposerEntry): boolean {
  // composer fills these in itself when it downloads.
  const url = e.url.replace(/%(package|prettyVersion|version|reference)%/g, (_, k: string) => (k === "package" ? e.name : k === "reference" ? (e.reference ?? "") : e.version));
  const at = readAddress(url);
  const [vendor, base] = e.name.toLowerCase().split("/");
  if (at === null || !vendor || !base || url.length > 4 * MAX_FILE_NAME || e.version.length > MAX_FILE_NAME) return false;
  const reference = e.reference || e.sourceReference;
  const archive = repositoryArchive(at);
  if (archive !== null) {
    const bare = (v: string): string => v.replace(/^v/i, "").toLowerCase();
    const repo = archive.repo.toLowerCase();
    const known = e.source === undefined ? `${archive.repo.split("/")[0]}/${e.name}` : e.source.replace(/\.git\/?$|\/$/, "");
    const oneCommit = archive.ref === reference && (e.sourceReference === undefined || e.sourceReference === reference);
    return known.toLowerCase() === repo && archive.ref !== "" && (oneCommit || bare(archive.ref) === bare(e.version));
  }
  // GitLab has a package registry under /api, and what people put there everywhere else.
  if (GIT_HOSTS.test(at.host) || (at.host === "gitlab.com" && at.segments[0] !== "api")) return false;
  const path = `/${[...at.segments, at.query.get("sha") ?? ""].join("/")}`.toLowerCase();
  // These two host the packages of one vendor name, which is not in the address.
  const single = (at.host === "ftp.drupal.org" && vendor === "drupal") || (at.host === "downloads.wordpress.org" && vendor.startsWith("wpackagist-"));
  const from = single ? 0 : indexOfWord(path, vendor, 0);
  const named = from < 0 ? -1 : indexOfWord(path, base, from);
  if (named < 0) return false;
  const after = path.slice(named);
  return versionPattern(e.version).test(after) || (reference !== undefined && reference.length >= 7 && indexOfWord(after, reference.toLowerCase(), 0) >= 0);
}
