// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Finds manifests that declare dependencies no lockfile pins. Which versions
// such a project installs is unknown, so nothing was checked for it, and a
// scan must not read like it was. Files are read as text and never executed;
// where a manifest is a program (Gemfile, build.gradle) only plain
// declarations are recognized.

import type { PackageRef, SourceFile, UnreadFile, WithheldFile } from "../model.js";
import { compileGlob } from "../glob.js";
import { isManifestName } from "../manifestnames.js";
import { isExamplePath, isTestPath } from "../rules/paths.js";
import { isRequirementsPath, normalizePyPIName } from "./lockfiles.js";
import { isTable, parseToml, type TomlTable, type TomlValue } from "./toml.js";
import { isMap, parseYaml } from "./yaml.js";

/** Lockfiles per ecosystem, including the ones no parser reads: those are reported on their own. */
const LOCKS = {
  js: ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "deno.lock"],
  python: ["poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock", "pylock.toml"],
  cargo: ["Cargo.lock"],
  ruby: ["Gemfile.lock", "gems.locked"],
  php: ["composer.lock"],
  gradle: ["gradle.lockfile"],
  dotnet: ["packages.lock.json"],
  maven: [] as string[],
} as const;
type Family = keyof typeof LOCKS;

interface Declared {
  family: Family;
  names: string[];
  /** What the manifest calls its own package, for workspace membership. */
  self?: string;
  /** The runtime dependencies are declared in another file, which the manifest says (pyproject.toml, `dynamic`). */
  elsewhere?: boolean;
}

export interface ManifestInput {
  files: readonly SourceFile[];
  /** Manifests that are not scanned. What they declare counts all the same. */
  withheld?: readonly WithheldFile[];
  /** Lockfiles that exist but were not handed out. They are reported on their own, so they cover the manifests beside them and their workspace here. */
  unread: ReadonlySet<string>;
  /** Names pinned by requirements files, by the directory of the file. */
  pinned: ReadonlyMap<string, ReadonlySet<string>>;
}

export interface ManifestGaps {
  gaps: UnreadFile[];
  /** The same, in directories that hold tests, examples, templates and the like. Reported, but they do not hold a scan. */
  aside: UnreadFile[];
}

const ASIDE_SEGMENTS: ReadonlySet<string> = new Set(["template", "templates", "fuzz", "bench", "benches", "benchmark", "benchmarks", "playground", "playgrounds"]);

/** True for places whose projects are samples or test input rather than something this repository ships. */
export function isAsidePath(path: string): boolean {
  return isTestPath(path) || isExamplePath(path) || path.toLowerCase().split("/").slice(0, -1).some((s) => ASIDE_SEGMENTS.has(s) || s.startsWith("template-"));
}

const baseOf = (p: string): string => p.slice(p.lastIndexOf("/") + 1);
/** "a/b/" for "a/b/c", "" at the root. */
const dirOf = (p: string): string => p.slice(0, p.lastIndexOf("/") + 1);

/** "a/b/", "a/", "" for "a/b/". */
function upwards(dir: string): string[] {
  const out = [dir];
  while (dir !== "") {
    dir = dirOf(dir.slice(0, -1));
    out.push(dir);
  }
  return out;
}

/** Names pinned by requirements files, by the directory of the file. */
export function pinnedByRequirements(packages: readonly PackageRef[]): Map<string, Set<string>> {
  const pinned = new Map<string, Set<string>>();
  for (const p of packages) {
    if (p.ecosystem !== "PyPI" || !/\.txt$/i.test(p.manifest)) continue;
    const dir = dirOf(p.manifest);
    pinned.set(dir, (pinned.get(dir) ?? new Set()).add(p.name));
  }
  return pinned;
}

/** True when `manifest` declares packages of the kind `lockfile` pins. */
export function sameFamily(lockfile: string, manifest: string): boolean {
  const family = isRequirementsPath(lockfile) ? "python" : (Object.keys(LOCKS) as Family[]).find((k) => (LOCKS[k] as readonly string[]).includes(baseOf(lockfile)));
  return family !== undefined && familyOfManifest(baseOf(manifest)) === family;
}

export function findUnlockedManifests(input: ManifestInput): ManifestGaps {
  const withheld = input.withheld ?? [];
  const byPath = new Map([...withheld.map((w) => w.file), ...input.files].map((f) => [f.path, f]));
  const why = new Map(withheld.map((w) => [w.file.path, w.reason]));
  const readAt = (path: string): string | undefined => read(byPath.get(path));
  const members = new Map<string, (dir: string, self: string | undefined) => boolean>();
  const out: ManifestGaps = { gaps: [], aside: [] };
  for (const f of byPath.values()) {
    // A manifest inside vendor/ or build/ is a copy of somebody else's.
    if (f.inSkipDir || !isManifestName(baseOf(f.path))) continue;
    const text = read(f);
    if (text === undefined) continue;
    const declared = declaredIn(baseOf(f.path), text);
    if (!declared || declared.names.length === 0) continue;
    const dir = dirOf(f.path);
    const pins = declared.family === "python" ? input.pinned.get(dir) : undefined;
    // With `elsewhere` the names are extras only, and the pins are the runtime dependencies.
    if (pins && (declared.elsewhere || declared.names.every((n) => pins.has(n)))) continue;

    let above: string | undefined;
    let covered = false;
    for (const d of upwards(dir)) {
      for (const name of LOCKS[declared.family]) {
        const lock = d + name;
        const file = byPath.get(lock);
        if (!file && !input.unread.has(lock)) continue;
        if (d === dir) covered = true;
        else {
          let lists = members.get(lock);
          // What an unread lockfile covers is known only from how the project describes its workspace.
          if (!lists) members.set(lock, (lists = file ? workspaceOf(name, read(file) ?? "", readAt(d + "package.json")) : describedWorkspace(declared.family, (n) => readAt(d + n))));
          covered = lists(dir.slice(d.length, -1), declared.self);
          above ??= lock;
        }
        if (covered) break;
      }
      if (covered) break;
    }
    if (covered) continue;
    const n = declared.names.length;
    const reason = why.get(f.path);
    const what = `${reason === undefined ? "" : `${reason}, `}declares ${n} ${n === 1 ? "dependency" : "dependencies"}`;
    (isAsidePath(f.path) ? out.aside : out.gaps).push({ path: f.path, reason: above ? `${what}, and ${above} does not cover it` : `${what}, and there is no lockfile this tool reads` });
  }
  return out;
}

function read(f: SourceFile | undefined): string | undefined {
  try {
    return f?.read();
  } catch {
    return undefined;
  }
}

/** Tells whether a lockfile lists the project in a directory below it (relative, "packages/a"). */
function workspaceOf(lockName: string, text: string, rootPackageJson: string | undefined): (dir: string, self: string | undefined) => boolean {
  const dirs = new Set<string>();
  switch (lockName) {
    case "package-lock.json":
    case "npm-shrinkwrap.json":
      for (const k of keysOf(json(text)?.["packages"])) dirs.add(k);
      break;
    case "bun.lock":
      // The workspaces come first in the file, one key per line.
      for (const m of text.split(/^ {2}"packages"/m)[0]!.matchAll(/^ {4}"([^"\n]+)": \{/gm)) dirs.add(m[1]!);
      break;
    case "pnpm-lock.yaml":
      for (const block of text.split(/^importers:[ \t]*\r?$/m).slice(1)) {
        for (const m of block.split(/^\S/m)[0]!.matchAll(/^ {2}(\S[^\r\n]*?):(?: \{\})?[ \t]*\r?$/gm)) dirs.add(m[1]!.replace(/^(['"])(.*)\1$/, "$2"));
      }
      break;
    case "yarn.lock":
      if (/^__metadata:/m.test(text)) {
        for (const m of text.matchAll(/^ {2}resolution: "[^"\n]*@workspace:([^"\n]+)"/gm)) dirs.add(m[1]!);
        break;
      }
      return workspaceGlobs(rootPackageJson);
    case "uv.lock":
      for (const m of text.matchAll(/^source = \{ (?:editable|virtual|directory) = "([^"\n]+)" \}/gm)) dirs.add(m[1]!);
      break;
    case "Cargo.lock": {
      const crates = new Set([...text.matchAll(/^name = "([^"\n]+)"/gm)].map((m) => m[1]!));
      return (_dir, self) => self !== undefined && crates.has(self);
    }
    default:
      return () => false;
  }
  return (dir) => dirs.has(dir);
}

/** yarn 1 lockfiles do not name workspace members; package.json does, with globs. */
function workspaceGlobs(packageJson: string | undefined): (dir: string) => boolean {
  const ws = packageJson === undefined ? undefined : json(packageJson)?.["workspaces"];
  return matchesAny(Array.isArray(ws) ? ws : isObj(ws) && Array.isArray(ws["packages"]) ? ws["packages"] : []);
}

/** The members of the workspace a project's own files describe, for lockfiles that cannot be read. */
function describedWorkspace(family: Family, beside: (name: string) => string | undefined): (dir: string) => boolean {
  const table = (t: TomlValue | undefined, ...keys: string[]): TomlValue | undefined => keys.reduce<TomlValue | undefined>((v, k) => (isTable(v) ? v[k] : undefined), t);
  const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
  if (family === "cargo") return matchesAny(list(table(toml(beside("Cargo.toml") ?? "") ?? undefined, "workspace", "members")));
  if (family === "python") return matchesAny(list(table(toml(beside("pyproject.toml") ?? "") ?? undefined, "tool", "uv", "workspace", "members")));
  if (family !== "js") return () => false;
  const packageJson = workspaceGlobs(beside("package.json"));
  let pnpm: (dir: string) => boolean = () => false;
  try {
    const y = parseYaml(beside("pnpm-workspace.yaml") ?? "");
    pnpm = matchesAny(list(isMap(y) ? y["packages"] : undefined));
  } catch {
    // Members that cannot be read are not covered.
  }
  return (dir) => packageJson(dir) || pnpm(dir);
}

function matchesAny(globs: readonly unknown[]): (dir: string) => boolean {
  const rules = globs
    .filter((g): g is string => typeof g === "string")
    .map((g) => ({ negate: g.startsWith("!"), glob: compileGlob(g.replace(/^!/, "").replace(/^\.\//, "").replace(/\/+$/, "")) }));
  return (dir) => rules.some((r) => !r.negate && r.glob.test(dir)) && !rules.some((r) => r.negate && r.glob.test(dir));
}

// ---------- what a manifest declares ----------

const MANIFEST_FAMILY: Readonly<Record<string, Family>> = {
  "package.json": "js", "pyproject.toml": "python", Pipfile: "python", "Cargo.toml": "cargo", Gemfile: "ruby", "gems.rb": "ruby", "composer.json": "php", "pom.xml": "maven", "build.gradle": "gradle", "build.gradle.kts": "gradle",
};

/** Everything else isManifestName knows is a .NET project file. */
const familyOfManifest = (name: string): Family => MANIFEST_FAMILY[name] ?? "dotnet";

/** Tables of a Pipfile that hold settings. Every other one is a category of packages. */
const PIPFILE_SETTINGS: ReadonlySet<string> = new Set(["source", "requires", "scripts", "pipenv", "pipfile"]);

const GRADLE_CONFIGURATION = "(?:\\w*(?:[iI]mplementation|[aA]pi|[cC]ompileOnly|[rR]untimeOnly|[aA]nnotationProcessor|Compile)|compile|runtime|provided|kapt|ksp|classpath)";
/** A configuration name followed by coordinates, a version catalog entry or the map notation. */
const GRADLE_DEPENDENCY = new RegExp(`(?:^|[\\s{;("'])${GRADLE_CONFIGURATION}["']?\\)?[\\s,(]+(?:(?:enforcedPlatform|platform|testFixtures)\\s*\\(\\s*)?(?:["'][^"'\\n:]+:[^"'\\n]+["']|libs\\.|group\\s*[:=]|kotlin\\s*\\()`, "g");
/** Statements in a dependencies block that name no package from a registry. */
const GRADLE_LOCAL = /^(?:[\s{}()]*$|(?:exclude|transitive|because|constraints|if|else)\b)|\b(?:project|files|fileTree|gradleApi|localGroovy|gradleTestKit)\s*[('"]|\bprojects\./;

/** A build script with its comments removed. Strings are kept whole, because globs in them look like comments. */
const withoutComments = (text: string): string => text.replace(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\n]*/g, (m) => (m.startsWith("/") ? " " : m));

function gradleDependencies(script: string): string[] {
  const text = withoutComments(script);
  const known = [...text.matchAll(GRADLE_DEPENDENCY)].map(() => "dependency");
  if (known.length > 0) return known;
  // A block with something in it that was not recognized still declares something.
  const out: string[] = [];
  let end = 0;
  for (const m of text.matchAll(/\bdependencies\s*\{/g)) {
    if (m.index < end) continue;
    const start = m.index + m[0].length;
    end = start;
    for (let depth = 1; end < text.length && depth > 0; end++) depth += text[end] === "{" ? 1 : text[end] === "}" ? -1 : 0;
    out.push(...text.slice(start, end - 1).split(/[\n;]/).filter((l) => !GRADLE_LOCAL.test(l.trim())));
  }
  return out;
}

const withoutXmlComments = (text: string): string => text.replace(/<!--[\s\S]*?(?:-->|$)/g, "");

function declaredIn(name: string, text: string): Declared | null {
  switch (name) {
    case "package.json":
      return fromPackageJson(text);
    case "composer.json": {
      const j = json(text);
      // Platform requirements such as php and ext-json are not packages.
      return j ? { family: "php", names: [...keysOf(j["require"]), ...keysOf(j["require-dev"])].filter((n) => n.includes("/")) } : null;
    }
    case "pyproject.toml":
      return fromPyproject(text);
    case "Pipfile": {
      const t = toml(text);
      return t ? { family: "python", names: Object.keys(t).filter((k) => !PIPFILE_SETTINGS.has(k)).flatMap((k) => tableKeys(t[k], ["path", "git", "file"])).map(normalizePyPIName) } : null;
    }
    case "Cargo.toml":
      return fromCargo(text);
    case "Gemfile":
    case "gems.rb":
      return { family: "ruby", names: [...text.matchAll(/^(?:[^#\n]*[\s;{(])?gem[ \t(]+(?:["']([^"'\n]+)["']|[a-z_]\w*)/gm)].map((m) => m[1] ?? "a computed name") };
    case "pom.xml":
      return { family: "maven", names: [...withoutXmlComments(text).matchAll(/<(?:[\w.-]+:)?dependency[\s>]/g)].map(() => "dependency") };
    case "build.gradle":
    case "build.gradle.kts":
      return { family: "gradle", names: gradleDependencies(text) };
    case "packages.config":
      return { family: "dotnet", names: [...withoutXmlComments(text).matchAll(/<package\s[^<>]*?\bid\s*=\s*(?:"([^"<>]+)"|'([^'<>]+)')/gi)].map((m) => (m[1] ?? m[2])!) };
    default:
      return { family: "dotnet", names: [...withoutXmlComments(text).matchAll(/<(?:Global)?Package(?:Reference|Version|Download)\s[^<>]*?\b(?:Include|Update)\s*=\s*(?:"([^"<>]+)"|'([^'<>]+)')/g)].map((m) => (m[1] ?? m[2])!) };
  }
}

function fromPackageJson(text: string): Declared | null {
  const j = json(text);
  if (!j) return null;
  const names: string[] = [];
  for (const k of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const d = j[k];
    if (isObj(d)) for (const [n, r] of Object.entries(d)) if (typeof r === "string" && !/^(?:file:|link:|portal:|workspace:)/.test(r)) names.push(n);
  }
  return { family: "js", names };
}

function fromPyproject(text: string): Declared | null {
  const t = toml(text);
  if (!t) return null;
  const main: string[] = [];
  const extra: string[] = [];
  const reqs = (v: TomlValue | undefined, into: string[]): void => {
    if (!Array.isArray(v)) return;
    for (const r of v) {
      const m = typeof r === "string" && !/\s@\s/.test(r) ? /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(r) : null;
      if (m) into.push(normalizePyPIName(m[1]!));
    }
  };
  const poetryKeys = (v: TomlValue | undefined): string[] => tableKeys(v, ["path", "git", "url"]).filter((k) => k.toLowerCase() !== "python").map(normalizePyPIName);
  const project = t["project"];
  let elsewhere = false;
  if (isTable(project)) {
    elsewhere = Array.isArray(project["dynamic"]) && project["dynamic"].includes("dependencies");
    reqs(project["dependencies"], main);
    const opt = project["optional-dependencies"];
    if (isTable(opt)) for (const v of Object.values(opt)) reqs(v, extra);
  }
  const groups = t["dependency-groups"];
  if (isTable(groups)) for (const v of Object.values(groups)) reqs(v, extra);
  const tool = t["tool"];
  const poetry = isTable(tool) ? tool["poetry"] : undefined;
  if (isTable(poetry)) {
    main.push(...poetryKeys(poetry["dependencies"]));
    extra.push(...poetryKeys(poetry["dev-dependencies"]));
    const pg = poetry["group"];
    if (isTable(pg)) for (const g of Object.values(pg)) if (isTable(g)) extra.push(...poetryKeys(g["dependencies"]));
  }
  // Optional and development groups count only when there is nothing else, because
  // a pinned requirements file beside pyproject.toml usually leaves them out.
  if (main.length > 0) return { family: "python", names: main };
  return elsewhere ? { family: "python", names: extra, elsewhere } : { family: "python", names: extra };
}

function fromCargo(text: string): Declared | null {
  const t = toml(text);
  if (!t) return null;
  const names: string[] = [];
  const tables = (x: TomlTable): void => {
    for (const k of ["dependencies", "dev-dependencies", "build-dependencies"]) names.push(...tableKeys(x[k], ["path"]));
  };
  tables(t);
  const targets = t["target"];
  if (isTable(targets)) for (const v of Object.values(targets)) if (isTable(v)) tables(v);
  const ws = t["workspace"];
  if (isTable(ws)) tables(ws);
  const pkg = t["package"];
  const self = isTable(pkg) && typeof pkg["name"] === "string" ? pkg["name"] : undefined;
  return self === undefined ? { family: "cargo", names } : { family: "cargo", names, self };
}

/** Keys of a dependency table, leaving out entries that carry one of `local`: they come from no registry. */
function tableKeys(v: TomlValue | undefined, local: readonly string[]): string[] {
  if (!isTable(v)) return [];
  return Object.entries(v)
    .filter(([, spec]) => !(isTable(spec) && local.some((k) => spec[k] !== undefined)))
    .map(([k]) => k);
}

function toml(text: string): TomlTable | null {
  try {
    return parseToml(text);
  } catch {
    return null;
  }
}

function json(text: string): Record<string, unknown> | null {
  try {
    const j: unknown = JSON.parse(text.replace(/^\uFEFF/, ""));
    return isObj(j) ? j : null;
  } catch {
    return null;
  }
}

function isObj(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function keysOf(v: unknown): string[] {
  return isObj(v) ? Object.keys(v) : [];
}

/** How many dependencies the manifest beside a lockfile declares, to tell an empty lockfile from an emptied one. */
export function declaredBeside(lockfile: string, readFile: (path: string) => string | undefined): { manifest: string; count: number } | null {
  const family = (Object.keys(LOCKS) as Family[]).find((k) => (LOCKS[k] as readonly string[]).includes(baseOf(lockfile)));
  const manifests: Partial<Record<Family, string[]>> = { js: ["package.json"], python: ["pyproject.toml", "Pipfile"], cargo: ["Cargo.toml"], ruby: baseOf(lockfile) === "gems.locked" ? ["gems.rb"] : ["Gemfile"], php: ["composer.json"] };
  for (const name of (family && manifests[family]) ?? []) {
    const path = dirOf(lockfile) + name;
    const text = readFile(path);
    const count = text === undefined ? 0 : (declaredIn(name, text)?.names.length ?? 0);
    if (count > 0) return { manifest: path, count };
  }
  return null;
}
