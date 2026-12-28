// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Which locked npm packages are there for development only. Read from the
// dependency graph in npm lockfiles (version 2 and 3) and pnpm lockfiles
// (version 9). This says how a package got into the lockfile, not whether its
// code runs: a bundler is a dev dependency and still shapes what ships. So it
// only ever breaks ties in the order of findings.
//
// "dev" is a claim that no runtime path exists, which only a complete graph
// can support. A lockfile with a hole in it gives "unknown" instead.

import { compileGlob } from "../glob.js";
import { affectedVersions, type Exposure, type Finding, type SourceFile } from "../model.js";
import { lockfileKind, nestedTooDeep, parseLockfile, parsePnpmKey, yamlDocuments } from "./lockfiles.js";
import { isMap, parseYaml, str, type YamlValue } from "./yaml.js";

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => v !== null && typeof v === "object" && !Array.isArray(v);
const own = (o: Obj, k: string): unknown => (Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);

/** Lockfile entries as nodes. Installed packages have an id, "name@version"; manifests do not. */
interface Graph {
  ids: Map<string, string>;
  /** Shown in paths. */
  names: Map<string, string>;
  next: Map<string, string[]>;
  runtime: string[];
  dev: string[];
  /** Something needed is not in the lockfile, so a path may be missing. */
  holes: boolean;
  /** Packages that must not be called "dev": known from elsewhere in the file, or not marked so by the package manager. */
  notDev: Set<string>;
}

const newGraph = (): Graph => ({ ids: new Map(), names: new Map(), next: new Map(), runtime: [], dev: [], holes: false, notDev: new Set() });

/** The dependency names in some sections, and whether each may be missing. */
function needs(e: Obj, sections: readonly string[]): Map<string, boolean> {
  const out = new Map<string, boolean>();
  for (const s of sections) {
    const d = e[s];
    if (!isObj(d)) continue;
    const mayMiss = s === "optionalDependencies" || s === "peerDependencies";
    for (const name of Object.keys(d)) out.set(name, out.get(name) === true || mayMiss);
  }
  return out;
}

const RUNTIME = ["dependencies", "optionalDependencies", "peerDependencies"] as const;

function npmGraph(text: string): Graph | null {
  const j = JSON.parse(text.replace(/^\uFEFF/, "")) as unknown;
  if (!isObj(j)) return null;
  const pkgs = j["packages"];
  const version = Number(j["lockfileVersion"]);
  if (!isObj(pkgs) || !isObj(own(pkgs, "")) || (version !== 2 && version !== 3) || Object.keys(pkgs).some(nestedTooDeep)) return null;
  const g = newGraph();
  /** Node resolution inside the lockfile; a link leads to the directory it stands for. */
  const resolve = (from: string, name: string): string | undefined => {
    for (let dir = from; ; dir = dir.slice(0, Math.max(0, dir.lastIndexOf("/")))) {
      const key = `${dir === "" ? "" : dir + "/"}node_modules/${name}`;
      const e = own(pkgs, key);
      if (isObj(e)) {
        if (e["link"] !== true) return key;
        const to = e["resolved"];
        return typeof to === "string" && isObj(own(pkgs, to)) ? to : undefined;
      }
      if (dir === "") return undefined;
    }
  };
  const follow = (from: string, e: Obj, sections: readonly string[]): string[] => {
    const out: string[] = [];
    for (const [name, mayMiss] of needs(e, sections)) {
      const key = resolve(from, name);
      if (key !== undefined) out.push(key);
      // npm leaves out what an optional package needs when it does not install it.
      else if (!mayMiss && e["optional"] !== true) g.holes = true;
    }
    return out;
  };
  const manifests: string[] = [];
  for (const [key, e] of Object.entries(pkgs)) {
    if (!isObj(e) || e["link"] === true) continue;
    const nm = key.lastIndexOf("node_modules/");
    g.next.set(key, follow(key, e, RUNTIME));
    if (nm < 0) {
      manifests.push(key);
      g.dev.push(...follow(key, e, ["devDependencies"]));
      continue;
    }
    const name = typeof e["name"] === "string" ? e["name"] : key.slice(nm + 13);
    g.names.set(key, name);
    const id = `${name}@${String(e["version"])}`;
    g.ids.set(key, id);
    // npm marks what only devDependencies need. It knows its workspaces better than the globs below do.
    if (e["dev"] !== true) g.notDev.add(id);
  }
  // npm treats every workspace member as part of the project. A directory that is
  // only linked counts for what links it.
  const root = pkgs[""] as Obj;
  const ws = root["workspaces"];
  const globs = (Array.isArray(ws) ? ws : isObj(ws) && Array.isArray(ws["packages"]) ? ws["packages"] : []).filter((x): x is string => typeof x === "string");
  const matchers = globs.map((x) => compileGlob(x.replace(/^\.\//, "").replace(/\/+$/, "")));
  g.runtime.push("", ...manifests.filter((m) => m !== "" && matchers.some((x) => x.test(m))));
  const seen = new Set([...walk(g, g.runtime).keys(), ...walk(g, g.dev).keys()]);
  g.runtime.push(...manifests.filter((m) => !seen.has(m)));
  return g;
}

function pnpmGraph(text: string): Graph | null {
  const docs = yamlDocuments(text).map((d) => parseYaml(d));
  const y = docs.at(-1);
  if (!isMap(y) || Math.floor(parseFloat(str(y["lockfileVersion"]) ?? "")) !== 9) return null;
  const snapshots = y["snapshots"];
  const importers = y["importers"];
  if (!isMap(snapshots) || !isMap(importers)) return null;
  const g = newGraph();
  const idOf = (key: string): string | undefined => {
    const k = parsePnpmKey(key, 9);
    return k ? `${k.name}@${k.version}` : undefined;
  };
  // pnpm itself and config dependencies: installed, but not part of the project's graph.
  for (const d of docs.slice(0, -1)) if (isMap(d) && isMap(d["packages"])) for (const key of Object.keys(d["packages"])) g.notDev.add(idOf(key) ?? key);
  const follow = (block: YamlValue | undefined, sections: readonly string[]): string[] => {
    const out: string[] = [];
    if (!isMap(block)) return out;
    for (const s of sections) {
      const d = block[s];
      if (!isMap(d)) continue;
      for (const [alias, v] of Object.entries(d)) {
        const ref = isMap(v) ? str(v["version"]) : str(v);
        // A linked workspace member is an importer of its own.
        if (ref?.startsWith("link:")) continue;
        const key = ref === undefined ? undefined : [`${alias}@${ref}`, ref].find((k) => own(snapshots, k) !== undefined);
        if (key !== undefined) out.push(key);
        else if (s === "dependencies" || s === "devDependencies") g.holes = true;
      }
    }
    return out;
  };
  for (const [key, e] of Object.entries(snapshots)) {
    const id = idOf(key);
    if (id !== undefined) g.ids.set(key, id);
    g.names.set(key, id === undefined ? key : id.slice(0, id.lastIndexOf("@")));
    g.next.set(key, follow(e, ["dependencies", "optionalDependencies"]));
  }
  for (const block of [y, ...Object.values(importers)]) {
    g.runtime.push(...follow(block, ["dependencies", "optionalDependencies", "configDependencies", "packageManagerDependencies"]));
    g.dev.push(...follow(block, ["devDependencies"]));
  }
  return g;
}

/** Everything reached from `starts`, each with the node it was first reached from: the shortest path back. */
function walk(g: Graph, starts: readonly string[]): Map<string, string | null> {
  const from = new Map<string, string | null>(starts.map((s) => [s, null]));
  for (const key of from.keys()) for (const n of g.next.get(key) ?? []) if (!from.has(n)) from.set(n, key);
  return from;
}

/** The package names from a direct dependency to `key`. */
function pathTo(g: Graph, from: ReadonlyMap<string, string | null>, key: string): string[] {
  const out: string[] = [];
  for (let k: string | null | undefined = key; k !== null && k !== undefined; k = from.get(k)) {
    const name = g.names.get(k);
    if (name !== undefined) out.unshift(name);
  }
  return out;
}

/** How each "name@version" got into the lockfile. Null for formats this cannot read. `complete` false: the parser found gaps. */
export function lockfileExposure(kind: "npm" | "pnpm", text: string, complete = true): Map<string, Exposure> | null {
  const g = kind === "npm" ? npmGraph(text) : pnpmGraph(text);
  if (!g) return null;
  const runtime = walk(g, g.runtime);
  const dev = walk(g, g.dev);
  const out = new Map<string, Exposure>();
  const rank = { runtime: 2, unknown: 1, dev: 0 };
  for (const [key, id] of g.ids) {
    const e: Exposure = { scope: "unknown", basis: "lockfile" };
    if (runtime.has(key)) Object.assign(e, { scope: "runtime", path: pathTo(g, runtime, key) });
    else if (dev.has(key) && complete && !g.holes && !g.notDev.has(id)) Object.assign(e, { scope: "dev", path: pathTo(g, dev, key) });
    const had = out.get(id);
    if (!had || rank[e.scope] > rank[had.scope]) out.set(id, e);
  }
  return out;
}

/** Sets `exposure` on the dependency findings of npm and pnpm lockfiles whose graph can be read. */
export function markExposure(findings: readonly Finding[], files: readonly SourceFile[]): Finding[] {
  const byPath = new Map(files.map((f) => [f.path, f]));
  const known = new Map<string, Map<string, Exposure> | null>();
  const read = (manifest: string): Map<string, Exposure> | null => {
    const kind = lockfileKind(manifest);
    const file = byPath.get(manifest);
    if (!file || (kind !== "npm" && kind !== "pnpm")) return null;
    try {
      const text = file.read();
      const dir = manifest.slice(0, manifest.lastIndexOf("/") + 1);
      return lockfileExposure(kind, text, parseLockfile(manifest, text, (name) => byPath.get(dir + name)?.read()).gaps.length === 0);
    } catch {
      return null;
    }
  };
  return findings.map((f) => {
    const p = f.package;
    if (f.kind !== "dependency" || !p || p.ecosystem !== "npm") return f;
    if (!known.has(p.manifest)) known.set(p.manifest, read(p.manifest));
    const scopes = known.get(p.manifest);
    if (!scopes) return f;
    const each = affectedVersions(p).map((v): Exposure => scopes.get(`${p.name}@${v.version}`) ?? { scope: "unknown", basis: "lockfile" });
    // One runtime copy makes it a runtime finding, one unknown copy an unknown one.
    const exposure = each.find((e) => e.scope === "runtime") ?? each.find((e) => e.scope === "unknown") ?? each[0]!;
    return { ...f, exposure };
  });
}
