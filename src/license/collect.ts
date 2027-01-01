// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Collects license metadata for discovered packages from what is on disk:
// npm lockfiles and installed package.json files, Python dist-info METADATA
// in a local virtual environment, and the root Cargo.toml. Never follows a
// symlink out of the scan root and never touches the network.

import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, relative } from "node:path";
import type { PackageRef } from "../model.js";
import { classifierToSpdx, normalizeLicense, npmLicenseField } from "./normalize.js";
import { detectLicenseText } from "./detect.js";

const MAX_LOCK_BYTES = 64 * 1024 * 1024;
const MAX_META_BYTES = 2 * 1024 * 1024;

export type LicenseSource = "declared" | "lockfile" | "installed" | "dist-info" | "cargo-manifest";

export interface CollectResult {
  packages: PackageRef[];
  /** Index-aligned with packages: where each license came from, or undefined when unknown. */
  sources: (LicenseSource | undefined)[];
}

/** Reads a file inside root, refusing paths whose real location escapes root. */
export function readInside(root: string, path: string, maxBytes = MAX_META_BYTES): string | undefined {
  try {
    if (!existsSync(path)) return undefined;
    const realRoot = realpathSync(root);
    const real = realpathSync(path);
    const rel = relative(realRoot, real);
    if (rel.startsWith("..") || isAbsolute(rel)) return undefined;
    const st = statSync(real);
    if (!st.isFile() || st.size > maxBytes) return undefined;
    return readFileSync(real, "utf8");
  } catch {
    return undefined;
  }
}

function readJson(root: string, path: string, max = MAX_META_BYTES): Record<string, unknown> | undefined {
  const text = readInside(root, path, max);
  if (text === undefined) return undefined;
  try {
    const v: unknown = JSON.parse(text);
    return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function key(name: string, version: string): string {
  return `${name}@${version}`;
}

/** name@version -> license from package-lock v2/v3 "packages" entries. */
export function npmLockLicenses(lock: Record<string, unknown>): Map<string, string> {
  const out = new Map<string, string>();
  const pkgs = lock.packages;
  if (!pkgs || typeof pkgs !== "object") return out;
  for (const [path, raw] of Object.entries(pkgs as Record<string, unknown>)) {
    if (!raw || typeof raw !== "object" || path === "") continue;
    const entry = raw as Record<string, unknown>;
    const idx = path.lastIndexOf("node_modules/");
    const name = typeof entry.name === "string" ? entry.name : idx >= 0 ? path.slice(idx + "node_modules/".length) : undefined;
    const version = typeof entry.version === "string" ? entry.version : undefined;
    if (!name || !version) continue;
    const lic = npmLicenseField(entry.license, entry.licenses);
    if (lic) out.set(key(name, version), lic);
  }
  return out;
}

function posixDir(manifest: string): string {
  const d = dirname(manifest);
  return d === "." ? "" : d;
}

function collectNpm(root: string, pkgs: PackageRef[], res: CollectResult, idx: number[]): void {
  const lockCache = new Map<string, Map<string, string>>();
  const lockFor = (dir: string): Map<string, string> => {
    let m = lockCache.get(dir);
    if (m) return m;
    m = new Map();
    for (const f of ["package-lock.json", "npm-shrinkwrap.json", "node_modules/.package-lock.json"]) {
      const lock = readJson(root, join(root, dir, f), MAX_LOCK_BYTES);
      if (lock) for (const [k, v] of npmLockLicenses(lock)) if (!m.has(k)) m.set(k, v);
    }
    lockCache.set(dir, m);
    return m;
  };
  for (const i of idx) {
    const p = pkgs[i]!;
    const dir = posixDir(p.manifest);
    const fromLock = lockFor(dir).get(key(p.name, p.version));
    if (fromLock) {
      setLicense(res, i, fromLock, "lockfile");
      continue;
    }
    const dirs = dir === "" ? [""] : [dir, ""];
    for (const d of dirs) {
      const pj = readJson(root, join(root, d, "node_modules", ...p.name.split("/"), "package.json"));
      if (!pj) continue;
      if (typeof pj.version === "string" && p.version && pj.version !== p.version) continue;
      const lic = npmLicenseField(pj.license, pj.licenses);
      if (lic) {
        setLicense(res, i, lic, "installed");
        break;
      }
    }
  }
}

/** PEP 503 name normalization. */
export function normalizePyName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, "-");
}

/** Parses the RFC 822 style header block of a METADATA file. Repeated headers keep every value. */
export function parseMetadataHeaders(text: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  let last: { k: string; i: number } | undefined;
  for (const line of text.split(/\r?\n/)) {
    if (line === "") break;
    if (/^[ \t]/.test(line) && last) {
      const arr = out.get(last.k)!;
      arr[last.i] += "\n" + line.replace(/^\s{1,8}\|?/, "").trimEnd();
      continue;
    }
    const m = /^([A-Za-z0-9-]+):\s?(.*)$/.exec(line);
    if (!m) continue;
    const k = m[1]!.toLowerCase();
    const arr = out.get(k) ?? [];
    arr.push(m[2]!.trim());
    out.set(k, arr);
    last = { k, i: arr.length - 1 };
  }
  return out;
}

/** License from METADATA headers: License-Expression, then License, then classifiers. */
export function licenseFromMetadata(text: string): string | undefined {
  const h = parseMetadataHeaders(text);
  const expr = h.get("license-expression")?.[0];
  if (expr) {
    const n = normalizeLicense(expr);
    if (n) return n;
  }
  const lic = h.get("license")?.[0];
  if (lic && !/^unknown$/i.test(lic.trim())) {
    const firstLine = lic.trim().split("\n")[0] ?? "";
    const n = lic.includes("\n") ? (detectLicenseText(lic) ?? normalizeLicense(firstLine)) : normalizeLicense(lic);
    if (n) return n;
  }
  const fromClassifiers = [...new Set((h.get("classifier") ?? []).map(classifierToSpdx).filter((x): x is string => !!x))];
  if (fromClassifiers.length > 0) return fromClassifiers.map((x) => (/\s/.test(x) ? `(${x})` : x)).join(" OR ");
  return undefined;
}

function sitePackagesDirs(root: string): string[] {
  const out: string[] = [];
  for (const env of [".venv", "venv"]) {
    const base = join(root, env);
    if (!isRealDir(base)) continue;
    const lib = join(base, "lib");
    if (isRealDir(lib)) {
      for (const d of safeReaddir(lib)) if (/^python\d/.test(d) && isRealDir(join(lib, d, "site-packages"))) out.push(join(lib, d, "site-packages"));
    }
    if (isRealDir(join(base, "Lib", "site-packages"))) out.push(join(base, "Lib", "site-packages"));
  }
  if (isRealDir(join(root, "site-packages"))) out.push(join(root, "site-packages"));
  return out;
}

function isRealDir(p: string): boolean {
  try {
    const st = lstatSync(p);
    return st.isDirectory();
  } catch {
    return false;
  }
}

function safeReaddir(p: string): string[] {
  try {
    return readdirSync(p).sort();
  } catch {
    return [];
  }
}

/** normalized name -> version -> license, from every dist-info in local virtual environments. */
export function pythonInstalledLicenses(root: string): Map<string, Map<string, string | undefined>> {
  const out = new Map<string, Map<string, string | undefined>>();
  for (const sp of sitePackagesDirs(root)) {
    for (const d of safeReaddir(sp)) {
      if (!d.endsWith(".dist-info")) continue;
      const text = readInside(root, join(sp, d, "METADATA"));
      if (text === undefined) continue;
      const h = parseMetadataHeaders(text);
      const name = h.get("name")?.[0];
      const version = h.get("version")?.[0];
      if (!name || !version) continue;
      const n = normalizePyName(name);
      const byVer = out.get(n) ?? new Map<string, string | undefined>();
      byVer.set(version, licenseFromMetadata(text));
      out.set(n, byVer);
    }
  }
  return out;
}

function collectPython(root: string, pkgs: PackageRef[], res: CollectResult, idx: number[]): void {
  const installed = pythonInstalledLicenses(root);
  if (installed.size === 0) return;
  for (const i of idx) {
    const p = pkgs[i]!;
    const lic = installed.get(normalizePyName(p.name))?.get(p.version);
    if (lic) setLicense(res, i, lic, "dist-info");
  }
}

/** Reads [package] name and license from a Cargo.toml, following license.workspace = true. */
export function cargoRootLicense(toml: string): { name?: string; license?: string } {
  const sections = new Map<string, Map<string, string>>();
  let cur = "";
  for (const raw of toml.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "").trim();
    const sec = /^\[([^\]]+)\]$/.exec(line);
    if (sec) {
      cur = sec[1]!.trim();
      continue;
    }
    const kv = /^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/.exec(line);
    if (!kv) continue;
    const m = sections.get(cur) ?? new Map<string, string>();
    m.set(kv[1]!, kv[2]!.trim());
    sections.set(cur, m);
  }
  const str = (v: string | undefined): string | undefined => {
    const m = v === undefined ? null : /^"([^"]*)"$|^'([^']*)'$/.exec(v);
    return m ? (m[1] ?? m[2]) : undefined;
  };
  const pkg = sections.get("package");
  const name = str(pkg?.get("name"));
  let license = str(pkg?.get("license"));
  if (!license && (pkg?.get("license.workspace") === "true" || /workspace\s*=\s*true/.test(pkg?.get("license") ?? ""))) {
    license = str(sections.get("workspace.package")?.get("license"));
  }
  return { ...(name ? { name } : {}), ...(license ? { license } : {}) };
}

function collectCargo(root: string, pkgs: PackageRef[], res: CollectResult, idx: number[]): void {
  const text = readInside(root, join(root, "Cargo.toml"));
  if (!text) return;
  const { name, license } = cargoRootLicense(text);
  const lic = normalizeLicense(license);
  if (!name || !lic) return;
  for (const i of idx) if (pkgs[i]!.name === name) setLicense(res, i, lic, "cargo-manifest");
}

function setLicense(res: CollectResult, i: number, license: string, source: LicenseSource): void {
  const p = res.packages[i]!;
  res.packages[i] = { ...p, license };
  res.sources[i] = source;
}

/** Returns copies of the packages with `license` filled where it could be found. */
export function collectLicenses(root: string, packages: PackageRef[]): CollectResult {
  const res: CollectResult = { packages: packages.map((p) => ({ ...p })), sources: packages.map(() => undefined) };
  const pending: Record<string, number[]> = {};
  packages.forEach((p, i) => {
    const declared = normalizeLicense(p.license);
    if (declared) {
      setLicense(res, i, declared, "declared");
      return;
    }
    if (p.license !== undefined) {
      const { license: _drop, ...rest } = res.packages[i]!;
      res.packages[i] = rest;
    }
    (pending[p.ecosystem] ??= []).push(i);
  });
  if (pending["npm"]) collectNpm(root, packages, res, pending["npm"]);
  if (pending["PyPI"]) collectPython(root, packages, res, pending["PyPI"]);
  if (pending["crates.io"]) collectCargo(root, packages, res, pending["crates.io"]);
  return res;
}

/** Finds and identifies the scanned project's own license. */
export function detectProjectLicense(root: string): { license?: string; source?: string } {
  for (const f of safeReaddir(root)) {
    if (!/^(licen[cs]e|copying)([.-][\w.-]+)?$/i.test(f)) continue;
    const text = readInside(root, join(root, f));
    if (text === undefined) continue;
    const id = detectLicenseText(text);
    if (id) return { license: id, source: f };
  }
  const pj = readJson(root, join(root, "package.json"));
  const fromPj = pj ? npmLicenseField(pj.license, pj.licenses) : undefined;
  if (fromPj) return { license: fromPj, source: "package.json" };
  const cargo = readInside(root, join(root, "Cargo.toml"));
  const fromCargo = cargo ? normalizeLicense(cargoRootLicense(cargo).license) : undefined;
  if (fromCargo) return { license: fromCargo, source: "Cargo.toml" };
  const py = readInside(root, join(root, "pyproject.toml"));
  if (py) {
    const m = /^\s*license\s*=\s*(?:"([^"]+)"|\{\s*text\s*=\s*"([^"]+)"\s*\})/m.exec(py);
    const n = normalizeLicense(m?.[1] ?? m?.[2]);
    if (n) return { license: n, source: "pyproject.toml" };
  }
  return {};
}
