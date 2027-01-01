// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Helpers shared by the external tool adapters. Pure functions only.

import type { Ecosystem, Severity } from "../model.js";

/** Converts a tool-reported path into a relative POSIX path under root. */
export function relPath(path: string, root: string): string {
  let p = path.replace(/\\/g, "/");
  const r = root.replace(/\\/g, "/").replace(/\/+$/, "");
  if (r && (p === r || p.startsWith(r + "/"))) p = p.slice(r.length);
  p = p.replace(/^[A-Za-z]:/, "");
  return p
    .split("/")
    .filter((s) => s !== "" && s !== "." && s !== "..")
    .join("/");
}

/** CVSS v3 and v4 qualitative bands. A score of 0 maps to info. */
export function severityFromScore(score: number): Severity {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "info";
}

/** GitHub advisory database severity words. */
export function severityFromWord(word: string | undefined): Severity | undefined {
  switch ((word ?? "").toUpperCase()) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "high";
    case "MODERATE":
    case "MEDIUM":
      return "medium";
    case "LOW":
      return "low";
    default:
      return undefined;
  }
}

const ECOSYSTEMS: Record<string, Ecosystem> = {
  npm: "npm",
  pypi: "PyPI",
  go: "Go",
  "crates.io": "crates.io",
  rubygems: "RubyGems",
  packagist: "Packagist",
  maven: "Maven",
  nuget: "NuGet",
  pub: "Pub",
  hex: "Hex",
};

/** Maps an OSV ecosystem string to the model's ecosystem, or undefined when unsupported. */
export function toEcosystem(s: string | undefined): Ecosystem | undefined {
  if (!s) return undefined;
  return ECOSYSTEMS[s.split(":")[0]!.toLowerCase()];
}

/** Loose version comparison: numeric segments numerically, others lexically; a pre-release sorts before its release. */
export function compareVersions(a: string, b: string): number {
  const norm = (v: string) => v.trim().replace(/^v/i, "");
  const [ma, pa] = splitPre(norm(a));
  const [mb, pb] = splitPre(norm(b));
  const sa = ma.split(/[.]/);
  const sb = mb.split(/[.]/);
  const n = Math.max(sa.length, sb.length);
  for (let i = 0; i < n; i++) {
    const c = compareSegment(sa[i] ?? "0", sb[i] ?? "0");
    if (c !== 0) return c;
  }
  if (pa === pb) return 0;
  if (pa === "") return 1;
  if (pb === "") return -1;
  return compareSegment(pa, pb);
}

function splitPre(v: string): [string, string] {
  const noBuild = v.split("+")[0] ?? "";
  const i = noBuild.indexOf("-");
  return i < 0 ? [noBuild, ""] : [noBuild.slice(0, i), noBuild.slice(i + 1)];
}

function compareSegment(x: string, y: string): number {
  const nx = /^\d+$/.test(x);
  const ny = /^\d+$/.test(y);
  if (nx && ny) return Math.sign(Number(x) - Number(y));
  if (nx) return 1;
  if (ny) return -1;
  return x < y ? -1 : x > y ? 1 : 0;
}

/** Extracts "CWE-<n>" ids from strings such as "CWE-79: Improper Neutralization". */
export function normalizeCwes(values: unknown): string[] {
  const list = Array.isArray(values) ? values : typeof values === "string" ? [values] : [];
  const out = new Set<string>();
  for (const v of list) {
    if (typeof v !== "string") continue;
    const m = /CWE-(\d{1,5})/i.exec(v);
    if (m) out.add(`CWE-${m[1]}`);
  }
  return [...out];
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

export function str(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

export function num(v: unknown): number | undefined {
  if (typeof v === "number" && Number.isFinite(v)) return v;
  if (typeof v === "string" && v.trim() !== "" && Number.isFinite(Number(v))) return Number(v);
  return undefined;
}

export function arr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}
