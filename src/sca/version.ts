// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Version ordering per ecosystem: SemVer 2.0 (npm, crates.io, Go, Pub, Hex),
// PEP 440 (PyPI), RubyGems, Composer (Packagist), and a dotted fallback with
// Maven-style qualifiers (Maven, NuGet and anything else).

import type { Ecosystem } from "../model.js";

export type VersionScheme = "semver" | "pep440" | "rubygems" | "composer" | "generic";

export function schemeFor(ecosystem: Ecosystem | string): VersionScheme {
  switch (ecosystem) {
    case "npm":
    case "crates.io":
    case "Go":
    case "Pub":
    case "Hex":
      return "semver";
    case "PyPI":
      return "pep440";
    case "RubyGems":
      return "rubygems";
    case "Packagist":
      return "composer";
    default:
      return "generic";
  }
}

/** Negative when a < b, zero when equal, positive when a > b. */
export function compareVersions(ecosystem: Ecosystem | string, a: string, b: string): number {
  switch (schemeFor(ecosystem)) {
    case "semver":
      return compareSemver(a, b);
    case "pep440":
      return comparePep440(a, b);
    case "rubygems":
      return compareRubyGems(a, b);
    case "composer":
      return compareComposer(a, b);
    default:
      return compareGeneric(a, b);
  }
}

export function isPrerelease(ecosystem: Ecosystem | string, v: string): boolean {
  switch (schemeFor(ecosystem)) {
    case "semver": {
      const p = parseSemver(v);
      return p ? p.pre.length > 0 : false;
    }
    case "pep440": {
      const p = parsePep440(v);
      return p ? p.pre !== null || p.dev !== null : false;
    }
    case "rubygems":
      return /[a-z]/i.test(v);
    case "composer":
      return composerStability(v) < 4;
    default:
      return /(alpha|beta|rc|cr|milestone|snapshot|preview|-m\d)/i.test(v);
  }
}

function sign(n: number): number {
  return n < 0 ? -1 : n > 0 ? 1 : 0;
}

function cmpNum(a: number, b: number): number {
  return sign(a - b);
}

function cmpStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// ---------- SemVer ----------

export interface Semver {
  major: number;
  minor: number;
  patch: number;
  pre: (string | number)[];
}

/** Lenient: accepts a leading v, missing minor or patch, and a fourth numeric part (ignored for ordering). */
export function parseSemver(v: string): Semver | null {
  const m = /^\s*[vV=]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.+-]*)?\s*$/.exec(v);
  if (!m) return null;
  const pre = m[5] ? m[5].split(".").map((p) => (/^\d+$/.test(p) ? Number(p) : p)) : [];
  return { major: Number(m[1]), minor: Number(m[2] ?? 0), patch: Number(m[3] ?? 0), pre };
}

/**
 * The compatible release line of a version: its major, or for 0.x its minor,
 * because the caret operator treats a 0.x minor as breaking. 0.0.x is one line.
 */
export function releaseLine(v: string): string {
  const p = parseSemver(v);
  if (!p) return v;
  return p.major > 0 ? String(p.major) : `0.${p.minor}`;
}

export function sameLine(a: string, b: string): boolean {
  return releaseLine(a) === releaseLine(b);
}

export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return compareGeneric(a, b);
  const c = cmpNum(pa.major, pb.major) || cmpNum(pa.minor, pb.minor) || cmpNum(pa.patch, pb.patch);
  if (c) return c;
  if (pa.pre.length === 0 || pb.pre.length === 0) return cmpNum(pb.pre.length === 0 ? 0 : 1, pa.pre.length === 0 ? 0 : 1);
  const n = Math.max(pa.pre.length, pb.pre.length);
  for (let i = 0; i < n; i++) {
    const x = pa.pre[i];
    const y = pb.pre[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (typeof x === "number" && typeof y === "number") {
      if (x !== y) return cmpNum(x, y);
    } else if (typeof x === "number") return -1;
    else if (typeof y === "number") return 1;
    else if (x !== y) return cmpStr(x, y);
  }
  return 0;
}

// ---------- PEP 440 ----------

interface Pep440 {
  epoch: number;
  release: number[];
  pre: [number, number] | null;
  post: number | null;
  dev: number | null;
  local: (string | number)[];
}

const PEP_RE =
  /^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|rc|c|pre|preview)[-_.]?(\d+)?)?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?(?:[-_.]?(dev)[-_.]?(\d+)?)?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$/i;

export function parsePep440(v: string): Pep440 | null {
  const m = PEP_RE.exec(v);
  if (!m) return null;
  const release = m[2]!.split(".").map(Number);
  while (release.length > 1 && release[release.length - 1] === 0) release.pop();
  let pre: [number, number] | null = null;
  if (m[3]) {
    const t = m[3].toLowerCase();
    const phase = t === "a" || t === "alpha" ? 0 : t === "b" || t === "beta" ? 1 : 2;
    pre = [phase, Number(m[4] ?? 0)];
  }
  let post: number | null = null;
  if (m[5] !== undefined) post = Number(m[5]);
  else if (m[6]) post = Number(m[7] ?? 0);
  const dev = m[8] ? Number(m[9] ?? 0) : null;
  const local = m[10] ? m[10].toLowerCase().split(/[-_.]/).map((p) => (/^\d+$/.test(p) ? Number(p) : p)) : [];
  return { epoch: Number(m[1] ?? 0), release, pre, post, dev, local };
}

export function comparePep440(a: string, b: string): number {
  const pa = parsePep440(a);
  const pb = parsePep440(b);
  if (!pa || !pb) return compareGeneric(a, b);
  let c = cmpNum(pa.epoch, pb.epoch);
  if (c) return c;
  const n = Math.max(pa.release.length, pb.release.length);
  for (let i = 0; i < n; i++) {
    c = cmpNum(pa.release[i] ?? 0, pb.release[i] ?? 0);
    if (c) return c;
  }
  // Pre-release key: a bare dev release sorts before any pre-release; a final release after all.
  const preKey = (p: Pep440): [number, number] =>
    p.pre ? [p.pre[0], p.pre[1]] : p.post === null && p.dev !== null ? [-1, 0] : [9, 0];
  const ka = preKey(pa);
  const kb = preKey(pb);
  c = cmpNum(ka[0], kb[0]) || cmpNum(ka[1], kb[1]);
  if (c) return c;
  c = cmpNum(pa.post ?? -1, pb.post ?? -1);
  if (c) return c;
  c = cmpNum(pa.dev ?? Infinity, pb.dev ?? Infinity);
  if (c) return c;
  const m = Math.max(pa.local.length, pb.local.length);
  for (let i = 0; i < m; i++) {
    const x = pa.local[i];
    const y = pb.local[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (typeof x === "number" && typeof y === "number") c = cmpNum(x, y);
    else if (typeof x === "number") c = 1;
    else if (typeof y === "number") c = -1;
    else c = cmpStr(x, y);
    if (c) return c;
  }
  return 0;
}

// ---------- RubyGems ----------

function rubySegments(v: string): (string | number)[] {
  const s = v.trim().replace(/-/g, ".pre.");
  const segs = (s.match(/[0-9]+|[a-z]+/gi) ?? []).map((p) => (/^\d+$/.test(p) ? Number(p) : p));
  // Canonical form drops trailing zeros before comparison.
  while (segs.length > 1 && segs[segs.length - 1] === 0) segs.pop();
  return segs;
}

export function compareRubyGems(a: string, b: string): number {
  const sa = rubySegments(a);
  const sb = rubySegments(b);
  const n = Math.max(sa.length, sb.length);
  for (let i = 0; i < n; i++) {
    const x = sa[i] ?? 0;
    const y = sb[i] ?? 0;
    if (x === y) continue;
    if (typeof x === "number" && typeof y === "number") return cmpNum(x, y);
    if (typeof x === "string" && typeof y === "string") return cmpStr(x, y);
    return typeof x === "string" ? -1 : 1;
  }
  return 0;
}

// ---------- Composer ----------

/** 0 dev, 1 alpha, 2 beta, 3 RC, 4 stable, 5 patch. */
function composerStability(v: string): number {
  const m = /[-_.+]?(dev|alpha|a|beta|b|rc|patch|pl|p)\.?\d*$/i.exec(v.replace(/^v/i, ""));
  if (/^dev-/i.test(v)) return 0;
  if (!m) return 4;
  const t = m[1]!.toLowerCase();
  if (t === "dev") return 0;
  if (t === "alpha" || t === "a") return 1;
  if (t === "beta" || t === "b") return 2;
  if (t === "rc") return 3;
  return 5;
}

function composerParts(v: string): { release: number[]; stability: number; n: number } {
  const s = v.trim().replace(/^v/i, "");
  const m = /^(\d+(?:\.\d+)*)/.exec(s);
  const release = m ? m[1]!.split(".").map(Number) : [];
  while (release.length < 4) release.push(0);
  const rest = s.slice(m ? m[1]!.length : 0);
  const stability = composerStability(s);
  const nm = /(\d+)\s*$/.exec(rest);
  return { release, stability, n: nm ? Number(nm[1]) : 0 };
}

export function compareComposer(a: string, b: string): number {
  const pa = composerParts(a);
  const pb = composerParts(b);
  const n = Math.max(pa.release.length, pb.release.length);
  for (let i = 0; i < n; i++) {
    const c = cmpNum(pa.release[i] ?? 0, pb.release[i] ?? 0);
    if (c) return c;
  }
  return cmpNum(pa.stability, pb.stability) || cmpNum(pa.n, pb.n);
}

// ---------- Generic / Maven ----------

const QUALIFIERS: Record<string, number> = {
  alpha: 1,
  a: 1,
  beta: 2,
  b: 2,
  milestone: 3,
  m: 3,
  rc: 4,
  cr: 4,
  preview: 4,
  snapshot: 5,
  "": 6,
  ga: 6,
  final: 6,
  release: 6,
  sp: 7,
};

function genericTokens(v: string): (string | number)[] {
  const toks = (v.trim().replace(/^v(?=\d)/i, "").toLowerCase().match(/[0-9]+|[a-z]+/g) ?? []).map((p) => (/^\d+$/.test(p) ? Number(p) : p));
  while (toks.length > 1 && toks[toks.length - 1] === 0) toks.pop();
  return toks;
}

export function compareGeneric(a: string, b: string): number {
  const ta = genericTokens(a);
  const tb = genericTokens(b);
  const n = Math.max(ta.length, tb.length);
  for (let i = 0; i < n; i++) {
    const x = ta[i];
    const y = tb[i];
    if (x === y) continue;
    if (typeof x === "number" && typeof y === "number") return cmpNum(x, y);
    // A missing part ranks as a release ("") when the other side is a qualifier, as 0 when it is a number.
    const qx = x === undefined ? (typeof y === "number" ? 0 : "") : x;
    const qy = y === undefined ? (typeof x === "number" ? 0 : "") : y;
    if (typeof qx === "number" && typeof qy === "number") {
      if (qx !== qy) return cmpNum(qx, qy);
      continue;
    }
    if (typeof qx === "number") return 1;
    if (typeof qy === "number") return -1;
    const rx = QUALIFIERS[qx];
    const ry = QUALIFIERS[qy];
    if (rx !== undefined && ry !== undefined) {
      if (rx !== ry) return cmpNum(rx, ry);
      continue;
    }
    if (rx !== undefined) return rx >= 6 ? -1 : 1;
    if (ry !== undefined) return ry >= 6 ? 1 : -1;
    const c = cmpStr(qx, qy);
    if (c) return c;
  }
  return 0;
}
