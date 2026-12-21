// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// npm version ranges, written from the grammar the npm documentation
// publishes: caret, tilde, x-ranges, hyphen ranges, comparators and "||".
// Also decides what a compatible release line is and how to raise a declared
// range without changing its style.

import { compareSemver, parseSemver } from "../sca/version.js";

const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const NAME = /^(?:@[A-Za-z0-9~][A-Za-z0-9._~-]*\/)?[A-Za-z0-9~][A-Za-z0-9._~-]*$/;

export function isExactVersion(v: string): boolean {
  return v.length <= 128 && VERSION.test(v);
}

/** Package names that are safe as an argument, a config key and a file name part. */
export function isPackageName(n: string): boolean {
  return n.length <= 214 && NAME.test(n);
}

type Op = "<" | "<=" | ">" | ">=" | "=";
interface Comparator {
  op: Op;
  v: string;
}

interface Partial3 {
  major: number | null;
  minor: number | null;
  patch: number | null;
  pre: string;
}

const PART = "(?:0|[1-9]\\d*|[xX*])";
const PARTIAL = new RegExp(`^[v=\\s]*(${PART})(?:\\.(${PART})(?:\\.(${PART})(?:-([0-9A-Za-z.-]+))?(?:\\+[0-9A-Za-z.-]+)?)?)?$`);

function parsePartial(s: string): Partial3 | null {
  const m = PARTIAL.exec(s.trim());
  if (!m) return null;
  const n = (x: string | undefined): number | null => (x === undefined || /^[xX*]$/.test(x) ? null : Number(x));
  const major = n(m[1]);
  const minor = major === null ? null : n(m[2]);
  const patch = minor === null ? null : n(m[3]);
  return { major, minor, patch, pre: patch !== null && m[4] ? "-" + m[4] : "" };
}

function low(p: Partial3): string {
  return `${p.major ?? 0}.${p.minor ?? 0}.${p.patch ?? 0}${p.pre}`;
}

/** The first version above everything the partial covers, or null when it covers all versions. */
function above(p: Partial3): string | null {
  if (p.major === null) return null;
  if (p.minor === null) return `${p.major + 1}.0.0-0`;
  return `${p.major}.${p.minor + 1}.0-0`;
}

function oneComparator(token: string): Comparator[] | null {
  const m = /^(\^|~>?|>=|<=|>|<|=)?\s*(.*)$/.exec(token);
  if (!m) return null;
  const op = m[1] ?? "";
  if ((m[2] ?? "").trim() === "") return op === "" ? [] : null;
  const p = parsePartial(m[2]!);
  if (!p) return null;
  const full = p.patch !== null;
  const lo: Comparator = { op: ">=", v: low(p) };
  if (p.major === null) return op === "<" || op === ">" ? [{ op: "<", v: "0.0.0-0" }] : [];
  const major = p.major;
  switch (op) {
    case "^": {
      let hi: string;
      if (major > 0 || p.minor === null) hi = `${major + 1}.0.0-0`;
      else if (p.minor > 0 || p.patch === null) hi = `0.${p.minor + 1}.0-0`;
      else hi = `0.0.${p.patch + 1}-0`;
      return [lo, { op: "<", v: hi }];
    }
    case "~":
    case "~>":
      return [lo, { op: "<", v: above(p)! }];
    case ">=":
      return [lo];
    case ">":
      return full ? [{ op: ">", v: low(p) }] : [{ op: ">=", v: above(p)!.replace(/-0$/, "") }];
    case "<":
      return [{ op: "<", v: full ? low(p) : low(p) + "-0" }];
    case "<=":
      return full ? [{ op: "<=", v: low(p) }] : [{ op: "<", v: above(p)! }];
    default:
      return full ? [{ op: "=", v: low(p) }] : [lo, { op: "<", v: above(p)! }];
  }
}

/** Parses a range into alternatives of comparators, or null when it is not a version range (a tag, a URL, ...). */
export function parseRange(range: string): Comparator[][] | null {
  if (range.length > 512) return null;
  const out: Comparator[][] = [];
  for (const alt of range.split("||")) {
    const t = alt.trim();
    const hyphen = /^(\S+)\s+-\s+(\S+)$/.exec(t);
    if (hyphen) {
      const a = oneComparator(">=" + hyphen[1]!);
      const b = oneComparator("<=" + hyphen[2]!);
      if (!a || !b) return null;
      out.push([...a, ...b]);
      continue;
    }
    const set: Comparator[] = [];
    const tokens = t.replace(/(\^|~>?|>=|<=|>|<|=)\s+/g, "$1").split(/\s+/).filter(Boolean);
    for (const token of tokens) {
      const c = oneComparator(token);
      if (!c) return null;
      set.push(...c);
    }
    out.push(set);
  }
  return out;
}

function test(c: Comparator, v: string): boolean {
  const d = compareSemver(v, c.v);
  switch (c.op) {
    case "<":
      return d < 0;
    case "<=":
      return d <= 0;
    case ">":
      return d > 0;
    case ">=":
      return d >= 0;
    default:
      return d === 0;
  }
}

/** True, false, or null when `range` is not a version range. */
export function satisfies(version: string, range: string): boolean | null {
  const alts = parseRange(range);
  const v = parseSemver(version);
  if (!alts || !v) return null;
  return alts.some((set) => {
    if (!set.every((c) => test(c, version))) return false;
    if (v.pre.length === 0) return true;
    // A pre-release only matches a comparator that names a pre-release of the same version.
    return set.some((c) => {
      const p = parseSemver(c.v);
      return p !== null && p.pre.length > 0 && !c.v.endsWith("-0") && p.major === v.major && p.minor === v.minor && p.patch === v.patch;
    });
  });
}

export function lineStart(v: string): string {
  const p = parseSemver(v);
  if (!p) return v;
  return p.major > 0 ? `${p.major}.0.0` : `0.${p.minor}.0`;
}

export function nextLineStart(v: string): string {
  const p = parseSemver(v);
  if (!p) return v;
  return p.major > 0 ? `${p.major + 1}.0.0` : `0.${p.minor + 1}.0`;
}

export type Raise = { kind: "raised"; range: string } | { kind: "allows" } | { kind: "unsupported"; why: string };

/**
 * Raises a declared range so that its lowest version is `target`, keeping the
 * operator and precision. "allows" means the text can stay as it is and only
 * the lockfile has to move.
 */
export function raiseRange(range: string, target: string): Raise {
  const text = range.trim();
  if (!isExactVersion(target)) return { kind: "unsupported", why: `target ${target} is not an exact version` };
  const alts = parseRange(text);
  if (!alts) {
    if (/^[A-Za-z][A-Za-z0-9._-]*$/.test(text)) return { kind: "allows" }; // a dist-tag such as "latest"
    return { kind: "unsupported", why: "it is not a version range" };
  }
  const simple = /^(\^|~|>=)?(\s*)([v=]?)(\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.+-]+)?)$/.exec(text);
  if (simple) {
    const op = simple[1] ?? "";
    const floor = low(parsePartial(simple[4]!)!);
    const parts = simple[4]!.split(/[-+]/)[0]!.split(".").length;
    if (op !== "" || parts === 3) {
      if (compareSemver(floor, target) >= 0) return { kind: "allows" };
      return { kind: "raised", range: `${op}${simple[2] ?? ""}${simple[3] ?? ""}${target}` };
    }
  }
  if (satisfies(target, text)) return { kind: "allows" };
  const xr = /^(\d+)(?:\.(\d+|[xX*]))?(?:\.([xX*]))?$/.exec(text);
  const t = parseSemver(target);
  if (xr && t && t.pre.length === 0) {
    const out = [String(t.major)];
    if (xr[2] !== undefined) out.push(/^\d+$/.test(xr[2]) ? String(t.minor) : xr[2]);
    if (xr[3] !== undefined) out.push(xr[3]);
    return { kind: "raised", range: out.join(".") };
  }
  return { kind: "unsupported", why: "a compound range is not rewritten automatically" };
}

/** The lowest version a range names, or null. Used to see whether a declaration still reaches into affected versions. */
export function rangeFloor(range: string): string | null {
  const alts = parseRange(range);
  if (!alts) return null;
  let best: string | null = null;
  for (const set of alts) {
    let floor = "0.0.0";
    for (const c of set) if ((c.op === ">=" || c.op === ">" || c.op === "=") && compareSemver(c.v, floor) > 0) floor = c.v;
    if (best === null || compareSemver(floor, best) < 0) best = floor;
  }
  return best;
}
