// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A glob matcher that runs in polynomial time whatever the pattern. Patterns
// come from scanned repositories (.gitignore, .blackfortress.json), so they
// are untrusted: compiling them to backtracking regular expressions lets a
// pattern such as "**/**/**/.../zz" take exponential time. Instead a pattern
// is split into path segments and matched with the classic two-pointer
// wildcard algorithm twice: "**" segments against path segments, then "*"
// against characters inside a segment. Both levels are O(n * m) worst case.

/** One token inside a path segment. */
type Tok =
  | { t: "lit"; c: string }
  | { t: "any" }
  | { t: "star" }
  | { t: "class"; negate: boolean; ranges: [string, string][] };

type Seg = { globstar: true } | { globstar: false; toks: Tok[] };

export interface GlobMatcher {
  test(path: string): boolean;
}

export interface GlobOptions {
  /**
   * How a "**" that is not a whole segment behaves. "star": like "*" (git).
   * "deep": a leading "**x" means any depth then "*x", a trailing "x**" means
   * "x*" then any depth (the looser policy-file semantics).
   */
  looseDoubleStar: "star" | "deep";
  /** A trailing "/**" must match at least one segment (git: "foo/**" matches inside foo, not foo). */
  trailingGlobstarNeedsOne: boolean;
}

/** Longest pattern accepted; longer patterns never match. */
export const MAX_GLOB_LENGTH = 4096;

function readClass(p: string, start: number): { tok: Tok; end: number } | null {
  let i = start + 1;
  let negate = false;
  if (p[i] === "!" || p[i] === "^") {
    negate = true;
    i++;
  }
  const ranges: [string, string][] = [];
  let first = true;
  while (i < p.length) {
    let c = p[i]!;
    if (c === "]" && !first) return ranges.length === 0 ? null : { tok: { t: "class", negate, ranges }, end: i + 1 };
    first = false;
    if (c === "\\" && i + 1 < p.length) {
      i++;
      c = p[i]!;
    }
    if (p[i + 1] === "-" && p[i + 2] !== undefined && p[i + 2] !== "]") {
      let hi = p[i + 2]!;
      let skip = 3;
      if (hi === "\\" && p[i + 3] !== undefined) {
        hi = p[i + 3]!;
        skip = 4;
      }
      ranges.push([c, hi]);
      i += skip;
    } else {
      ranges.push([c, c]);
      i++;
    }
  }
  return null;
}

function tokenize(seg: string): Tok[] {
  const toks: Tok[] = [];
  for (let i = 0; i < seg.length; ) {
    const c = seg[i]!;
    if (c === "*") {
      // Consecutive stars inside a segment are one star.
      if (toks[toks.length - 1]?.t !== "star") toks.push({ t: "star" });
      i++;
    } else if (c === "?") {
      toks.push({ t: "any" });
      i++;
    } else if (c === "[") {
      const cls = readClass(seg, i);
      if (cls) {
        toks.push(cls.tok);
        i = cls.end;
      } else {
        toks.push({ t: "lit", c: "[" });
        i++;
      }
    } else if (c === "\\" && i + 1 < seg.length) {
      toks.push({ t: "lit", c: seg[i + 1]! });
      i += 2;
    } else {
      toks.push({ t: "lit", c });
      i++;
    }
  }
  return toks;
}

/** Splits on "/" that is not escaped. */
function splitSegments(p: string): string[] {
  const out: string[] = [];
  let cur = "";
  for (let i = 0; i < p.length; i++) {
    const c = p[i]!;
    if (c === "\\" && i + 1 < p.length) {
      cur += c + p[i + 1]!;
      i++;
    } else if (c === "/") {
      out.push(cur);
      cur = "";
    } else cur += c;
  }
  out.push(cur);
  return out;
}

function compileSegments(pattern: string, o: GlobOptions): Seg[] {
  const segs: Seg[] = [];
  const push = (s: Seg): void => {
    // Consecutive globstars are one globstar: this is what keeps "**/**/**" cheap.
    const last = segs[segs.length - 1];
    if (s.globstar && last?.globstar) return;
    segs.push(s);
  };
  for (const raw of splitSegments(pattern)) {
    if (raw === "**") {
      push({ globstar: true });
      continue;
    }
    if (o.looseDoubleStar === "deep" && raw.includes("**")) {
      let body = raw;
      const lead = body.startsWith("**");
      const trail = body.endsWith("**") && body.length > 2;
      if (lead) body = body.slice(2);
      if (trail) body = body.slice(0, -2);
      if (lead) push({ globstar: true });
      push({ globstar: false, toks: tokenize(lead ? "*" + body : body + (trail ? "*" : "")) });
      if (trail) push({ globstar: true });
      continue;
    }
    push({ globstar: false, toks: tokenize(raw) });
  }
  return segs;
}

function classHas(tok: Extract<Tok, { t: "class" }>, c: string): boolean {
  let hit = false;
  for (const [lo, hi] of tok.ranges) {
    if (c >= lo && c <= hi) {
      hit = true;
      break;
    }
  }
  return hit !== tok.negate;
}

function tokMatches(tok: Tok, c: string): boolean {
  if (tok.t === "lit") return tok.c === c;
  if (tok.t === "any") return true;
  if (tok.t === "class") return classHas(tok, c);
  return false;
}

/** Two-pointer wildcard match of one segment: O(len(toks) * len(s)). */
export function matchSegment(toks: readonly Tok[], s: string): boolean {
  let ti = 0;
  let si = 0;
  let starTi = -1;
  let starSi = 0;
  while (si < s.length) {
    const tok = toks[ti];
    if (tok !== undefined && tok.t !== "star" && tokMatches(tok, s[si]!)) {
      ti++;
      si++;
    } else if (tok !== undefined && tok.t === "star") {
      starTi = ti++;
      starSi = si;
    } else if (starTi >= 0) {
      ti = starTi + 1;
      si = ++starSi;
    } else return false;
  }
  while (toks[ti]?.t === "star") ti++;
  return ti === toks.length;
}

/** Two-pointer match of pattern segments against path segments, "**" playing the star. */
function matchSegs(segs: readonly Seg[], parts: readonly string[], trailingNeedsOne: boolean): boolean {
  const last = segs[segs.length - 1];
  if (trailingNeedsOne && last?.globstar && segs.length > 1) {
    // "x/**": everything below x, so the globstar must take at least one segment.
    const head = segs.slice(0, -1);
    for (let cut = parts.length - 1; cut >= 0; cut--) if (matchSegs(head, parts.slice(0, cut), false)) return true;
    return false;
  }
  let pi = 0;
  let si = 0;
  let starPi = -1;
  let starSi = 0;
  while (si < parts.length) {
    const seg = segs[pi];
    if (seg !== undefined && !seg.globstar && matchSegment(seg.toks, parts[si]!)) {
      pi++;
      si++;
    } else if (seg !== undefined && seg.globstar) {
      starPi = pi++;
      starSi = si;
    } else if (starPi >= 0) {
      pi = starPi + 1;
      si = ++starSi;
    } else return false;
  }
  while (segs[pi]?.globstar) pi++;
  return pi === segs.length;
}

/** Compiles a slash-separated glob. Matching is polynomial in pattern and path length. */
export function compileGlob(pattern: string, opts: Partial<GlobOptions> = {}): GlobMatcher {
  const o: GlobOptions = { looseDoubleStar: opts.looseDoubleStar ?? "star", trailingGlobstarNeedsOne: opts.trailingGlobstarNeedsOne ?? true };
  if (pattern.length > MAX_GLOB_LENGTH) return { test: () => false };
  const segs = compileSegments(pattern, o);
  return { test: (path: string) => matchSegs(segs, path.split("/"), o.trailingGlobstarNeedsOne) };
}
