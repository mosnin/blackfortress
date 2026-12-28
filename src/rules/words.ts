// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Text as words and signs, to find a line again after it was formatted. Left
// out is what formatters move: white space, quotes, commas, semicolons,
// parentheses and backslashes.

import { LINE_SEPARATOR } from "./lexer.js";
import { REDACTION_MARK } from "../secrets/redact.js";

const TOKEN = /[\p{L}\p{N}_$]+|[^\s'"`;,\\]/gu;
const WORD = /^[\p{L}\p{N}_$]/u;
/** How far to look for the word behind a line. */
const NEAR = 20;

/** A file as tokens. For each one its line, and the nearest words beside it on that line. */
export interface Text {
  tokens: string[];
  line: number[];
  /** The word before it and the word after it on the same line; one behind a comment sign does not count. */
  left: (string | undefined)[];
  right: (string | undefined)[];
  /** How many brackets are open before it, and the fewest that were since the token before. */
  depth: number[];
  gap: number[];
  raw: string[];
  all: Set<string>;
}

const isCommentSign = (t: string, next: string | undefined): boolean => t === "#" || (t === "/" && (next === "/" || next === "*")) || (t === "-" && next === "-");

export function readText(text: string): Text {
  const raw = text.split(/\r\n|\n|\r/);
  const out: Text = { tokens: [], line: [], left: [], right: [], depth: [], gap: [], raw, all: new Set() };
  let depth = 0;
  let gap = 0;
  const line = (l: string, n: number): void => {
    const start = out.tokens.length;
    let word: string | undefined;
    for (const [t] of l.matchAll(TOKEN)) {
      if (t !== "(" && t !== ")") {
        out.tokens.push(t);
        out.line.push(n);
        out.left.push(word);
        out.depth.push(depth);
        out.gap.push(gap);
        gap = depth;
        if (WORD.test(t)) word = t;
      }
      if (t === "(" || t === "[" || t === "{") depth++;
      else if (t === ")" || t === "]" || t === "}") depth--;
      if (depth < gap || t === "[" || t === "{") gap = depth;
    }
    const right: (string | undefined)[] = [];
    word = undefined;
    for (let i = out.tokens.length - 1; i >= start; i--) {
      right.push(word);
      const t = out.tokens[i]!;
      if (WORD.test(t)) word = t;
      else if (isCommentSign(t, out.tokens[i + 1])) word = undefined;
    }
    for (let i = right.length - 1; i >= 0; i--) out.right.push(right[i]);
  };
  raw.forEach((l, n) => {
    for (const part of l.split(LINE_SEPARATOR)) line(part, n);
  });
  out.all = new Set(out.tokens);
  return out;
}

/** The first token on line `n`, counted from 0, or on a later one. */
export function tokenAt(text: Text, n: number): number {
  let [low, high] = [0, text.line.length];
  while (low < high) {
    const mid = (low + high) >> 1;
    if (text.line[mid]! < n) low = mid + 1;
    else high = mid;
  }
  return low;
}

/** What to look for. */
export interface Old {
  tokens: string[];
  /** The start of one more token, whose rest a redacted snippet does not tell. */
  start?: string;
  /** The line goes on, and how is not known. */
  cut?: boolean;
  /** The word after it in the earlier file. A formatter may have put it on the same line. */
  after?: string;
  /** It is code that ends here, with the bracket it opens ("bracket") or before the next statement or argument ("part"), so words behind it can belong to something else. */
  end?: "bracket" | "part";
  /** A bracket that it opens is closed further down, so what follows in it is not told. */
  open?: boolean;
}

/** Where `old` begins in `text`: Knuth, Morris and Pratt, so the work is linear whatever the text. */
export function places(text: Text, old: Old, from = 0, to = text.tokens.length): number[] {
  const want = old.tokens;
  const fits = (at: number): boolean => old.start === undefined || (text.tokens[at + want.length]?.startsWith(old.start) ?? false);
  if (want.length === 0) return old.start === undefined ? [] : text.tokens.flatMap((_, i) => (fits(i) ? [i] : []));
  if (!want.every((t) => text.all.has(t))) return [];
  const back = [0];
  for (let i = 1, k = 0; i < want.length; i++) {
    while (k > 0 && want[i] !== want[k]) k = back[k - 1]!;
    if (want[i] === want[k]) k++;
    back.push(k);
  }
  const out: number[] = [];
  for (let i = from, k = 0; i < to; i++) {
    while (k > 0 && text.tokens[i] !== want[k]) k = back[k - 1]!;
    if (text.tokens[i] === want[k]) k++;
    if (k < want.length) continue;
    if (fits(i - k + 1)) out.push(i - k + 1);
    k = back[k - 1]!;
  }
  return out;
}

/** The next word on a later line, when a bracket opened from token `i` on is still open there. */
function nextInBracket(text: Text, i: number, size: number, level: number): string | undefined {
  const end = i + size;
  for (let k = end; k < text.tokens.length && k < end + NEAR; k++) {
    if (text.gap[k]! <= level) return undefined;
    if (WORD.test(text.tokens[k]!)) return text.tokens[k];
    if (isCommentSign(text.tokens[k]!, text.tokens[k + 1])) {
      const line = text.line[k];
      while (text.line[k + 1] === line) k++;
    }
  }
  return undefined;
}

/** A sign behind an expression that makes it another one: `x` in `x.trim()`, not in `x }` or `x // note`. */
function goesOn(text: Text, at: number): boolean {
  const [t, next] = [text.tokens[at], text.tokens[at + 1]];
  if (t === undefined || text.line[at] !== text.line[at - 1] || isCommentSign(t, next)) return false;
  return /^[-.+*%?|&[]$/.test(t) || (t === "/" && next !== ">");
}

/**
 * How often `old` stands in `text`. A place does not count when its line got a
 * further word behind it: `load(f)` does not stand in `load(f, Loader=Safe)`,
 * nor `image: nginx` in `image: nginx:1.27`. One in front changes nothing: the
 * line can stand behind another statement.
 */
export function standing(text: Text, old: Old): number {
  const more = (now: string | undefined, was: string | undefined): boolean => now !== undefined && now !== was;
  const size = old.tokens.length;
  const found = places(text, old);
  if (found.length === 0) return 0;
  // The brackets that are open where it starts, seen from there: every place has the same signs, but parentheses are not among them.
  const level = (i: number): number => {
    let low = text.depth[i]!;
    for (let k = i + 1; k < i + size; k++) low = Math.min(low, text.gap[k]!);
    return low;
  };
  let steps = text.tokens.length;
  return found.filter((i) => {
    if (old.end === "part") return !goesOn(text, i + size);
    if (old.end === "bracket") return (steps -= size) < 0 || nextInBracket(text, i, size, level(i)) === undefined;
    if (old.start !== undefined || old.cut === true) return true;
    const right = text.right[i + size - 1];
    if (right !== undefined || old.open === true || (steps -= size) < 0) return !more(right, old.after);
    return !more(nextInBracket(text, i, size, level(i)), old.after);
  }).length;
}

/** What a snippet tells of its line. It ends where a secret is masked or the snippet is cut. */
export function readSnippet(snippet: string): Old {
  const whole = snippet.startsWith("... ") ? snippet.slice(4) : snippet;
  const mask = whole.indexOf(REDACTION_MARK);
  const cut = mask < 0 && whole.endsWith("...");
  const text = mask >= 0 ? whole.slice(0, mask) : cut ? whole.slice(0, -3) : whole;
  const tokens = tokensOf(text);
  if ((mask < 0 && !cut) || !WORD.test(text.slice(-1))) return { tokens, ...(cut ? { cut } : {}) };
  return { ...(cut ? { cut } : {}), tokens: tokens.slice(0, -1), start: tokens.at(-1)! };
}

export function tokensOf(text: string): string[] {
  return (text.match(TOKEN) ?? []).filter((t) => t !== "(" && t !== ")");
}

/** `old` with the word after it where it stands at token `at` of the earlier file. */
export function withNext(text: Text, old: Old, at: number): Old {
  const end = at + old.tokens.length;
  const after = text.tokens.slice(end, end + NEAR).find((t) => WORD.test(t));
  return { ...old, ...(after === undefined ? {} : { after }) };
}

/** The words of `old`: a text without one of them does not have it. */
export function wordsOf(old: Old): string[] {
  return [...old.tokens.filter((t) => WORD.test(t)), ...(old.start === undefined ? [] : [old.start])];
}
