// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Tells values a person typed from values a machine generated. A credential
// issued by a provider is random; a stand-in is made of words, counting
// sequences and repeated blocks. Each character of the value is either
// explained by such structure or left over. A value with enough left over is
// treated as random, however fake the text around it looks.

export interface ShapeAnalysis {
  /** Letters and digits in the value. */
  length: number;
  /** Letters and digits not explained by words, sequences or repeats. */
  residual: number;
}

export interface ShapeOptions {
  /**
   * Provider tokens: upper case words count only when they are on a short
   * list, because upper case letters and digits are a normal random alphabet
   * (AWS key ids), and words need at least four letters.
   */
  vendor?: boolean;
}

/** Shortest counting or same-character run that counts as structure. */
const MIN_RUN = 5;
/** Shortest run of matching steps for two interleaved sequences ("9f8e7d6c"). */
const MIN_INTERLEAVED = 6;
const MAX_REPEAT_BLOCK = 8;
/** A value with this many unexplained characters is never called synthetic. */
const RANDOM_FLOOR = 10;

/** Short words and abbreviations the letter-pattern check below does not cover. */
const SHORT_WORDS = new Set(["npm", "sdk", "jwt", "ssh", "tls", "ssl", "http", "https", "html", "json", "xml", "yml", "sql", "rsa", "gpg", "pgp", "aws", "gcp", "ghp", "gho", "ghs", "git", "gh", "db", "id", "ci", "cd", "dev", "prod", "stg", "tmp", "str", "pwd", "pw", "my", "a", "an", "at", "is", "in", "of", "on", "or", "to", "no", "do", "not", "the", "sk", "pk", "rk", "tok", "sig", "sso", "url", "api", "app", "key", "for", "and", "any", "has", "new", "old", "use"]);
const CAPS_WORDS = /EXAMPLE|PLACEHOLDER|SECRET|DUMMY|FAKE|TEST|MOCK|SAMPLE|TOKEN|INVALID|DEMO|REAL|ACCESS|NOTA|KEY|QWERTY|ASDF/g;
const KEYBOARD = /qwerty(?:uiop)?|asdf(?:ghjkl?)?|zxcv(?:bnm)?/gi;
/** Letter pairs that English words do not contain; random letters hit one quickly. */
const RARE_PAIRS = /q(?!u)|[jqvwxz]{2}|[^aeiou\W]j|j(?![aeiou])|v(?![aeiouy])|x(?![aeiouptcy]|$)|[bcdfghjklmnpqrstvz]x|k[bcdfgjkmpqrtvxz]|z[bcdfgkmnprst]|[bgp]k|[dfgpt]q|h[bcdfghjkpqsvxz]|c[bdfgjmnpvwxz]|[bpfm][gkqwvxz]/;

function isWordLike(segment: string, minLength: number): boolean {
  const s = segment.toLowerCase();
  if (s.length < minLength || s.length > 16) return false;
  const vowels = (s.match(/[aeiouy]/g) ?? []).length;
  const share = vowels / s.length;
  if (share < 0.2 || share > 0.7) return false;
  if (/[^aeiouy]{5}|[aeiou]{4}/.test(s)) return false;
  return !RARE_PAIRS.test(s);
}

function charIndex(c: string): number {
  const code = c.charCodeAt(0);
  if (code <= 57) return code - 48;
  return (code | 32) - 97 + 10;
}

/** -1, 0 or 1 when b follows a in a counting order ("9a", "90" and "z0" included), else null. */
function step(a: number, b: number): number | null {
  if (a === b) return 0;
  if (b === a + 1 || (b === 0 && (a === 9 || a === 35))) return 1;
  if (a === b + 1 || (a === 0 && (b === 9 || b === 35))) return -1;
  return null;
}

function markRuns(idx: readonly number[], explained: Uint8Array, lag: number, minSteps: number): void {
  let start = 0;
  let dir: number | null = null;
  const flush = (end: number): void => {
    if (dir !== null && end - start >= minSteps) explained.fill(1, start, Math.min(idx.length, end + lag));
  };
  const last = idx.length - lag;
  for (let i = 0; i < last; i++) {
    const d = step(idx[i]!, idx[i + lag]!);
    if (d !== dir || d === null) {
      flush(i);
      dir = d;
      start = i;
    }
  }
  flush(Math.max(0, last));
}

function markRepeats(compact: string, explained: Uint8Array): void {
  for (let p = 2; p <= MAX_REPEAT_BLOCK; p++) {
    let run = 0;
    for (let i = 0; i + p <= compact.length; i++) {
      if (i + p < compact.length && compact[i] === compact[i + p]) {
        run++;
        continue;
      }
      // Three copies of a block, and never fewer than eight matching characters.
      if (run >= Math.max(8, 2 * p)) explained.fill(1, i - run, i + p);
      run = 0;
    }
  }
}

/** Measures how much of `value` is explained by human-made structure. */
export function analyzeShape(value: string, opts: ShapeOptions = {}): ShapeAnalysis {
  const vendor = opts.vendor ?? false;
  const compact = value.replace(/[^A-Za-z0-9]/g, "");
  const explained = new Uint8Array(compact.length);
  if (compact.length === 0) return { length: 0, residual: 0 };
  // Position of each character of `value` in `compact`.
  const pos: number[] = [];
  let n = 0;
  for (const c of value.split("")) {
    pos.push(n);
    if (/[A-Za-z0-9]/.test(c)) n++;
  }
  const idx = compact.split("").map(charIndex);
  markRuns(idx, explained, 1, MIN_RUN - 1);
  markRuns(idx, explained, 2, MIN_INTERLEAVED);
  markRepeats(compact, explained);
  for (const m of value.matchAll(KEYBOARD)) explained.fill(1, pos[m.index]!, pos[m.index]! + m[0].length);
  if (vendor) for (const m of value.matchAll(CAPS_WORDS)) explained.fill(1, pos[m.index]!, pos[m.index]! + m[0].length);
  let previousExplained = false;
  for (const m of value.matchAll(/[A-Z]?[a-z]+|[A-Z]+(?![a-z])|[0-9]+/g)) {
    const seg = m[0];
    const at = pos[m.index]!;
    let known: boolean;
    if (/^[0-9]/.test(seg)) {
      // A short number after a word: "characters-32", "hunter2".
      known = previousExplained && seg.length <= 4;
    } else if (/^[A-Z]+$/.test(seg) && vendor) {
      known = false;
    } else {
      const delimited = !/[A-Za-z0-9]/.test(value[m.index - 1] ?? "") && !/[A-Za-z0-9]/.test(value[m.index + seg.length] ?? "");
      known = isWordLike(seg, !vendor && delimited ? 3 : 4) || ((vendor ? seg.length === 3 : delimited) && SHORT_WORDS.has(seg.toLowerCase()));
    }
    if (known) explained.fill(1, at, at + seg.length);
    previousExplained = known || explained.subarray(at, at + seg.length).every((x) => x === 1);
  }
  let residual = 0;
  for (const e of explained) if (e === 0) residual++;
  return { length: compact.length, residual };
}

/**
 * True when a provider token's body is built from words, sequences or
 * repeats, so no provider can have issued it. Pass the text after the prefix.
 */
export function isSyntheticBody(body: string): boolean {
  const a = analyzeShape(body, { vendor: true });
  return a.length > 0 && a.residual < RANDOM_FLOOR && a.residual <= a.length * 0.1;
}

/** True when enough of a provider token's body is unexplained to be random. */
export function hasRandomPart(body: string): boolean {
  return analyzeShape(body, { vendor: true }).residual >= RANDOM_FLOOR;
}

/** True when a free-form value reads as typed by a person ("my-webhook-secret-32"). */
export function isHumanWritten(value: string): boolean {
  const a = analyzeShape(value);
  return a.residual < RANDOM_FLOOR && a.residual <= a.length * 0.25;
}

/** Base64 runs shorter than this are code or prose, not lines of a key. */
const PEM_MIN_RUN = 20;
const PEM_MIN_BODY = 64;

/**
 * The base64 text of a PEM body, or null when what follows the header is not
 * key material (template code, words, filler). `raw` may hold real or escaped
 * newlines, quotes, string concatenation and comment markers.
 */
export function pemKeyBody(raw: string): string | null {
  // RFC 1421 and OpenPGP armor headers, such as "Proc-Type: 4,ENCRYPTED", are not part of the body.
  const lines = raw
    .replace(/\\+\//g, "/")
    .replace(/\\+[nr]/g, "\n")
    .split("\n")
    .filter((l) => !/^\W*[A-Za-z][A-Za-z-]*: /.test(l));
  // A lone "+" or "=" is code around the lines, not a part of one.
  const runs = lines.flatMap((l) => l.match(/[A-Za-z0-9+/=]+/g) ?? []).filter((r) => /[A-Za-z0-9]/.test(r));
  const material = runs.filter((r) => r.length >= PEM_MIN_RUN).join("");
  // Short keys (Ed25519) in narrow lines leave little in long runs, but all runs together are one complete DER value.
  if ((material.length < PEM_MIN_BODY || isSyntheticBody(material)) && !isDerSequence(runs.join(""))) return null;
  return lines.join("").replace(/[^A-Za-z0-9+/=]/g, "");
}

/** True when base64 text decodes to exactly one DER SEQUENCE, the outer form of every PKCS#1, PKCS#8 and SEC 1 key. */
function isDerSequence(base64: string): boolean {
  const b = Buffer.from(base64, "base64");
  if (b.length < 40 || b[0] !== 0x30) return false;
  const first = b[1]!;
  if (first < 0x80) return b.length === first + 2;
  const n = first & 0x7f;
  return n >= 1 && n <= 3 && b.length === b.readUIntBE(2, n) + 2 + n;
}
