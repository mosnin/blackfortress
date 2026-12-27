// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A small, forgiving line lexer. It removes comments (line and block) and
// records which characters sit inside string literals, so rules can ignore
// code that only appears in comments or inside strings. It is not a parser:
// regular-expression literals, heredocs and nested template expressions are
// treated approximately, and an unterminated single-line string ends at the
// end of its line.

export type LexLang = "js" | "python" | "go" | "ruby" | "php" | "java" | "shell";

export interface LexedLine {
  /** The original line. */
  raw: string;
  /** The line with comments replaced by spaces, trailing whitespace trimmed. Columns match `raw`. */
  code: string;
  /** 1 where the character of `code` lies inside a string literal (delimiters excluded). */
  inString: Uint8Array;
}

interface LexSpec {
  lineComments: string[];
  blockComments: Array<[string, string]>;
  /** Quote delimiters, longest first. */
  quotes: string[];
  /** Quotes whose strings may span lines. */
  multiline: Set<string>;
  /** Quotes inside which a backslash does not escape. */
  raw: Set<string>;
  /** `#` starts a comment only at line start or after whitespace (shell). */
  hashNeedsSpace: boolean;
  /** `#[` is an attribute, not a comment (PHP 8). */
  hashBracketIsCode: boolean;
  /** `=begin` / `=end` block comments (Ruby). */
  rubyBlocks: boolean;
  /** A line comment also ends at LINE_SEPARATOR. */
  separators?: true;
}

const SPECS: Record<LexLang, LexSpec> = {
  js: { separators: true, lineComments: ["//"], blockComments: [["/*", "*/"]], quotes: ['"', "'", "`"], multiline: new Set(["`"]), raw: new Set(), hashNeedsSpace: false, hashBracketIsCode: false, rubyBlocks: false },
  go: { lineComments: ["//"], blockComments: [["/*", "*/"]], quotes: ['"', "'", "`"], multiline: new Set(["`"]), raw: new Set(["`"]), hashNeedsSpace: false, hashBracketIsCode: false, rubyBlocks: false },
  java: { lineComments: ["//"], blockComments: [["/*", "*/"]], quotes: ['"""', '"', "'"], multiline: new Set(['"""']), raw: new Set(), hashNeedsSpace: false, hashBracketIsCode: false, rubyBlocks: false },
  php: { lineComments: ["//", "#"], blockComments: [["/*", "*/"]], quotes: ['"', "'"], multiline: new Set(['"', "'"]), raw: new Set(), hashNeedsSpace: false, hashBracketIsCode: true, rubyBlocks: false },
  python: { lineComments: ["#"], blockComments: [], quotes: ['"""', "'''", '"', "'"], multiline: new Set(['"""', "'''"]), raw: new Set(), hashNeedsSpace: false, hashBracketIsCode: false, rubyBlocks: false },
  ruby: { lineComments: ["#"], blockComments: [], quotes: ['"', "'", "`"], multiline: new Set(), raw: new Set(), hashNeedsSpace: false, hashBracketIsCode: false, rubyBlocks: true },
  shell: { lineComments: ["#"], blockComments: [], quotes: ['"', "'"], multiline: new Set(['"', "'"]), raw: new Set(["'"]), hashNeedsSpace: true, hashBracketIsCode: false, rubyBlocks: false },
};

type Mode = { kind: "code" } | { kind: "block"; end: string } | { kind: "string"; quote: string } | { kind: "rubyBlock" };

/** Signs that end a line for JavaScript, and with it a comment, but not a string. Editors show them as a part of the line. */
export const LINE_SEPARATOR = /[\u2028\u2029]/;

/** Splits text into lines and lexes each one. */
export function lexLines(text: string, lang: LexLang): LexedLine[] {
  const spec = SPECS[lang];
  // A carriage return alone ends a line for JavaScript and Python too. Taken for part of the line, it hides what follows a comment.
  const lines = text.split(/\r\n|\n|\r/);
  const out: LexedLine[] = [];
  let mode: Mode = { kind: "code" };
  for (const raw of lines) {
    const r = lexLine(raw, spec, mode);
    mode = r.mode;
    out.push(r.line);
  }
  return out;
}

function lexLine(raw: string, spec: LexSpec, start: Mode): { line: LexedLine; mode: Mode } {
  const chars = raw.split("");
  const inString = new Uint8Array(raw.length);
  let mode: Mode = start;
  if (spec.rubyBlocks) {
    if (mode.kind === "rubyBlock") {
      const end = /^=end\b/.test(raw);
      return { line: blank(raw), mode: end ? { kind: "code" } : mode };
    }
    if (mode.kind === "code" && /^=begin\b/.test(raw)) return { line: blank(raw), mode: { kind: "rubyBlock" } };
  }
  let i = 0;
  while (i < raw.length) {
    if (mode.kind === "block") {
      const end = raw.indexOf(mode.end, i);
      const stop = end === -1 ? raw.length : end + mode.end.length;
      for (let k = i; k < stop; k++) chars[k] = " ";
      i = stop;
      if (end !== -1) mode = { kind: "code" };
      continue;
    }
    if (mode.kind === "string") {
      const q = mode.quote;
      if (raw[i] === "\\" && !spec.raw.has(q)) {
        inString[i] = 1;
        if (i + 1 < raw.length) inString[i + 1] = 1;
        i += 2;
        continue;
      }
      if (raw.startsWith(q, i)) {
        i += q.length;
        mode = { kind: "code" };
        continue;
      }
      inString[i] = 1;
      i++;
      continue;
    }
    const lineComment = spec.lineComments.find((c) => raw.startsWith(c, i) && commentAllowed(raw, i, c, spec));
    if (lineComment !== undefined) {
      while (i < raw.length && !(spec.separators && LINE_SEPARATOR.test(raw[i]!))) chars[i++] = " ";
      continue;
    }
    const block = spec.blockComments.find(([open]) => raw.startsWith(open, i));
    if (block) {
      for (let k = i; k < i + block[0].length; k++) chars[k] = " ";
      i += block[0].length;
      mode = { kind: "block", end: block[1] };
      continue;
    }
    const quote = spec.quotes.find((q) => raw.startsWith(q, i));
    if (quote !== undefined) {
      i += quote.length;
      mode = { kind: "string", quote };
      continue;
    }
    i++;
  }
  if (mode.kind === "string" && !spec.multiline.has(mode.quote)) mode = { kind: "code" };
  const code = chars.join("").trimEnd();
  return { line: { raw, code, inString: inString.subarray(0, code.length) }, mode };
}

function commentAllowed(raw: string, i: number, marker: string, spec: LexSpec): boolean {
  if (marker !== "#") return true;
  if (spec.hashBracketIsCode && raw[i + 1] === "[") return false;
  if (spec.hashNeedsSpace && i > 0 && !/\s/.test(raw[i - 1] ?? "")) return false;
  return true;
}

function blank(raw: string): LexedLine {
  return { raw, code: "", inString: new Uint8Array(0) };
}

/**
 * Finds the first match of a global regular expression in `line.code` whose
 * start lies outside any string literal.
 */
export function matchInCode(re: RegExp, line: LexedLine): RegExpExecArray | null {
  const g = re.global ? re : new RegExp(re.source, re.flags + "g");
  g.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = g.exec(line.code)) !== null) {
    if (line.inString[m.index] !== 1) return m;
    if (m[0].length === 0) g.lastIndex++;
  }
  return null;
}
