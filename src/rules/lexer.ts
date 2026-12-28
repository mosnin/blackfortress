// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A small, forgiving line lexer. It removes comments (line and block) and
// records which characters sit inside string literals, so rules can ignore
// code that only appears in comments or inside strings. It is not a parser,
// but it knows where a quote or a comment sign means nothing: in a regular
// expression, in the text of JSX and in the HTML around PHP. Taken for the
// start of a string or a comment, such a sign would hide the code behind it.
// The text of such a place stays in `code`. It counts as a string only where the
// guess is certain, in the HTML around PHP and in most regular expressions of
// Ruby, so that a wrong guess hides nothing either. Of heredocs only the end is
// known, and only in PHP.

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
  /** Quotes whose strings may span lines. Another one that is not closed on its line starts no string. */
  multiline: Set<string>;
  /** Quotes inside which a backslash does not escape. */
  raw: Set<string>;
  /** `#` starts a comment only at line start or after whitespace (shell). */
  hashNeedsSpace: boolean;
  /** `#[` is an attribute, not a comment (PHP 8). */
  hashBracketIsCode: boolean;
  /** `=begin` / `=end` block comments (Ruby). */
  rubyBlocks: boolean;
  /** What ends a line comment before the line does. */
  commentEnd?: RegExp;
  /** All strings may span lines, but each line is read on its own: an open one ends with its line (Ruby). */
  openStrings?: true;
  /** The language has regular expression literals, and one can stand behind these words. Behind another word a slash divides. */
  beforeRegex?: Set<string>;
}

/** Signs that end a line for JavaScript, and with it a comment, but not a string. Editors show them as a part of the line. */
export const LINE_SEPARATOR = /[\u2028\u2029]/;

const words = (list: string): Set<string> => new Set(list.split(" "));

const SPECS: Record<LexLang, LexSpec> = {
  js: { commentEnd: LINE_SEPARATOR, beforeRegex: words("await case default delete do else extends in instanceof new of return throw typeof void yield"), lineComments: ["//"], blockComments: [["/*", "*/"]], quotes: ['"', "'", "`"], multiline: new Set(["`"]), raw: new Set(), hashNeedsSpace: false, hashBracketIsCode: false, rubyBlocks: false },
  go: { lineComments: ["//"], blockComments: [["/*", "*/"]], quotes: ['"', "'", "`"], multiline: new Set(["`"]), raw: new Set(["`"]), hashNeedsSpace: false, hashBracketIsCode: false, rubyBlocks: false },
  java: { lineComments: ["//"], blockComments: [["/*", "*/"]], quotes: ['"""', '"', "'"], multiline: new Set(['"""']), raw: new Set(), hashNeedsSpace: false, hashBracketIsCode: false, rubyBlocks: false },
  php: { commentEnd: /\?>/, lineComments: ["//", "#"], blockComments: [["/*", "*/"]], quotes: ['"', "'"], multiline: new Set(['"', "'"]), raw: new Set(), hashNeedsSpace: false, hashBracketIsCode: true, rubyBlocks: false },
  python: { lineComments: ["#"], blockComments: [], quotes: ['"""', "'''", '"', "'"], multiline: new Set(['"""', "'''"]), raw: new Set(), hashNeedsSpace: false, hashBracketIsCode: false, rubyBlocks: false },
  ruby: { openStrings: true, beforeRegex: words("and case do else elsif if in not or return then unless until when while"), lineComments: ["#"], blockComments: [], quotes: ['"', "'", "`"], multiline: new Set(), raw: new Set(), hashNeedsSpace: false, hashBracketIsCode: false, rubyBlocks: true },
  shell: { lineComments: ["#"], blockComments: [], quotes: ['"', "'"], multiline: new Set(['"', "'"]), raw: new Set(["'"]), hashNeedsSpace: true, hashBracketIsCode: false, rubyBlocks: false },
};

/** `html` stands around PHP. `attribute`: a string in a tag of JSX, which may span lines and has no escapes. */
type Mode = { kind: "code" } | { kind: "block"; end: string } | { kind: "string"; quote: string; attribute?: boolean } | { kind: "rubyBlock" } | { kind: "html" };

/**
 * What is open in JavaScript: a bracket, `${` in a template, a tag of JSX, the
 * text of an element, or type arguments in a tag. `value`: what the bracket
 * closes is a value, so that a slash behind it divides.
 */
interface Open {
  what: "(" | "{" | "${" | "tag" | "closing tag" | "types" | "text";
  value: boolean;
}

interface State {
  lang: LexLang;
  spec: LexSpec;
  jsx: boolean;
  mode: Mode;
  /** Innermost last. */
  open: Open[];
  /** The last word or sign, and whether an expression can end with it. */
  last: string;
  value: boolean;
  /** What ends the heredoc that is open (PHP). */
  heredoc?: string;
}

/** Splits text into lines and lexes each one. `jsx`: whether a tag can stand where JavaScript has an expression. */
export function lexLines(text: string, lang: LexLang, jsx = true): LexedLine[] {
  const s: State = { lang, spec: SPECS[lang], jsx, mode: { kind: lang === "php" ? "html" : "code" }, open: [], last: "", value: false };
  // A carriage return alone ends a line for JavaScript and Python too. Taken for part of the line, it hides what follows a comment.
  return text.split(/\r\n|\n|\r/).map((raw) => lexLine(raw, s));
}

/** What means nothing in a language without regular expressions. */
const PLAIN = /[^'"`#/?]+/y;
const WORD = /\d[\w.]*|[\w$\u00aa-\u1fff\u2070-\uffff]+/y;
const PHP_OPEN = /<\?(?!xml(?:\s|$))(?:php|=)?/gi;
const HEREDOC = /(?<!<)<<<[ \t]*(["']?)([\w\x80-\uffff]+)\1$/;
const JSX_SIGN = /[{}<]/g;
/** How often a line is searched for the end of a regular expression in vain, which keeps the work linear. */
const MAX_VAIN = 20;

/** Where the first match at or after `i` starts, or the length of the text. */
function indexOf(re: RegExp, text: string, i: number): number {
  re.lastIndex = i;
  return re.exec(text)?.index ?? text.length;
}

function lengthAt(re: RegExp, text: string, i: number): number {
  re.lastIndex = i;
  return re.test(text) ? re.lastIndex - i : 0;
}

function lexLine(raw: string, s: State): LexedLine {
  const { spec } = s;
  if (spec.rubyBlocks) {
    if (s.mode.kind === "rubyBlock") {
      if (/^=end\b/.test(raw)) s.mode = { kind: "code" };
      return blank(raw);
    }
    if (/^=begin\b/.test(raw)) {
      s.mode = { kind: "rubyBlock" };
      return blank(raw);
    }
    s.value = false;
  }
  if (s.heredoc !== undefined) {
    const text = raw.trimStart();
    if (text.startsWith(s.heredoc) && !/[\w\x80-\uffff]/.test(text[s.heredoc.length] ?? "")) {
      s.heredoc = undefined;
      s.mode = { kind: "code" };
    }
  }
  const inString = new Uint8Array(raw.length);
  let chars: string[] | undefined;
  const erase = (from: number, to: number): number => {
    chars ??= raw.split("");
    for (let k = from; k < to; k++) chars[k] = " ";
    return to;
  };
  /** Quotes that are not closed on this line. Those that follow have a backslash in front, or they would close it. */
  let loose = "";
  let vain = 0;
  let escapedEnd = false;
  let i = 0;
  while (i < raw.length) {
    const { mode } = s;
    if (mode.kind === "block") {
      const end = raw.indexOf(mode.end, i);
      i = erase(i, end === -1 ? raw.length : end + mode.end.length);
      if (end !== -1) s.mode = { kind: "code" };
      continue;
    }
    if (mode.kind === "html") {
      // Left as it is: Laravel's templates (.blade.php) have code here, without a tag in front.
      i = indexOf(PHP_OPEN, raw, i);
      if (i === raw.length) break;
      i = PHP_OPEN.lastIndex;
      s.mode = { kind: "code" };
      continue;
    }
    if (mode.kind === "string") {
      const { quote, attribute } = mode;
      const end = stringEnd(raw, i, quote, !attribute && !spec.raw.has(quote), s.lang === "js" && quote === "`");
      escapedEnd = end > raw.length;
      if (end === raw.length && !spansLines(mode, spec) && !spec.openStrings) {
        loose += quote;
        s.mode = { kind: "code" };
        continue;
      }
      inString.fill(1, i, end);
      i = end;
      if (i >= raw.length) break;
      s.mode = { kind: "code" };
      if (raw.startsWith(quote, i)) {
        i += quote.length;
        s.value = true;
        s.last = quote;
      } else {
        i += 2;
        enter(s, "${", false);
      }
      continue;
    }
    const top = s.open.at(-1)?.what;
    if (top === "text") {
      i = indexOf(JSX_SIGN, raw, i);
      if (i < raw.length) i += textSign(s, raw, i);
      continue;
    }
    const plain = spec.beforeRegex ? word(s, raw, i) : lengthAt(PLAIN, raw, i);
    if (plain > 0) {
      i += plain;
      continue;
    }
    if (spec.lineComments.some((m) => raw.startsWith(m, i) && commentAllowed(raw, i, m, spec))) {
      const end = spec.commentEnd ? raw.slice(i).search(spec.commentEnd) : -1;
      i = erase(i, end === -1 ? raw.length : i + end);
      continue;
    }
    const block = spec.blockComments.find(([open]) => raw.startsWith(open, i));
    if (block) {
      i = erase(i, i + block[0].length);
      s.mode = { kind: "block", end: block[1] };
      continue;
    }
    const quote = spec.quotes.find((q) => raw.startsWith(q, i));
    const inTag = top === "tag" || top === "closing tag" || top === "types";
    if (quote !== undefined && !loose.includes(quote)) {
      i += quote.length;
      s.mode = { kind: "string", quote, attribute: inTag };
    } else if (inTag) {
      i += tagSign(s, raw, i);
    } else if (spec.beforeRegex) {
      const end = vain < MAX_VAIN && regexCanStart(s, raw, i) ? regexEnd(raw, i, s) : undefined;
      if (end === -1) vain++;
      if (end !== undefined && end > 0) {
        // A quote in it is none, also for a rule that looks for one.
        if (s.lang === "ruby" && regexIsCertain(s, raw, i, end)) markPattern(raw, i, end, inString);
        else for (let k = i; k < end; k++) if (spec.quotes.includes(raw[k]!)) inString[k] = 1;
        i = end;
        s.value = true;
        s.last = "/";
      } else i += sign(s, raw, i);
    } else if (s.lang === "php" && s.heredoc === undefined && raw.startsWith("?>", i)) {
      i += 2;
      s.mode = { kind: "html" };
    } else i++;
  }
  if (s.mode.kind === "string" && !escapedEnd && !spansLines(s.mode, spec)) s.mode = { kind: "code" };
  const code = (chars?.join("") ?? raw).trimEnd();
  if (s.lang === "php" && s.heredoc === undefined) {
    const start = HEREDOC.exec(code);
    if (start !== null && inString[start.index] !== 1) s.heredoc = start[2];
  }
  return { raw, code, inString: inString.subarray(0, code.length) };
}

const spansLines = (string: { quote: string; attribute?: boolean }, spec: LexSpec): boolean => string.attribute === true || spec.multiline.has(string.quote);

/** Where a string ends that goes on at `i`, or a `${` in it starts. The length of the text when neither is there, and one more when the end of the line is escaped. */
function stringEnd(raw: string, i: number, quote: string, escapes: boolean, template: boolean): number {
  while (i < raw.length) {
    if (escapes && raw[i] === "\\") i += 2;
    else if (raw.startsWith(quote, i) || (template && raw.startsWith("${", i))) return i;
    else i++;
  }
  return i;
}

/** Reads white space and at most one word at `i`, and gives the number of characters. */
function word(s: State, raw: string, i: number): number {
  let at = i;
  while (raw[at] === " " || raw[at] === "\t") at++;
  let n = lengthAt(WORD, raw, at);
  if (n > 0) {
    // The name of a method in Ruby can end with one of these: `empty?`.
    if (s.lang === "ruby" && /[?!]/.test(raw[at + n] ?? "") && raw[at + n + 1] !== "=") n++;
    const w = raw.slice(at, at + n);
    // The name of a member can be any word.
    const member = s.last === "." || s.last === "@";
    s.value = member || !s.spec.beforeRegex!.has(w);
    s.last = member ? s.last + w : w;
  }
  return at + n - i;
}

function enter(s: State, what: Open["what"], value: boolean): void {
  s.open.push({ what, value });
  s.value = false;
  s.last = what;
}

/** Closes the nearest brace, and with it what was left open inside. */
function closeBrace(s: State): void {
  let o = s.open.pop();
  while (o !== undefined && o.what !== "{" && o.what !== "${") o = s.open.pop();
  if (o?.what === "${") s.mode = { kind: "string", quote: "`" };
  s.value = o?.value ?? false;
  s.last = "}";
}

/** Words whose parentheses are no value. */
const CONDITION = words("if while for with");
/** Words and signs with a block behind them, and no object. */
const BEFORE_BLOCK = new Set(["", ";", "{", "}", ">", "else", "do"]);

/** Reads a sign of code at `i`, and gives the number of characters. */
function sign(s: State, raw: string, i: number): number {
  const c = raw[i]!;
  if (s.lang === "js") {
    // Counting up or down, and the "!" behind a value in TypeScript.
    if ((c === "+" || c === "-") && raw[i + 1] === c) return 2;
    if (c === "!" && s.value && raw[i + 1] !== "=" && /\S/.test(raw[i - 1] ?? " ")) return 1;
    if (c === "(") {
      enter(s, "(", !CONDITION.has(s.last));
      return 1;
    }
    if (c === "{") {
      enter(s, "{", !s.value && !BEFORE_BLOCK.has(s.last));
      return 1;
    }
    if (c === "}") {
      closeBrace(s);
      return 1;
    }
    if (c === "<" && s.jsx && !s.value && /[A-Za-z_$>]/.test(raw[i + 1] ?? "") && !TYPE_PARAMETERS.test(raw.slice(i, i + 200))) {
      enter(s, "tag", true);
      return 1;
    }
  }
  s.value = c === ")" || c === "]" || c === "}";
  if (c === ")" && s.open.at(-1)?.what === "(") s.value = s.open.pop()!.value;
  s.last = c;
  return 1;
}

/** `<T,>(x: T) => x` and `<T extends U>(x: T): T` are functions in TypeScript and no tags. */
const TYPE_PARAMETERS = /^<(?:const\s+)?[A-Za-z_$][\w$]*(?:\s*[,=]|\s+extends\b(?!\s*[=/>])|>\s*\((?:\s*$|.*(?:=>|\)\s*:)))/;

/** Reads a sign in the text of an element. */
function textSign(s: State, raw: string, i: number): number {
  if (raw[i] === "{") enter(s, "{", true);
  // It cannot stand there, so this was no text.
  else if (raw[i] === "}") closeBrace(s);
  else if (raw[i + 1] === "/") enter(s, "closing tag", true);
  else if (/[A-Za-z_$>]/.test(raw[i + 1] ?? "")) enter(s, "tag", true);
  return 1;
}

/** Reads a sign in a tag. */
function tagSign(s: State, raw: string, i: number): number {
  const c = raw[i];
  const top = s.open.at(-1)!;
  if (c === "{") enter(s, "{", true);
  else if (c === "}") closeBrace(s);
  else if (c === "<") enter(s, "types", true);
  else if (c === ">" && raw[i - 1] !== "=") {
    if (top.what === "tag" && raw[i - 1] !== "/") {
      top.what = "text";
      return 1;
    }
    s.open.pop();
    if (top.what === "closing tag" && s.open.at(-1)?.what === "text") s.open.pop();
    s.value = true;
    s.last = ">";
  }
  return 1;
}

/** Whether a slash, or `%r` in Ruby, can start a regular expression and is no division. */
function regexCanStart(s: State, raw: string, i: number): boolean {
  if (s.lang === "ruby") {
    // The end of a tag in a text, the character `?/` and the symbol `:/`.
    if (/(?:[<?]|(?<!\w):)$/.test(raw.slice(Math.max(0, i - 2), i))) return false;
    // An argument without parentheses: `split /,/`. A variable and a number take none.
    const argument = /^[^@$\d]/.test(s.last) && /[\w?!]$/.test(s.last) && /\s/.test(raw[i - 1] ?? "");
    if (raw[i] === "%") return /^%r[^\w\s]/.test(raw.slice(i, i + 3)) && (!s.value || argument);
    return raw[i] === "/" && (!s.value || (argument && !/[\s=]/.test(raw[i + 1] ?? " ")));
  }
  return raw[i] === "/" && !s.value;
}

const CLOSING: Record<string, string> = { "{": "}", "(": ")", "[": "]", "<": ">" };

/** The end of the regular expression that starts at `i`, or -1 when it has none on this line. */
function regexEnd(raw: string, i: number, { lang, value }: State): number {
  const start = raw[i] === "%" ? i + 2 : i;
  const open = raw[start]!;
  const close = CLOSING[open] ?? open;
  let inClass = false;
  let depth = 0;
  /** Braces that are open in Ruby code between "#{" and "}". */
  let braces = 0;
  for (let k = start + 1; k < raw.length; k++) {
    const c = raw[k];
    if (c === "\\") k++;
    // Behind a value it is an argument, or two divisions. Those are more likely to have the end of a statement between them.
    else if (value && c === ";") return -1;
    else if (lang === "js" && (inClass ? c === "]" : c === "[")) inClass = !inClass;
    else if (inClass) continue;
    else if (braces > 0) braces += c === "{" ? 1 : c === "}" ? -1 : 0;
    else if (lang === "ruby" && c === "#" && raw[k + 1] === "{") {
      braces = 1;
      k++;
    } else if (c === close && depth-- === 0) {
      if (lang === "ruby" && !bracketsMatch(raw, start + 1, k)) return -1;
      // In Ruby the rest of a path ("a /b if `c > /tmp/x`") is no flag.
      const flags = (lang === "ruby" ? /^[eimnosux]*(?![\w$])/ : /^[a-z]*(?![\w$])/).exec(raw.slice(k + 1, k + 20));
      return flags ? k + 1 + flags[0].length : -1;
    } else if (c === open) depth++;
  }
  return -1;
}

/** Where the code ends whose "#{" is at `i`, or `end`. */
function codeEnd(raw: string, i: number, end: number): number {
  let k = i + 2;
  for (let braces = 1; k < end && braces > 0; k++) braces += raw[k] === "{" ? 1 : raw[k] === "}" ? -1 : 0;
  return k;
}

/**
 * Whether the parentheses in a pattern of Ruby match, as they have to. In
 * `%(a, /b); c("d/e")` they do not, so there is none. `all`: the other brackets
 * too, which a pattern can have alone.
 */
function bracketsMatch(raw: string, i: number, end: number, all = false): boolean {
  let parens = 0;
  let braces = 0;
  let classes = 0;
  for (let k = i; k < end; k++) {
    const c = raw[k];
    if (c === "\\") k++;
    else if (c === "#" && raw[k + 1] === "{") k = codeEnd(raw, k, end) - 1;
    else if (c === "[") {
      classes++;
      // A bracket that closes nothing yet is a character of the class.
      if (raw[k + 1] === "^") k++;
      if (raw[k + 1] === "]") k++;
    } else if (classes > 0) classes -= c === "]" ? 1 : 0;
    else if (c === "(") parens++;
    else if (c === ")" && --parens < 0) return false;
    else if (c === "{") braces++;
    else if (all && (c === "]" || (c === "}" && --braces < 0))) return false;
  }
  return parens === 0 && (!all || (braces === 0 && classes === 0));
}

/** Whether what stands at `i` can be nothing but a regular expression: behind one of these signs, or behind a word that is no value. */
function regexIsCertain(s: State, raw: string, i: number, end: number): boolean {
  let k = i - 1;
  while (raw[k] === " " || raw[k] === "\t") k--;
  const sign = /[\w(,=~[{|&]/.test(raw[k] ?? "") || raw.startsWith("=>", k - 1) || (raw[k] === ":" && k < i - 1);
  return !s.value && sign && bracketsMatch(raw, ...patternIn(raw, i, end), true);
}

/** Where the text of a pattern starts and ends, without what stands around it. */
function patternIn(raw: string, i: number, end: number): [number, number] {
  const start = i + (raw[i] === "%" ? 3 : 1);
  return [start, raw.lastIndexOf(CLOSING[raw[start - 1]!] ?? raw[start - 1]!, end - 1)];
}

/** Marks the text of a pattern of Ruby like that of a string, but not the code in its "#{}". */
function markPattern(raw: string, i: number, end: number, inString: Uint8Array): void {
  const [start, stop] = patternIn(raw, i, end);
  for (let k = start; k < stop; k++) {
    if (raw[k] === "\\") inString[k++] = 1;
    else if (raw[k] === "#" && raw[k + 1] === "{") {
      k = codeEnd(raw, k, stop) - 1;
      continue;
    }
    inString[k] = 1;
  }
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
