// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Judges what an interpolated SQL string inserts. Placeholders cannot bind
// table or column names, so code that inserts only identifiers is common and
// often safe, but it is not proof of safety: the finding stays, and gets a
// lower rating only when the name does not come from outside. Where a name
// comes from is read from this file alone; when it cannot be told and the file
// handles requests, the rating stays high.

import type { Adjustment, MatchContext } from "./rule.js";

const NAME = String.raw`["\x60[]?[\w$.*]+["\x60\]]?`;
/** Text before a placeholder that sits where a table or column name goes. */
const BEFORE_IDENTIFIER = new RegExp(
  String.raw`(?:\b(?:FROM|JOIN|INTO|UPDATE|TABLE|EXISTS|TRUNCATE)\s+|\b(?:SELECT|DISTINCT|ORDER\s+BY|GROUP\s+BY)\s+(?:${NAME}(?:\s+(?:ASC|DESC|AS\s+\w+))?\s*,\s*)*|\bINTO\s+${NAME}\s*\(\s*(?:${NAME}\s*,\s*)*|[\w"\x60\]]\.)["\x60[]?$`,
  "i",
);
/** A column name in a condition or assignment: the operator follows the placeholder. */
const BEFORE_COLUMN = /\b(?:WHERE|AND|OR|SET|ON|BY)\s+(?:[^'"]*,\s*)?["\x60[]?$/i;
const AFTER_COLUMN = /^["\x60\]]?\s*(?:=|<|>|!=|\bIN\b|\bIS\b|\bLIKE\b)/i;
/** Names that say the value is request or caller input, in any language the rules cover. */
const OUTSIDE = /\b(?:req|request|ctx|params?|query|body|headers|cookies|args|kwargs|argv|environ|env|form|input|payload|event|user_?input)\b|input\s*\(|searchParams/i;

interface Placeholder {
  before: string;
  expr: string;
  after: string;
}

function indexOfClose(s: string, from: number): number {
  let depth = 1;
  for (let i = from; i < s.length; i++) {
    if (s[i] === "{") depth++;
    else if (s[i] === "}" && --depth === 0) return i;
  }
  return -1;
}

/** Splits an interpolated string body into placeholders with the static text around them. */
function placeholders(body: string, open: "{" | "${"): Placeholder[] | null {
  const out: Placeholder[] = [];
  let before = "";
  let i = 0;
  while (i < body.length) {
    if (open === "{" && (body.startsWith("{{", i) || body.startsWith("}}", i))) {
      before += body[i];
      i += 2;
      continue;
    }
    if (!body.startsWith(open, i)) {
      before += body[i++];
      continue;
    }
    const end = indexOfClose(body, i + open.length);
    if (end === -1) return null;
    out.push({ before, expr: body.slice(i + open.length, end).trim(), after: body.slice(end + 1) });
    before += "x";
    i = end + 1;
  }
  return out;
}

/** True when `before` ends inside a quoted value. An identifier may be quoted, but then nothing else is inside its quotes yet. */
function insideValue(before: string): boolean {
  let quote = "";
  let start = 0;
  for (let i = 0; i < before.length; i++) {
    const c = before[i]!;
    if (c === "\\") i++;
    else if (quote === "" && (c === "'" || c === '"')) {
      quote = c;
      start = i + 1;
    } else if (c === quote) quote = "";
  }
  return quote === "'" || (quote === '"' && start < before.length);
}

function isIdentifierSlot(p: Placeholder): boolean {
  if (insideValue(p.before)) return false;
  if (BEFORE_IDENTIFIER.test(p.before)) return true;
  return BEFORE_COLUMN.test(p.before) && AFTER_COLUMN.test(p.after);
}

const PY_LITERAL = String.raw`[rRbBuU]?(?:"[^"\\\n]*"|'[^'\\\n]*')`;
const PY_LITERAL_LIST = String.raw`[([{]\s*${PY_LITERAL}\s*(?:,\s*${PY_LITERAL}\s*)*,?\s*[)\]}]`;

const MAX_TAIL = 4000;
const MAX_FILE = 200_000;
const MAX_LINE = 2000;
const MAX_VALUE = 600;
const MAX_HOPS = 4;

/** The file handles requests, so a name of unknown origin can be request input. */
const REQUESTS =
  /\b(?:req|[Rr]equest)\b\s*[.[:,)]|\b(?:ctx|event)\.(?:query|params|request|req|body|queryStringParameters|pathParameters)\b|searchParams|@\w+\.(?:get|post|put|patch|delete|route|api_route|websocket)\b|\b(?:FastAPI|APIRouter|Flask|Blueprint|express|[Ff]astify|Koa|Hono)\s*\(|\b(?:NextRequest|IncomingMessage|lambda_handler)\b/;

type Origin = "outside" | "inside" | "unknown";

/** What this module knows about one file: its code without comments and string contents, and the names of all parameters. */
interface Source {
  text: string;
  py: boolean;
  usable: boolean;
  code: string;
  requests: boolean;
  params: Set<string>;
  origins: Map<string, Origin>;
  literal: Map<string, boolean>;
}
let memo: Source | undefined;

function sourceOf(text: string, py: boolean): Source {
  if (memo && memo.text === text && memo.py === py) return memo;
  const usable = text.length <= MAX_FILE && !text.split("\n").some((l) => l.length > MAX_LINE);
  const code = usable ? blank(text, py) : "";
  memo = { text, py, usable, code, requests: REQUESTS.test(code), params: parameters(code, py), origins: new Map(), literal: new Map() };
  return memo;
}

/** Same length and line breaks, with comments and the contents of strings blanked. What a string interpolates is code and stays. */
function blank(text: string, py: boolean): string {
  const re = py
    ? /"""[\s\S]*?"""|\x27\x27\x27[\s\S]*?\x27\x27\x27|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|#[^\n]*/g
    : /"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\x60(?:[^\x60\\]|\\[\s\S])*\x60|\/\/[^\n]*|\/\*[\s\S]*?\*\//g;
  const spaces = (s: string): string => s.replace(/[^\n]/g, " ");
  return text.replace(re, (m, at: number) => {
    if (!/^["'\x60]/.test(m)) return spaces(m);
    const body = m.slice(1, -1);
    const interpolated = py ? /[fF][rR]?$/.test(text.slice(Math.max(0, at - 2), at)) : m.startsWith("\x60");
    return '"' + (interpolated ? body.replace(/\{[^{}]*\}|[^{}\n]|[{}]/g, (x) => (x.length > 1 ? x : " ")) : spaces(body)) + '"';
  });
}

/** Every identifier inside a parameter list, found by matching parentheses. Defaults and annotations are included, which errs towards not lowering. */
function parameters(code: string, py: boolean): Set<string> {
  const out = new Set<string>();
  const add = (from: number, to: number): void => {
    for (const m of code.slice(from, to).matchAll(/[A-Za-z_$][\w$]*/g)) out.add(m[0]);
  };
  const open: number[] = [];
  for (let i = 0; i < code.length; i++) {
    if (code[i] === "(") open.push(i);
    else if (code[i] === ")" && open.length > 0) {
      const from = open.pop()!;
      const head = code.slice(Math.max(0, from - 80), from);
      const isList = py ? /\bdef\s+\w+\s*(?:\[[^\]]*\])?\s*$/.test(head) : /^\s*(?::[^{;=]{0,200})?(?:=>|\{)/.test(code.slice(i + 1, i + 220)) && !/\b(?:if|for|while|switch|with)\s*$/.test(head);
      if (isList) add(from, i);
    }
  }
  for (const m of code.matchAll(py ? /\blambda\b([^:\n]*):/g : /([A-Za-z_$][\w$]*)\s*=>/g)) add(m.index, m.index + m[0].length);
  return out;
}

/** The end of the expression that starts at `from`: a line break, ";" or closing bracket outside all brackets. */
function valueAt(code: string, from: number): string {
  let depth = 0;
  let i = from;
  for (; i < code.length && i - from < MAX_VALUE; i++) {
    const c = code[i]!;
    if ("([{".includes(c)) depth++;
    else if (")]}".includes(c) && --depth < 0) break;
    else if (depth === 0 && (c === ";" || (c === "\n" && code.slice(from, i).trim() !== ""))) break;
  }
  return code.slice(from, i);
}

/** The expressions this file binds a name (or a path such as "self.table") to. */
function bindings(src: Source, name: string): string[] {
  const n = name.replace(/[$.]/g, "\\$&");
  const id = String.raw`(?<![\w$.])${n}(?![\w$])`;
  const forms = [
    String.raw`${id}[ \t]*(?::[^=\n]{1,80})?(?:[-+*/|&%?]{1,2}|:)?=(?![=>])`,
    String.raw`[{[][^{}[\]]{0,400}?${id}[^{}[\]]{0,400}?[}\]][\s}\]]*(?::[^=\n]{1,80})?=(?![=>])`,
    String.raw`(?:^|\n)[ \t]*[\w$, \t()*]{0,200}?${id}[\w$, \t()*]{0,200}=(?![=>])`,
    String.raw`\bfor\b[^\n]{0,100}?${id}[^\n]{0,100}?\s(?:in|of)\s`,
  ];
  const out = new Set<string>();
  for (const f of forms) for (const m of src.code.matchAll(new RegExp(f, "g"))) out.add(valueAt(src.code, m.index + m[0].length));
  if (new RegExp(String.raw`\b(?:as|import|global|nonlocal)\s+${n}(?![\w$])`).test(src.code)) out.add("imported()");
  return [...out];
}

function fromOutside(expr: string): boolean {
  // A database call named "query" is not request input.
  return OUTSIDE.test(expr.replace(/\.query\s*\(/g, "("));
}

const WORDS = new Set(["if", "else", "for", "in", "of", "and", "or", "not", "new", "await", "typeof", "as", "const", "True", "False", "None", "true", "false", "null", "undefined"]);

/** Where the names in an expression come from: "inside" when they all lead to literals, "outside" when any leads to request or caller input. */
function originOf(src: Source, expr: string, hops: number): Origin {
  if (fromOutside(expr)) return "outside";
  let result: Origin = "inside";
  for (const m of expr.matchAll(/(?<![\w$.])[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*(?![\w$"])/g)) {
    if (WORDS.has(m[0])) continue;
    const root = m[0].split(".")[0]!;
    for (const name of new Set([m[0], root])) {
      const o = nameOrigin(src, name, hops);
      if (o === "outside") return "outside";
      if (o === "unknown" && name === root) result = "unknown";
    }
  }
  return result;
}

function nameOrigin(src: Source, name: string, hops: number): Origin {
  const known = src.origins.get(name);
  if (known) return known;
  if (hops === 0) return "unknown";
  // Stands while the name's own bindings are read, so a cycle ends.
  src.origins.set(name, "unknown");
  const bound = bindings(src, name);
  let result: Origin = bound.length === 0 || src.params.has(name) ? "unknown" : "inside";
  for (const b of bound) {
    const o = originOf(src, b, hops - 1);
    if (o === "outside") {
      result = "outside";
      break;
    }
    if (o === "unknown") result = "unknown";
  }
  src.origins.set(name, result);
  return result;
}

function boundToLiterals(name: string, src: Source): boolean {
  let known = src.literal.get(name);
  if (known === undefined) {
    known = onlyLiteralBindings(name, src);
    src.literal.set(name, known);
  }
  return known;
}

/** True when every binding of a Python name in the file is a string literal or a loop over string literals. */
function onlyLiteralBindings(name: string, src: Source): boolean {
  if (!/^[A-Za-z_]\w*$/.test(name) || src.params.has(name)) return false;
  const lit = new RegExp(String.raw`(?:\bfor\s+${name}\s+in\s+${PY_LITERAL_LIST}|(?:^|\n)[ \t]*${name}\s*=(?!=)\s*${PY_LITERAL}(?:\s+if\s+[^\n]+?\s+else\s+${PY_LITERAL})?[ \t]*(?=\n|$|#))`, "g");
  const rest = src.text.replace(lit, " ");
  if (rest === src.text) return false;
  // Any other way to bind the name: assignment, loop, import, with, tuple target. Parameters were looked at above.
  const other = new RegExp(String.raw`(?<![\w.])${name}\s*(?::[^=\n]+)?(?:[-+*/|&%]|:)?=(?!=)|\bfor\s+[^:\n]*?\b${name}\b[^:\n]*?\sin\s|\b(?:as|import|global|nonlocal)\s+${name}\b|(?:^|\n)[ \t]*[(\w, \t]*\b${name}\s*,[^=\n]*=(?!=)|(?:^|\n)[ \t]*[(\w \t]+,[^=\n]*\b${name}\b[^=\n]*=(?!=)`);
  return !other.test(rest);
}

/** Lowers a SQL finding when everything inserted is an identifier. */
export function adjustSqlFinding(m: MatchContext): Adjustment | null {
  if (m.tail.length > MAX_TAIL) return null;
  const py = /^\.\w+\s*\(\s*[fF][rR]?(["'])((?:(?!\1).)*)\1/.exec(m.tail);
  const js = py ? null : /^\.[\w$]+\s*\(\s*\x60([^\x60]*)\x60/.exec(m.tail);
  if (!py && !js) return null;
  // Text glued on after the string is not judged here.
  if (/^\s*(?:\+|%|\.format)/.test(m.tail.slice((py ?? js)![0].length))) return null;
  const found = py ? placeholders(py[2]!, "{") : placeholders(js![1]!, "${");
  if (!found || found.length === 0) return null;
  if (!found.every((p) => isIdentifierSlot(p) && !OUTSIDE.test(p.expr))) return null;
  const src = sourceOf(m.text, py !== null);
  if (!src.usable) return null;
  if (py && found.every((p) => boundToLiterals(p.expr, src))) {
    return { severity: "low", confidence: 0.3, note: "Rated low because only table or column names are inserted and each comes from string literals in this file." };
  }
  for (const p of found) {
    const origin = originOf(src, blank(p.expr, src.py), MAX_HOPS);
    if (origin === "outside" || (origin === "unknown" && src.requests)) return null;
  }
  return { severity: "medium", confidence: 0.45, note: "Rated medium because only table or column names are inserted and none visibly comes from a request. Placeholders cannot bind those, so check each name against a fixed list." };
}
