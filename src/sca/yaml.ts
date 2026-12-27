// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A small, safe reader for the YAML subset that lockfiles use (pnpm-lock.yaml,
// yarn berry yarn.lock). Supported: block mappings, block sequences, plain,
// single and double quoted scalars, flow mappings and flow sequences on one
// line, literal and folded block scalars (kept as text), comments and the
// document marker. Not supported on purpose: anchors, aliases, tags, merge
// keys, multi-document streams and multi-line flow collections. Every scalar
// stays a string (or null for an empty value); nothing is ever evaluated.

export type YamlValue = string | null | YamlValue[] | YamlMap;
export interface YamlMap {
  [key: string]: YamlValue;
}

export class YamlError extends Error {}

interface Line {
  indent: number;
  text: string;
  no: number;
}

const MAX_DEPTH = 64;

export function parseYaml(source: string): YamlValue {
  const lines = toLines(source);
  if (lines.length === 0) return null;
  const state = { lines, i: 0 };
  skipBlank(state);
  const first = lines[state.i];
  if (!first) return null;
  const value = parseBlock(state, first.indent, 0);
  skipBlank(state);
  if (state.i < lines.length) {
    const l = lines[state.i]!;
    throw new YamlError(`line ${l.no}: unexpected indentation`);
  }
  return value;
}

function toLines(source: string): Line[] {
  const out: Line[] = [];
  const raw = source.replace(/^\uFEFF/, "").split(/\r\n|\n|\r/);
  let ended = false;
  for (let n = 0; n < raw.length; n++) {
    const full = raw[n]!;
    if (/^[ \t]*$/.test(full)) {
      out.push({ indent: -1, text: "", no: n + 1 });
      continue;
    }
    const indent = full.length - full.trimStart().length;
    const before = full.slice(0, indent);
    if (before.includes("\t")) throw new YamlError(`line ${n + 1}: tabs are not allowed in indentation`);
    if (/[^ ]/.test(before)) throw new YamlError(`line ${n + 1}: only spaces are allowed in indentation`);
    const text = stripComment(full.slice(indent)).trimEnd();
    if (text === "" ) {
      out.push({ indent: -1, text: "", no: n + 1 });
      continue;
    }
    if (indent === 0 && (text === "---" || text === "...")) {
      // Reading a second document into the first would overwrite its keys.
      if (ended || (text === "---" && out.some((l) => l.indent >= 0))) throw new YamlError(`line ${n + 1}: more than one document`);
      ended = text === "...";
      continue;
    }
    if (ended) throw new YamlError(`line ${n + 1}: more than one document`);
    out.push({ indent, text, no: n + 1 });
  }
  // Blank lines matter only inside block scalars; keep them there, drop the rest.
  return out;
}

/** Removes a trailing comment: '#' at the start or after whitespace, outside quotes. */
export function stripComment(s: string): string {
  let quote: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (quote) {
      if (quote === "'" && c === "'" && s[i + 1] === "'") {
        i++;
        continue;
      }
      if (quote === '"' && c === "\\") {
        i++;
        continue;
      }
      if (c === quote) quote = null;
      continue;
    }
    if ((c === '"' || c === "'") && (i === 0 || /[\s:[{,]/.test(s[i - 1]!))) quote = c;
    else if (c === "#" && (i === 0 || s[i - 1] === " " || s[i - 1] === "\t")) return s.slice(0, i);
  }
  return s;
}

interface State {
  lines: Line[];
  i: number;
}

function skipBlank(st: State): void {
  while (st.i < st.lines.length && st.lines[st.i]!.indent < 0) st.i++;
}

function parseBlock(st: State, indent: number, depth: number): YamlValue {
  if (depth > MAX_DEPTH) throw new YamlError("nesting too deep");
  skipBlank(st);
  const line = st.lines[st.i];
  if (!line) return null;
  if (isSeqItem(line.text)) return parseSeq(st, line.indent, depth);
  return parseMap(st, indent, depth);
}

function isSeqItem(text: string): boolean {
  return text === "-" || text.startsWith("- ");
}

function parseSeq(st: State, indent: number, depth: number): YamlValue[] {
  const out: YamlValue[] = [];
  for (;;) {
    skipBlank(st);
    const line = st.lines[st.i];
    if (!line || line.indent !== indent || !isSeqItem(line.text)) break;
    const rest = line.text === "-" ? "" : line.text.slice(2).trimStart();
    if (rest === "") {
      st.i++;
      skipBlank(st);
      const next = st.lines[st.i];
      if (next && next.indent > indent) out.push(parseBlock(st, next.indent, depth + 1));
      else out.push(null);
      continue;
    }
    const col = indent + (line.text.length - rest.length);
    if (isSeqItem(rest) || findMapColon(rest) >= 0) {
      // Re-read the item content as a block starting at its own column.
      st.lines[st.i] = { indent: col, text: rest, no: line.no };
      out.push(parseBlock(st, col, depth + 1));
    } else {
      st.i++;
      out.push(parseInlineValue(rest, line.no, st, indent));
    }
  }
  return out;
}

function parseMap(st: State, indent: number, depth: number): YamlMap {
  const out: YamlMap = Object.create(null) as YamlMap;
  for (;;) {
    skipBlank(st);
    const line = st.lines[st.i];
    if (!line || line.indent < indent) break;
    if (line.indent > indent) throw new YamlError(`line ${line.no}: unexpected indentation`);
    if (isSeqItem(line.text)) break;
    const colon = findMapColon(line.text);
    if (colon < 0) throw new YamlError(`line ${line.no}: expected "key: value"`);
    const key = unquoteKey(line.text.slice(0, colon).trim(), line.no);
    if (key in out) throw new YamlError(`line ${line.no}: duplicate key`);
    const rest = line.text.slice(colon + 1).trim();
    st.i++;
    if (rest === "") {
      skipBlank(st);
      const next = st.lines[st.i];
      if (next && next.indent > indent) out[key] = parseBlock(st, next.indent, depth + 1);
      else if (next && next.indent === indent && isSeqItem(next.text)) out[key] = parseSeq(st, indent, depth + 1);
      else out[key] = null;
    } else {
      out[key] = parseInlineValue(rest, line.no, st, indent);
    }
  }
  return out;
}

/** Index of the ':' that separates key and value, or -1. */
function findMapColon(text: string): number {
  if (text.startsWith("{") || text.startsWith("[")) return -1;
  let i = 0;
  if (text.startsWith('"') || text.startsWith("'")) {
    const end = endOfQuoted(text, 0);
    if (end < 0) return -1;
    i = end + 1;
    while (text[i] === " ") i++;
    return text[i] === ":" && (i + 1 === text.length || text[i + 1] === " ") ? i : -1;
  }
  for (; i < text.length; i++) {
    if (text[i] === ":" && (i + 1 === text.length || text[i + 1] === " ")) return i;
  }
  return -1;
}

/** Index of the closing quote of a quoted scalar that starts at `start`, or -1. */
function endOfQuoted(text: string, start: number): number {
  const q = text[start];
  for (let i = start + 1; i < text.length; i++) {
    const c = text[i]!;
    if (q === '"' && c === "\\") {
      i++;
      continue;
    }
    if (c === q) {
      if (q === "'" && text[i + 1] === "'") {
        i++;
        continue;
      }
      return i;
    }
  }
  return -1;
}

function unquoteKey(key: string, no: number): string {
  const k = key.startsWith('"') || key.startsWith("'") ? unquote(key, no) : plain(key, no);
  if (k === "<<") throw new YamlError(`line ${no}: merge keys are not supported`);
  return k;
}

/** Plain text that YAML would read as something else than text is refused, and not taken for a name nobody knows. */
function plain(text: string, no: number): string {
  if (/^[&*!]/.test(text)) throw new YamlError(`line ${no}: anchors, aliases and tags are not supported`);
  if (/^(?:[?:-]|---)(?:\s|$)/.test(text)) throw new YamlError(`line ${no}: complex keys are not supported`);
  if (/^[|>%@`,[\]{}]/.test(text)) throw new YamlError(`line ${no}: text cannot start with ${text[0]}`);
  return text;
}

function parseInlineValue(rest: string, no: number, st: State, indent: number): YamlValue {
  const c = rest[0];
  if (c === "|" || c === ">") return readBlockScalar(st, indent, rest);
  if (c === "{" || c === "[") {
    const p = new FlowParser(rest, no);
    const v = p.value();
    p.end();
    return v;
  }
  return scalar(rest, no);
}

function readBlockScalar(st: State, indent: number, header: string): string {
  const parts: string[] = [];
  let blockIndent = -1;
  while (st.i < st.lines.length) {
    const l = st.lines[st.i]!;
    if (l.indent >= 0 && l.indent <= indent) break;
    if (l.indent >= 0) {
      if (blockIndent < 0) blockIndent = l.indent;
      parts.push(" ".repeat(Math.max(0, l.indent - blockIndent)) + l.text);
    } else parts.push("");
    st.i++;
  }
  while (parts.length && parts[parts.length - 1] === "") parts.pop();
  return header.startsWith(">") ? parts.join(" ") : parts.join("\n");
}

function scalar(text: string, no: number): string | null {
  const t = text.trim();
  if (t.startsWith('"') || t.startsWith("'")) return unquote(t, no);
  if (t === "~" || t === "null" || t === "Null" || t === "NULL") return null;
  return plain(t, no);
}

const ESCAPES: Record<string, string> = { "0": "\0", a: "\x07", b: "\b", t: "\t", "\t": "\t", n: "\n", v: "\v", f: "\f", r: "\r", e: "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", N: "\x85", _: "\xa0", L: "\u2028", P: "\u2029" };

function unquote(t: string, no: number): string {
  const end = endOfQuoted(t, 0);
  if (end !== t.length - 1) throw new YamlError(`line ${no}: bad quoted string`);
  const body = t.slice(1, -1);
  if (t[0] === "'") return body.replace(/''/g, "'");
  return body.replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|[^])/g, (_m, e: string) => {
    const point = e.length > 1 ? parseInt(e.slice(1), 16) : undefined;
    const char = point === undefined ? ESCAPES[e] : point <= 0x10ffff ? String.fromCodePoint(point) : undefined;
    if (char === undefined) throw new YamlError(`line ${no}: unknown escape`);
    return char;
  });
}

class FlowParser {
  private i = 0;
  constructor(
    private readonly s: string,
    private readonly no: number,
  ) {}

  end(): void {
    this.ws();
    if (this.i !== this.s.length) throw this.err("trailing characters after flow collection");
  }

  value(): YamlValue {
    this.ws();
    const c = this.s[this.i];
    if (c === "{") return this.map();
    if (c === "[") return this.seq();
    if (c === '"' || c === "'") {
      const end = endOfQuoted(this.s, this.i);
      if (end < 0) throw this.err("unterminated string");
      const v = unquote(this.s.slice(this.i, end + 1), this.no);
      this.i = end + 1;
      return v;
    }
    const start = this.i;
    while (this.i < this.s.length && !/[,\]}]/.test(this.s[this.i]!)) {
      if (this.s[this.i] === ":" && /[\s,\]}]/.test(this.s[this.i + 1] ?? " ")) break;
      this.i++;
    }
    return scalar(this.s.slice(start, this.i), this.no);
  }

  private map(): YamlMap {
    const out: YamlMap = Object.create(null) as YamlMap;
    this.i++;
    for (;;) {
      this.ws();
      if (this.s[this.i] === "}") {
        this.i++;
        return out;
      }
      const k = this.value();
      if (k === "<<") throw this.err("merge keys are not supported");
      this.ws();
      let v: YamlValue = null;
      if (this.s[this.i] === ":") {
        this.i++;
        v = this.value();
      }
      if (typeof k !== "string" && k !== null) throw this.err("only scalar keys are supported");
      if ((k ?? "") in out) throw this.err("duplicate key");
      out[k ?? ""] = v;
      this.ws();
      if (this.s[this.i] === ",") this.i++;
      else if (this.s[this.i] !== "}") throw this.err("expected , or }");
    }
  }

  private seq(): YamlValue[] {
    const out: YamlValue[] = [];
    this.i++;
    for (;;) {
      this.ws();
      if (this.s[this.i] === "]") {
        this.i++;
        return out;
      }
      out.push(this.value());
      this.ws();
      if (this.s[this.i] === ",") this.i++;
      else if (this.s[this.i] !== "]") throw this.err("expected , or ]");
    }
  }

  private ws(): void {
    while (this.i < this.s.length && /\s/.test(this.s[this.i]!)) this.i++;
  }

  private err(msg: string): YamlError {
    return new YamlError(`line ${this.no}: ${msg}`);
  }
}

/** Narrowing helpers for callers. */
export function isMap(v: YamlValue | undefined): v is YamlMap {
  return v !== null && v !== undefined && typeof v === "object" && !Array.isArray(v);
}

export function str(v: YamlValue | undefined): string | undefined {
  return typeof v === "string" ? v : undefined;
}
