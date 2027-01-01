// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A small, lenient, indentation-aware YAML subset reader. It covers what
// configuration checks need: block mappings and sequences, compact
// "- key: value" items, flow collections, quoted and plain scalars, literal
// and folded block scalars, comments and multiple documents. Anchors and tags
// are stripped, aliases are kept as plain text. It never throws on malformed
// input; it does its best and keeps 1-based line numbers on every node.

export interface YamlScalar {
  kind: "scalar";
  /** null for an empty value or an explicit null. */
  value: string | null;
  line: number;
  quoted: boolean;
  /** For block scalars: the content lines joined by newlines as written, so callers can map offsets to lines. */
  source?: string;
}

export interface YamlMapEntry {
  key: string;
  keyLine: number;
  value: YamlNode;
}

export interface YamlMap {
  kind: "map";
  entries: YamlMapEntry[];
  line: number;
}

export interface YamlSeq {
  kind: "seq";
  items: YamlNode[];
  line: number;
}

export type YamlNode = YamlScalar | YamlMap | YamlSeq;

interface Line {
  no: number;
  indent: number;
  text: string;
  raw: string;
}

/** Parses every document in the text. Empty documents are omitted. */
export function parseYaml(text: string): YamlNode[] {
  const docs: Line[][] = [[]];
  const rawLines = text.replace(/^\uFEFF/, "").split(/\r\n|\n|\r/);
  rawLines.forEach((raw, i) => {
    if (/^(---|\.\.\.)(\s|$)/.test(raw)) {
      docs.push([]);
      return;
    }
    if (/^%/.test(raw)) return;
    const expanded = raw.replace(/\t/g, "  ");
    const indent = expanded.length - expanded.trimStart().length;
    const text = stripComment(expanded.slice(indent)).trimEnd();
    docs[docs.length - 1]!.push({ no: i + 1, indent, text, raw: expanded });
  });
  const out: YamlNode[] = [];
  for (const lines of docs) {
    if (!lines.some((l) => l.text !== "")) continue;
    const node = new Parser(lines).parseDocument();
    if (node) out.push(node);
  }
  return out;
}

/** Removes a trailing comment: "#" at the start or after whitespace, outside quotes. */
export function stripComment(s: string): string {
  let quote: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (quote) {
      if (quote === '"' && c === "\\") {
        i++;
        continue;
      }
      if (c === quote) {
        if (quote === "'" && s[i + 1] === "'") {
          i++;
          continue;
        }
        quote = null;
      }
      continue;
    }
    if ((c === '"' || c === "'") && (i === 0 || /[\s:[{,-]/.test(s[i - 1]!))) {
      quote = c;
      continue;
    }
    if (c === "#" && (i === 0 || s[i - 1] === " " || s[i - 1] === "\t")) return s.slice(0, i);
  }
  return s;
}

function isSeqLine(text: string): boolean {
  return text === "-" || text.startsWith("- ");
}

/** Index of the mapping colon in a line, or -1. */
export function findMapColon(text: string): number {
  if (text.startsWith("[") || text.startsWith("{") || text.startsWith("- ") || text === "-" || text.startsWith("? ")) return -1;
  let i = 0;
  if (text.startsWith('"') || text.startsWith("'")) {
    const q = text[0]!;
    i = 1;
    while (i < text.length) {
      if (q === '"' && text[i] === "\\") {
        i += 2;
        continue;
      }
      if (text[i] === q) {
        if (q === "'" && text[i + 1] === "'") {
          i += 2;
          continue;
        }
        break;
      }
      i++;
    }
    i++;
    while (text[i] === " ") i++;
    if (text[i] === ":" && (i + 1 === text.length || text[i + 1] === " ")) return i;
    return -1;
  }
  for (; i < text.length; i++) {
    if (text[i] === ":" && (i + 1 === text.length || text[i + 1] === " " || text[i + 1] === "\t")) return i;
  }
  return -1;
}

function stripProps(rest: string): string {
  let r = rest;
  for (;;) {
    const m = /^([!&][^\s]*)(\s+|$)/.exec(r);
    if (!m) return r;
    r = r.slice(m[0].length);
  }
}

function unquoteKey(k: string): string {
  const t = k.trim();
  if (t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")))) {
    return t.startsWith('"') ? unescapeDouble(t.slice(1, -1)) : t.slice(1, -1).replace(/''/g, "'");
  }
  return t;
}

function unescapeDouble(s: string): string {
  return s.replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|.)/g, (_m, e: string) => {
    switch (e[0]) {
      case "n":
        return "\n";
      case "t":
        return "\t";
      case "r":
        return "\r";
      case "0":
        return "\0";
      case "x":
      case "u":
      case "U":
        return String.fromCodePoint(parseInt(e.slice(1), 16));
      default:
        return e;
    }
  });
}

function plainValue(s: string): string | null {
  const t = s.trim();
  if (t === "" || t === "~" || t === "null" || t === "Null" || t === "NULL") return null;
  return t;
}

class Parser {
  private pos = 0;
  constructor(private readonly lines: Line[]) {}

  parseDocument(): YamlNode | null {
    this.skipBlank();
    if (this.eof()) return null;
    return this.parseNode(0, false);
  }

  private eof(): boolean {
    return this.pos >= this.lines.length;
  }

  private skipBlank(): void {
    while (this.pos < this.lines.length && this.lines[this.pos]!.text === "") this.pos++;
  }

  private parseNode(minIndent: number, _inSeq: boolean): YamlNode | null {
    this.skipBlank();
    if (this.eof()) return null;
    const l = this.lines[this.pos]!;
    if (l.indent < minIndent) return null;
    if (isSeqLine(l.text)) return this.parseSeq(l.indent);
    if (findMapColon(l.text) >= 0) return this.parseMap(l.indent);
    this.pos++;
    return this.parseInline(stripProps(l.text), l.indent - 1, l.no);
  }

  private parseMap(ind: number): YamlMap {
    const map: YamlMap = { kind: "map", entries: [], line: this.lines[this.pos]!.no };
    for (;;) {
      this.skipBlank();
      if (this.eof()) break;
      const l = this.lines[this.pos]!;
      if (l.indent < ind) break;
      if (l.indent > ind) {
        this.pos++;
        continue;
      }
      if (isSeqLine(l.text)) break;
      const colon = findMapColon(l.text);
      if (colon < 0) {
        if (l.text.startsWith("? ")) {
          this.pos++;
          continue;
        }
        break;
      }
      const key = unquoteKey(l.text.slice(0, colon));
      const rest = stripProps(l.text.slice(colon + 1).trim());
      this.pos++;
      const value = this.parseValue(rest, ind, l.no, true);
      map.entries.push({ key, keyLine: l.no, value });
    }
    return map;
  }

  private parseSeq(ind: number): YamlSeq {
    const seq: YamlSeq = { kind: "seq", items: [], line: this.lines[this.pos]!.no };
    for (;;) {
      this.skipBlank();
      if (this.eof()) break;
      const l = this.lines[this.pos]!;
      if (l.indent !== ind || !isSeqLine(l.text)) break;
      const after = l.text.slice(1);
      const rest = stripProps(after.trimStart());
      const offset = 1 + (after.length - after.trimStart().length) + (after.trimStart().length - rest.length);
      if (rest === "") {
        this.pos++;
        seq.items.push(this.parseValue("", ind, l.no, false));
        continue;
      }
      if (isSeqLine(rest) || findMapColon(rest) >= 0) {
        const vIndent = ind + offset;
        this.lines[this.pos] = { no: l.no, indent: vIndent, text: rest, raw: " ".repeat(vIndent) + rest };
        const node = this.parseNode(vIndent, true);
        seq.items.push(node ?? { kind: "scalar", value: null, line: l.no, quoted: false });
        continue;
      }
      this.pos++;
      seq.items.push(this.parseInline(rest, ind, l.no));
    }
    return seq;
  }

  /** Value after "key:" or "-". `parentIndent` is the indentation of the owner. */
  private parseValue(rest: string, parentIndent: number, lineNo: number, sameIndentSeq: boolean): YamlNode {
    if (rest === "") {
      this.skipBlank();
      if (!this.eof()) {
        const n = this.lines[this.pos]!;
        if (n.indent > parentIndent || (sameIndentSeq && n.indent === parentIndent && isSeqLine(n.text))) {
          const node = this.parseNode(n.indent, false);
          if (node) return node;
        }
      }
      return { kind: "scalar", value: null, line: lineNo, quoted: false };
    }
    return this.parseInline(rest, parentIndent, lineNo);
  }

  /** A value that starts on the current (already consumed) line. */
  private parseInline(rest: string, parentIndent: number, lineNo: number): YamlNode {
    const c = rest[0];
    if ((c === "|" || c === ">") && /^[|>][-+0-9]*$/.test(rest)) return this.parseBlockScalar(rest, parentIndent, lineNo);
    if (c === "[" || c === "{") {
      let text = rest;
      while (!flowBalanced(text) && !this.eof()) {
        text += " " + this.lines[this.pos]!.text.trim();
        this.pos++;
      }
      return parseFlow(text, lineNo);
    }
    if (c === '"' || c === "'") {
      let text = rest;
      while (!quoteClosed(text) && !this.eof()) {
        text += "\n" + this.lines[this.pos]!.raw.trim();
        this.pos++;
      }
      const end = closingQuote(text);
      const inner = text.slice(1, end < 0 ? text.length : end).replace(/\s*\n\s*/g, " ");
      return { kind: "scalar", value: c === '"' ? unescapeDouble(inner) : inner.replace(/''/g, "'"), line: lineNo, quoted: true };
    }
    let text = rest;
    for (;;) {
      this.skipBlank();
      if (this.eof()) break;
      const n = this.lines[this.pos]!;
      if (n.indent <= parentIndent) break;
      if (findMapColon(n.text) >= 0 || isSeqLine(n.text)) break;
      text += " " + n.text.trim();
      this.pos++;
    }
    return { kind: "scalar", value: plainValue(text), line: lineNo, quoted: false };
  }

  private parseBlockScalar(header: string, parentIndent: number, lineNo: number): YamlScalar {
    const style = header[0];
    const chomp = header.includes("-") ? "strip" : header.includes("+") ? "keep" : "clip";
    const explicit = /[0-9]/.exec(header);
    const collected: { no: number; raw: string }[] = [];
    let blockIndent = explicit ? parentIndent + Number(explicit[0]) : -1;
    while (!this.eof()) {
      const n = this.lines[this.pos]!;
      const blank = n.raw.trim() === "";
      if (!blank) {
        if (blockIndent < 0) {
          if (n.indent <= parentIndent) break;
          blockIndent = n.indent;
        }
        if (n.indent < blockIndent) break;
      }
      collected.push({ no: n.no, raw: blank ? "" : n.raw.slice(Math.max(blockIndent, 0)) });
      this.pos++;
    }
    let trailing = 0;
    while (collected.length > 0 && collected[collected.length - 1]!.raw === "") {
      collected.pop();
      trailing++;
    }
    const contentLines = collected.map((x) => x.raw);
    const source = contentLines.join("\n");
    let value = style === "|" ? source : foldLines(contentLines);
    if (contentLines.length > 0) {
      if (chomp === "clip") value += "\n";
      else if (chomp === "keep") value += "\n".repeat(trailing + 1);
    }
    const first = collected[0]?.no ?? lineNo + 1;
    return { kind: "scalar", value, line: first, quoted: false, source };
  }
}

function foldLines(lines: string[]): string {
  let out = "";
  for (let i = 0; i < lines.length; i++) {
    const cur = lines[i]!;
    if (i === 0) {
      out = cur;
      continue;
    }
    const prev = lines[i - 1]!;
    if (cur === "" || prev === "" || /^\s/.test(cur) || /^\s/.test(prev)) out += "\n" + cur;
    else out += " " + cur;
  }
  return out;
}

function closingQuote(text: string): number {
  const q = text[0]!;
  for (let i = 1; i < text.length; i++) {
    if (q === '"' && text[i] === "\\") {
      i++;
      continue;
    }
    if (text[i] === q) {
      if (q === "'" && text[i + 1] === "'") {
        i++;
        continue;
      }
      return i;
    }
  }
  return -1;
}

function quoteClosed(text: string): boolean {
  return closingQuote(text) >= 0;
}

function flowBalanced(text: string): boolean {
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quote) {
      if (quote === '"' && c === "\\") i++;
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") quote = c;
    else if (c === "[" || c === "{") depth++;
    else if (c === "]" || c === "}") depth--;
  }
  return depth <= 0;
}

/** Parses a flow collection or scalar. All nodes get the starting line. */
export function parseFlow(text: string, line: number): YamlNode {
  let i = 0;
  const ws = (): void => {
    while (i < text.length && /\s/.test(text[i]!)) i++;
  };
  const scalar = (stops: string): YamlScalar => {
    ws();
    const c = text[i];
    if (c === '"' || c === "'") {
      const start = i;
      i++;
      while (i < text.length) {
        if (c === '"' && text[i] === "\\") {
          i += 2;
          continue;
        }
        if (text[i] === c) {
          if (c === "'" && text[i + 1] === "'") {
            i += 2;
            continue;
          }
          break;
        }
        i++;
      }
      const inner = text.slice(start + 1, i);
      i++;
      return { kind: "scalar", value: c === '"' ? unescapeDouble(inner) : inner.replace(/''/g, "'"), line, quoted: true };
    }
    const start = i;
    while (i < text.length) {
      const ch = text[i]!;
      if (stops.includes(ch)) {
        if (ch !== ":") break;
        if (i + 1 >= text.length || /[\s,\]}]/.test(text[i + 1]!)) break;
      }
      i++;
    }
    return { kind: "scalar", value: plainValue(stripProps(text.slice(start, i).trim())), line, quoted: false };
  };
  const node = (): YamlNode => {
    ws();
    if (text[i] === "[") {
      i++;
      const seq: YamlSeq = { kind: "seq", items: [], line };
      for (;;) {
        ws();
        if (i >= text.length) break;
        if (text[i] === "]") {
          i++;
          break;
        }
        if (text[i] === ",") {
          i++;
          continue;
        }
        const before = i;
        const item = node();
        ws();
        if (text[i] === ":") {
          i++;
          const v = node();
          const key = item.kind === "scalar" ? (item.value ?? "") : "";
          seq.items.push({ kind: "map", entries: [{ key, keyLine: line, value: v }], line });
        } else seq.items.push(item);
        if (i === before) i++;
      }
      return seq;
    }
    if (text[i] === "{") {
      i++;
      const map: YamlMap = { kind: "map", entries: [], line };
      for (;;) {
        ws();
        if (i >= text.length) break;
        if (text[i] === "}") {
          i++;
          break;
        }
        if (text[i] === ",") {
          i++;
          continue;
        }
        const before = i;
        const k = scalar(",:}");
        ws();
        let v: YamlNode = { kind: "scalar", value: null, line, quoted: false };
        if (text[i] === ":") {
          i++;
          v = node();
        }
        map.entries.push({ key: k.value ?? "", keyLine: line, value: v });
        if (i === before) i++;
      }
      return map;
    }
    return scalar(",]}:");
  };
  return node();
}

// ---- helpers for rule code ----

export function isMap(n: YamlNode | undefined | null): n is YamlMap {
  return !!n && n.kind === "map";
}

export function isSeq(n: YamlNode | undefined | null): n is YamlSeq {
  return !!n && n.kind === "seq";
}

export function mapEntry(n: YamlNode | undefined | null, key: string): YamlMapEntry | undefined {
  if (!isMap(n)) return undefined;
  let found: YamlMapEntry | undefined;
  for (const e of n.entries) if (e.key === key) found = e;
  return found;
}

export function mapGet(n: YamlNode | undefined | null, key: string): YamlNode | undefined {
  return mapEntry(n, key)?.value;
}

/** Follows a key path through nested mappings. */
export function getPath(n: YamlNode | undefined | null, path: string[]): YamlNode | undefined {
  let cur: YamlNode | undefined = n ?? undefined;
  for (const k of path) {
    cur = mapGet(cur, k);
    if (!cur) return undefined;
  }
  return cur;
}

export function scalarText(n: YamlNode | undefined | null): string | undefined {
  if (!n || n.kind !== "scalar" || n.value === null) return undefined;
  return n.value;
}

export function isTrue(n: YamlNode | undefined | null): boolean {
  const v = scalarText(n);
  return v !== undefined && /^(true|yes|on|y)$/i.test(v) && !(n as YamlScalar).quoted;
}

export function isFalse(n: YamlNode | undefined | null): boolean {
  const v = scalarText(n);
  return v !== undefined && /^(false|no|off|n)$/i.test(v) && !(n as YamlScalar).quoted;
}

export function seqItems(n: YamlNode | undefined | null): YamlNode[] {
  return isSeq(n) ? n.items : [];
}

/** Visits every node depth-first, including the root. */
export function walkYaml(n: YamlNode, visit: (node: YamlNode) => void): void {
  visit(n);
  if (n.kind === "map") for (const e of n.entries) walkYaml(e.value, visit);
  else if (n.kind === "seq") for (const it of n.items) walkYaml(it, visit);
}
