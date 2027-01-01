// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// A small TOML reader for lockfiles (Cargo.lock, poetry.lock, uv.lock).
// Supports tables, arrays of tables, dotted and quoted keys, basic and literal
// strings (single and multi-line), integers, floats, booleans, dates (kept as
// strings), arrays spanning lines and inline tables. Values are plain data.

export type TomlValue = string | number | boolean | TomlValue[] | TomlTable;
export interface TomlTable {
  [key: string]: TomlValue;
}

export class TomlError extends Error {}

export function parseToml(source: string): TomlTable {
  return new Parser(source.replace(/^\uFEFF/, "")).document();
}

const MAX_DEPTH = 64;

class Parser {
  private i = 0;
  private line = 1;
  constructor(private readonly s: string) {}

  document(): TomlTable {
    const root = newTable();
    let current = root;
    for (;;) {
      this.skipWsCommentsNewlines();
      if (this.i >= this.s.length) return root;
      if (this.s[this.i] === "[") {
        const isArray = this.s[this.i + 1] === "[";
        this.i += isArray ? 2 : 1;
        const path = this.keyPath();
        this.ws();
        if (isArray) this.expect("]]");
        else this.expect("]");
        current = isArray ? this.arrayTable(root, path) : this.table(root, path);
      } else {
        const path = this.keyPath();
        this.ws();
        this.expect("=");
        const v = this.value(0);
        setPath(current, path, v, this.line);
      }
      this.endOfLine();
    }
  }

  private table(root: TomlTable, path: string[]): TomlTable {
    let t = root;
    for (const k of path) {
      const existing = t[k];
      if (existing === undefined) {
        const n = newTable();
        t[k] = n;
        t = n;
      } else if (Array.isArray(existing)) {
        const last = existing[existing.length - 1];
        if (!isTable(last)) throw this.err(`key ${k} is not a table`);
        t = last;
      } else if (isTable(existing)) t = existing;
      else throw this.err(`key ${k} is not a table`);
    }
    return t;
  }

  private arrayTable(root: TomlTable, path: string[]): TomlTable {
    const parent = this.table(root, path.slice(0, -1));
    const k = path[path.length - 1]!;
    let arr = parent[k];
    if (arr === undefined) {
      arr = [];
      parent[k] = arr;
    }
    if (!Array.isArray(arr)) throw this.err(`key ${k} is not an array of tables`);
    const t = newTable();
    arr.push(t);
    return t;
  }

  private keyPath(): string[] {
    const parts: string[] = [];
    for (;;) {
      this.ws();
      const c = this.s[this.i];
      if (c === '"') parts.push(this.basicString());
      else if (c === "'") parts.push(this.literalString());
      else {
        const m = /^[A-Za-z0-9_-]+/.exec(this.s.slice(this.i, this.i + 256));
        if (!m) throw this.err("expected a key");
        parts.push(m[0]);
        this.i += m[0].length;
      }
      this.ws();
      if (this.s[this.i] === ".") this.i++;
      else return parts;
    }
  }

  private value(depth: number): TomlValue {
    if (depth > MAX_DEPTH) throw this.err("nesting too deep");
    this.ws();
    const c = this.s[this.i];
    if (c === '"') return this.s.startsWith('"""', this.i) ? this.multiBasic() : this.basicString();
    if (c === "'") return this.s.startsWith("'''", this.i) ? this.multiLiteral() : this.literalString();
    if (c === "[") return this.array(depth);
    if (c === "{") return this.inlineTable(depth);
    const m = /^[^\s,\]}#]+/.exec(this.s.slice(this.i, this.i + 128));
    if (!m) throw this.err("expected a value");
    let tok = m[0];
    this.i += tok.length;
    // Date-times may contain one space between date and time.
    if (/^\d{4}-\d{2}-\d{2}$/.test(tok) && /^ \d{2}:\d{2}/.test(this.s.slice(this.i, this.i + 6))) {
      const m2 = /^ [^\s,\]}#]+/.exec(this.s.slice(this.i, this.i + 64))!;
      tok += m2[0];
      this.i += m2[0].length;
    }
    if (tok === "true") return true;
    if (tok === "false") return false;
    const clean = tok.replace(/_/g, "");
    if (/^[+-]?\d+$/.test(clean)) return Number(clean);
    if (/^0x[0-9a-fA-F]+$|^0o[0-7]+$|^0b[01]+$/.test(clean)) return Number(clean);
    if (/^[+-]?(\d+\.\d+([eE][+-]?\d+)?|\d+[eE][+-]?\d+)$/.test(clean)) return Number(clean);
    if (/^[+-]?(inf|nan)$/.test(tok)) return tok.endsWith("inf") ? (tok.startsWith("-") ? -Infinity : Infinity) : NaN;
    if (/^\d{4}-\d{2}-\d{2}|^\d{2}:\d{2}/.test(tok)) return tok;
    throw this.err(`invalid value ${tok.slice(0, 40)}`);
  }

  private array(depth: number): TomlValue[] {
    const out: TomlValue[] = [];
    this.i++;
    for (;;) {
      this.skipWsCommentsNewlines();
      if (this.s[this.i] === "]") {
        this.i++;
        return out;
      }
      out.push(this.value(depth + 1));
      this.skipWsCommentsNewlines();
      if (this.s[this.i] === ",") this.i++;
      else if (this.s[this.i] !== "]") throw this.err("expected , or ] in array");
    }
  }

  private inlineTable(depth: number): TomlTable {
    const t = newTable();
    this.i++;
    for (;;) {
      this.skipWsCommentsNewlines();
      if (this.s[this.i] === "}") {
        this.i++;
        return t;
      }
      const path = this.keyPath();
      this.ws();
      this.expect("=");
      setPath(t, path, this.value(depth + 1), this.line);
      this.skipWsCommentsNewlines();
      if (this.s[this.i] === ",") this.i++;
      else if (this.s[this.i] !== "}") throw this.err("expected , or } in inline table");
    }
  }

  private basicString(): string {
    this.i++;
    let out = "";
    for (;;) {
      const c = this.s[this.i];
      if (c === undefined || c === "\n") throw this.err("unterminated string");
      this.i++;
      if (c === '"') return out;
      if (c === "\\") out += this.escape();
      else out += c;
    }
  }

  private escape(): string {
    const e = this.s[this.i++];
    switch (e) {
      case "n":
        return "\n";
      case "t":
        return "\t";
      case "r":
        return "\r";
      case "b":
        return "\b";
      case "f":
        return "\f";
      case '"':
        return '"';
      case "\\":
        return "\\";
      case "u":
      case "U": {
        const len = e === "u" ? 4 : 8;
        const hex = this.s.slice(this.i, this.i + len);
        if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length !== len) throw this.err("bad unicode escape");
        this.i += len;
        return String.fromCodePoint(parseInt(hex, 16));
      }
      default:
        throw this.err("bad escape");
    }
  }

  private literalString(): string {
    const end = this.s.indexOf("'", this.i + 1);
    const nl = this.s.indexOf("\n", this.i + 1);
    if (end < 0 || (nl >= 0 && nl < end)) throw this.err("unterminated literal string");
    const v = this.s.slice(this.i + 1, end);
    this.i = end + 1;
    return v;
  }

  private multiBasic(): string {
    this.i += 3;
    if (this.s[this.i] === "\n") this.i++;
    else if (this.s.startsWith("\r\n", this.i)) this.i += 2;
    let out = "";
    for (;;) {
      if (this.i >= this.s.length) throw this.err("unterminated multi-line string");
      if (this.s.startsWith('"""', this.i)) {
        this.i += 3;
        return out;
      }
      const c = this.s[this.i++]!;
      if (c === "\n") this.line++;
      if (c === "\\") {
        if (/^[ \t]*\r?\n/.test(this.s.slice(this.i, this.i + 64))) {
          while (/\s/.test(this.s[this.i] ?? "")) {
            if (this.s[this.i] === "\n") this.line++;
            this.i++;
          }
        } else out += this.escape();
      } else out += c;
    }
  }

  private multiLiteral(): string {
    this.i += 3;
    if (this.s[this.i] === "\n") this.i++;
    else if (this.s.startsWith("\r\n", this.i)) this.i += 2;
    const end = this.s.indexOf("'''", this.i);
    if (end < 0) throw this.err("unterminated multi-line literal string");
    const v = this.s.slice(this.i, end);
    this.line += (v.match(/\n/g) ?? []).length;
    this.i = end + 3;
    return v;
  }

  private ws(): void {
    while (this.s[this.i] === " " || this.s[this.i] === "\t") this.i++;
  }

  private skipWsCommentsNewlines(): void {
    for (;;) {
      const c = this.s[this.i];
      if (c === " " || c === "\t" || c === "\r") this.i++;
      else if (c === "\n") {
        this.line++;
        this.i++;
      } else if (c === "#") {
        while (this.i < this.s.length && this.s[this.i] !== "\n") this.i++;
      } else return;
    }
  }

  private endOfLine(): void {
    this.ws();
    if (this.s[this.i] === "#") while (this.i < this.s.length && this.s[this.i] !== "\n") this.i++;
    if (this.s[this.i] === "\r") this.i++;
    if (this.i < this.s.length && this.s[this.i] !== "\n") throw this.err("expected end of line");
  }

  private expect(tok: string): void {
    if (!this.s.startsWith(tok, this.i)) throw this.err(`expected ${tok}`);
    this.i += tok.length;
  }

  private err(msg: string): TomlError {
    return new TomlError(`line ${this.line}: ${msg}`);
  }
}

function newTable(): TomlTable {
  return Object.create(null) as TomlTable;
}

export function isTable(v: TomlValue | undefined): v is TomlTable {
  return v !== undefined && typeof v === "object" && !Array.isArray(v);
}

function setPath(t: TomlTable, path: string[], v: TomlValue, line: number): void {
  let cur = t;
  for (let k = 0; k < path.length - 1; k++) {
    const key = path[k]!;
    const next = cur[key];
    if (next === undefined) {
      const n = newTable();
      cur[key] = n;
      cur = n;
    } else if (isTable(next)) cur = next;
    else throw new TomlError(`line ${line}: key ${key} is not a table`);
  }
  const last = path[path.length - 1]!;
  if (cur[last] !== undefined) throw new TomlError(`line ${line}: duplicate key ${last}`);
  cur[last] = v;
}
