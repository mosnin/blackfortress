// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Edits one string value in a JSON text and leaves every other byte alone, so
// a package.json keeps its formatting. Each edit is checked by parsing the
// result and comparing it with the intended document.

import { canonicalJson } from "../hash.js";

export class EditError extends Error {}

interface Node {
  start: number;
  end: number;
  members?: { key: string; keyStart: number; value: Node }[];
}

const MAX_DEPTH = 100;

function parse(text: string): Node {
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  const ws = (): void => {
    while (i < text.length && /[\s]/.test(text[i]!)) i++;
  };
  const string = (): string => {
    const start = i;
    i++;
    while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
    if (i >= text.length) throw new EditError("unterminated string");
    i++;
    return JSON.parse(text.slice(start, i)) as string;
  };
  const value = (depth: number): Node => {
    if (depth > MAX_DEPTH) throw new EditError("nesting too deep");
    ws();
    const start = i;
    const c = text[i];
    if (c === "{") {
      const members: NonNullable<Node["members"]> = [];
      i++;
      ws();
      while (text[i] !== "}") {
        ws();
        const keyStart = i;
        if (text[i] !== '"') throw new EditError("expected a key");
        const key = string();
        ws();
        if (text[i++] !== ":") throw new EditError("expected a colon");
        members.push({ key, keyStart, value: value(depth + 1) });
        ws();
        if (text[i] === ",") i++;
        else if (text[i] !== "}") throw new EditError("expected a comma");
      }
      i++;
      return { start, end: i, members };
    }
    if (c === "[") {
      i++;
      ws();
      while (text[i] !== "]") {
        value(depth + 1);
        ws();
        if (text[i] === ",") i++;
        else if (text[i] !== "]") throw new EditError("expected a comma");
        ws();
      }
      i++;
      return { start, end: i };
    }
    if (c === '"') {
      string();
      return { start, end: i };
    }
    while (i < text.length && /[-+.0-9A-Za-z]/.test(text[i]!)) i++;
    if (i === start) throw new EditError("unexpected character");
    return { start, end: i };
  };
  return value(0);
}

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function own(o: Obj, k: string): unknown {
  return Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined;
}

/** Reads the string at `path`, or undefined. */
export function getJsonString(doc: unknown, path: readonly string[]): string | undefined {
  let cur: unknown = doc;
  for (const k of path) {
    if (!isObj(cur)) return undefined;
    cur = own(cur, k);
  }
  return typeof cur === "string" ? cur : undefined;
}

export function parseJsonText(text: string): unknown {
  return JSON.parse(text.replace(/^\uFEFF/, ""));
}

/** Sets the string at `path`, creating missing objects. Throws EditError when that would replace a non-string. */
export function setJsonString(text: string, path: readonly string[], to: string): string {
  if (path.length === 0 || path.some((k) => k === "__proto__")) throw new EditError("invalid path");
  const want = structuredClone(parseJsonText(text)) as unknown;
  if (!isObj(want)) throw new EditError("expected a JSON object");
  let w: Obj = want;
  path.slice(0, -1).forEach((k) => {
    const next = own(w, k);
    if (next !== undefined && !isObj(next)) throw new EditError(`${k} is not an object`);
    if (next === undefined) w[k] = {};
    w = w[k] as Obj;
  });
  const leaf = path[path.length - 1]!;
  const old = own(w, leaf);
  if (old !== undefined && typeof old !== "string") throw new EditError(`${leaf} is not a string`);
  w[leaf] = to;

  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  let node = parse(text);
  const unit = node.members?.length ? (/\n([ \t]+)$/.exec(text.slice(node.start, node.members[0]!.keyStart))?.[1] ?? "  ") : "  ";
  let depth = 0;
  for (; depth < path.length; depth++) {
    // JSON.parse keeps the last duplicate, so the edit has to hit that one.
    const m = [...(node.members ?? [])].reverse().find((x) => x.key === path[depth]);
    if (!m) break;
    node = m.value;
  }
  let out: string;
  if (depth === path.length) {
    out = text.slice(0, node.start) + JSON.stringify(to) + text.slice(node.end);
  } else {
    if (!node.members) throw new EditError("expected an object");
    const rest = path.slice(depth);
    const nested = rest.slice(1).reduceRight<unknown>((acc, k) => ({ [k]: acc }), to);
    const members = node.members;
    const multi = members.length === 0 ? text.includes("\n") : /\n/.test(text.slice(node.start, members[0]!.keyStart));
    const lineStart = text.lastIndexOf("\n", node.start) + 1;
    const own0 = /^[ \t]*/.exec(text.slice(lineStart))![0];
    const indent = members.length > 0 && multi ? /[ \t]*$/.exec(text.slice(node.start, members[0]!.keyStart))![0] : own0 + unit;
    const body = multi ? JSON.stringify(nested, null, unit).split("\n").join(eol + indent) : JSON.stringify(nested);
    const entry = `${JSON.stringify(rest[0])}:${multi || /:\s/.test(text) ? " " : ""}${body}`;
    if (members.length === 0) {
      out = text.slice(0, node.start) + (multi ? `{${eol}${indent}${entry}${eol}${own0}}` : `{${entry}}`) + text.slice(node.end);
    } else {
      const at = members[members.length - 1]!.value.end;
      out = text.slice(0, at) + (multi ? `,${eol}${indent}` : ",") + entry + text.slice(at);
    }
  }
  if (canonicalJson(parseJsonText(out)) !== canonicalJson(want)) throw new EditError("the edit did not produce the intended document");
  return out;
}
