// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Sets one scalar in the block mappings of pnpm-workspace.yaml (overrides,
// catalog, catalogs) and leaves comments, quotes and every other line alone.
// Layouts this cannot edit safely (flow mappings, anchors) are refused. Each
// edit is checked by parsing the result.

import { canonicalJson } from "../hash.js";
import { isMap, parseYaml, stripComment, type YamlMap } from "../sca/yaml.js";
import { EditError } from "./jsonedit.js";

export function parseWorkspaceYaml(text: string): YamlMap {
  let y;
  try {
    y = parseYaml(text);
  } catch (e) {
    throw new EditError(`cannot read pnpm-workspace.yaml: ${(e as Error).message}`);
  }
  if (y === null) return {};
  if (!isMap(y)) throw new EditError("pnpm-workspace.yaml is not a mapping");
  return y;
}

interface Entry {
  line: number;
  indent: number;
  key: string;
  /** Offset of the value text in the line. */
  valueAt: number;
  value: string;
}

/** Parses "key: value" with a plain or quoted key. */
function entryAt(lines: readonly string[], n: number): Entry | null {
  const m = /^( *)("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'#[\]{}&*!|>%@`-][^#]*?|-[^\s#][^#]*?)\s*:(?=\s|$)(\s*)(.*)$/.exec(lines[n]!);
  if (!m) return null;
  const raw = m[2]!;
  let key = raw;
  if (raw.startsWith('"')) {
    try {
      key = JSON.parse(raw) as string;
    } catch {
      return null;
    }
  } else if (raw.startsWith("'")) key = raw.slice(1, -1).replace(/''/g, "'");
  const rest = stripComment(" " + m[4]!).slice(1).trimEnd();
  return { line: n, indent: m[1]!.length, key, valueAt: lines[n]!.length - m[4]!.length, value: rest };
}

function quote(s: string): string {
  return "'" + s.replace(/'/g, "''") + "'";
}

function blockEnd(lines: readonly string[], start: number, indent: number, limit: number): number {
  let end = start + 1;
  for (let n = start + 1; n < limit; n++) {
    const l = lines[n]!;
    if (/^\s*(#.*)?$/.test(l)) continue;
    if (l.length - l.trimStart().length <= indent) break;
    end = n + 1;
  }
  return end;
}

export function setYamlScalar(text: string, path: readonly string[], to: string): string {
  if (path.length < 2 || path.some((k) => k === "__proto__") || !/^[\x20-\x7e]+$/.test(to + path.join(""))) throw new EditError("invalid path");
  const want = structuredClone(parseWorkspaceYaml(text));
  let w: YamlMap = want;
  for (const k of path.slice(0, -1)) {
    const next = Object.prototype.hasOwnProperty.call(w, k) ? w[k] : undefined;
    if (next !== undefined && next !== null && !isMap(next)) throw new EditError(`${k} is not a mapping`);
    if (!isMap(next)) w[k] = {};
    w = w[k] as YamlMap;
  }
  w[path[path.length - 1]!] = to;

  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const lines = text.split(/\r?\n/);
  let from = 0;
  let until = lines.length;
  let indent = 0;
  let done = false;
  for (let d = 0; d < path.length && !done; d++) {
    const last = d === path.length - 1;
    let hit: Entry | null = null;
    let end = from;
    for (let n = from; n < until; n++) {
      const l = lines[n]!;
      if (/^\s*(#.*)?$/.test(l)) continue;
      end = n + 1;
      if (l.length - l.trimStart().length !== indent) continue;
      const e = entryAt(lines, n);
      if (e && e.key === path[d]) hit = e;
    }
    if (!hit) {
      const pad = (k: number): string => " ".repeat(indent + 2 * k);
      const rest = path.slice(d);
      const added = rest.map((k, i) => {
        const key = /^[A-Za-z][A-Za-z0-9_-]*$/.test(k) ? k : quote(k);
        return pad(i) + key + ":" + (i === rest.length - 1 ? " " + quote(to) : "");
      });
      lines.splice(end, 0, ...added);
      if (end === lines.length - added.length && end > 0) lines.push("");
      done = true;
    } else if (last) {
      const l = lines[hit.line]!;
      const tail = l.slice(hit.valueAt + hit.value.length);
      lines[hit.line] = l.slice(0, hit.valueAt) + (hit.value === "" ? " " : "") + (hit.value.startsWith('"') ? JSON.stringify(to) : quote(to)) + tail;
      done = true;
    } else {
      if (hit.value !== "") throw new EditError(`${path[d]} is not a block mapping`);
      from = hit.line + 1;
      until = blockEnd(lines, hit.line, indent, until);
      const first = lines.slice(from, until).find((l) => !/^\s*(#.*)?$/.test(l));
      indent = first === undefined ? indent + 2 : first.length - first.trimStart().length;
    }
  }
  const out = lines.join(eol);
  if (canonicalJson(parseWorkspaceYaml(out)) !== canonicalJson(want)) throw new EditError("pnpm-workspace.yaml has a layout that cannot be edited safely");
  return out;
}
