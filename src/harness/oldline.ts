// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Whether the line an earlier scan reported still stands. The scanners match
// lines, so a formatter, or a comment above the line, can end a report while
// the code stays. The earlier line is read from a commit where a scan of the
// file gives the same finding, and otherwise from the snippet of the finding.
//
// Lines are compared by their words and signs. Left out is what formatters
// move: white space, quotes, commas, semicolons, parentheses and backslashes.

import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { checkConfigFile } from "../config/index.js";
import { MAX_FILE_BYTES } from "../discover.js";
import type { Finding, Location } from "../model.js";
import { assertNoSymlinkBelow } from "../safefs.js";
import { scanCode } from "../sast/index.js";
import { REDACTION_MARK, scanSecrets } from "../secrets/index.js";
import { findingPath, git } from "./util.js";

const TOKEN = /[\p{L}\p{N}_$]+|[^\s'"`;,()\\]/gu;
const WORD = /^[\p{L}\p{N}_$]/u;
/** A finding can cover many lines. This many of them are looked for. */
const MAX_PLACES = 20;
/** How far to look for the words around a line. */
const NEAR = 20;

/** A file as tokens. For each one its line, and the nearest words beside it: on its line, and in the file. */
interface Text {
  tokens: string[];
  line: number[];
  /** The word before it and the word after it on the same line; one behind a comment sign does not count. */
  left: (string | undefined)[];
  right: (string | undefined)[];
  raw: string[];
  all: Set<string>;
}

export function readText(text: string): Text {
  const raw = text.split(/\r\n|\n|\r/);
  const out: Text = { tokens: [], line: [], left: [], right: [], raw, all: new Set() };
  raw.forEach((l, n) => {
    const tokens = l.match(TOKEN) ?? [];
    let word: string | undefined;
    for (const t of tokens) {
      out.tokens.push(t);
      out.line.push(n);
      out.left.push(word);
      if (WORD.test(t)) word = t;
    }
    const right: (string | undefined)[] = [];
    word = undefined;
    for (let i = tokens.length - 1; i >= 0; i--) {
      right.push(word);
      const t = tokens[i]!;
      const next = tokens[i + 1];
      if (WORD.test(t)) word = t;
      else if (t === "#" || (t === "/" && (next === "/" || next === "*")) || (t === "-" && next === "-")) word = undefined;
    }
    for (let i = right.length - 1; i >= 0; i--) out.right.push(right[i]);
  });
  out.all = new Set(out.tokens);
  return out;
}

/** What to look for. */
interface Old {
  tokens: string[];
  /** The start of one more token, whose rest a redacted snippet does not tell. */
  start?: string;
  /** The line goes on, and how is not known. */
  cut?: boolean;
  /** The words around it in the earlier file. A formatter may have put them on the same line. */
  before?: string;
  after?: string;
}

/** Where `old` begins in `text`: Knuth, Morris and Pratt, so the work is linear whatever the text. */
function places(text: Text, old: Old): number[] {
  const want = old.tokens;
  const fits = (from: number): boolean => old.start === undefined || (text.tokens[from + want.length]?.startsWith(old.start) ?? false);
  if (want.length === 0) return old.start === undefined ? [] : text.tokens.flatMap((_, i) => (fits(i) ? [i] : []));
  if (!want.every((t) => text.all.has(t))) return [];
  const back = [0];
  for (let i = 1, k = 0; i < want.length; i++) {
    while (k > 0 && want[i] !== want[k]) k = back[k - 1]!;
    if (want[i] === want[k]) k++;
    back.push(k);
  }
  const out: number[] = [];
  for (let i = 0, k = 0; i < text.tokens.length; i++) {
    while (k > 0 && text.tokens[i] !== want[k]) k = back[k - 1]!;
    if (text.tokens[i] === want[k]) k++;
    if (k < want.length) continue;
    if (fits(i - k + 1)) out.push(i - k + 1);
    k = back[k - 1]!;
  }
  return out;
}

/**
 * How often `old` stands in `text`. A place does not count when its line got a
 * further word: `load(f)` does not stand in `load(f, Loader=Safe)`, nor
 * `image: nginx` in `image: nginx:1.27`.
 */
export function standing(text: Text, old: Old): number {
  const more = (now: string | undefined, was: string | undefined): boolean => now !== undefined && now !== was;
  const size = old.tokens.length;
  return places(text, old).filter((i) => !more(text.left[i], old.before) && (old.start !== undefined || old.cut === true || !more(text.right[i + size - 1], old.after))).length;
}

/** What a snippet tells of its line. It ends where a secret is masked or the snippet is cut. */
export function readSnippet(snippet: string): Old {
  const mask = snippet.indexOf(REDACTION_MARK);
  const cut = mask < 0 && snippet.endsWith("...");
  const text = mask >= 0 ? snippet.slice(0, mask) : cut ? snippet.slice(0, -3) : snippet;
  const tokens = text.match(TOKEN) ?? [];
  if ((mask < 0 && !cut) || !WORD.test(text.slice(-1))) return { tokens, ...(cut ? { cut } : {}) };
  return { tokens: tokens.slice(0, -1), start: tokens.at(-1)! };
}

const SCANNERS: Record<string, (path: string, text: string) => Finding[]> = { code: scanCode, config: checkConfigFile, secret: scanSecrets };

const locationsOf = (f: Finding): Location[] => [...(f.location ? [f.location] : []), ...(f.otherLocations ?? [])];

/** The lines of a finding as `text`, its file at the base commit, has them. `found` is what a scan of that text gives. */
function linesAt(text: Text, f: Finding, found: readonly Finding[]): Old[] {
  const out = new Map<string, Old>();
  for (const l of found.filter((x) => x.fingerprint === f.fingerprint).flatMap(locationsOf)) {
    if (out.size === MAX_PLACES) break;
    const from = (l.startLine ?? 1) - 1;
    // What a configuration check quotes can be a part of its line, or span several.
    const quoted: Old = f.kind === "config" && l.snippet !== undefined ? readSnippet(l.snippet) : { tokens: [] };
    const old: Old = places(text, quoted).length > 0 ? quoted : { tokens: text.raw.slice(from, l.endLine ?? from + 1).join("\n").match(TOKEN) ?? [] };
    const at = places(text, old).find((i) => text.line[i]! >= from);
    if (at === undefined) continue;
    const end = at + old.tokens.length;
    const before = text.tokens.slice(Math.max(0, at - NEAR), at).findLast((t) => WORD.test(t));
    const after = text.tokens.slice(end, end + NEAR).find((t) => WORD.test(t));
    out.set(old.tokens.join("\n"), { ...old, ...(before === undefined ? {} : { before }), ...(after === undefined ? {} : { after }) });
  }
  return [...out.values()];
}

/**
 * Of `findings`, those with a line that still stands, and the file it stands
 * in. Looked at are the files that changed since the commit `base`, and the
 * file of the finding when `always` is set or the base is not known (null).
 */
export function standingLines(root: string, base: string | null, findings: readonly Finding[], always: boolean): Map<string, string> {
  const byPath = new Map<string, Finding[]>();
  for (const f of findings) {
    const path = findingPath(f);
    if (path === undefined || !SCANNERS[f.kind] || f.location?.anchor) continue;
    if (byPath.has(path)) byPath.get(path)!.push(f);
    else byPath.set(path, [f]);
  }
  if (byPath.size === 0) return new Map();

  const list = (args: string[]): string[] | null => git(root, args)?.split("\0").filter((p) => p !== "" && !p.startsWith(".blackfortress/")) ?? null;
  const diff = base === null ? null : list(["diff", "--name-only", "-z", "--no-renames", "--relative", base, "--"]);
  const changed = diff === null ? null : new Set([...diff, ...(list(["ls-files", "--others", "--exclude-standard", "-z"]) ?? [])]);
  const was = (path: string): Text | null => {
    const raw = changed === null ? null : git(root, ["show", `${base}:./${path}`]);
    return raw === null ? null : readText(raw);
  };
  const now = (path: string): Text | null => {
    try {
      const abs = join(root, path);
      assertNoSymlinkBelow(root, abs);
      const s = lstatSync(abs);
      return s.isFile() && s.size <= MAX_FILE_BYTES ? readText(readFileSync(abs, "utf8")) : null;
    } catch {
      return null;
    }
  };

  /** `old` stands `now` times in `files`, and stood `before` times in them and in its own file. */
  const wanted: { f: Finding; path: string; old: Old; files: string[]; now: number; before: number }[] = [];
  for (const [path, list] of byPath) {
    const text = was(path);
    const scans = new Map<string, Finding[]>();
    for (const f of list) {
      if (text !== null && !scans.has(f.kind)) scans.set(f.kind, SCANNERS[f.kind]!(path, text.raw.join("\n")));
      const lines = text === null ? [] : linesAt(text, f, scans.get(f.kind)!);
      const olds = lines.length > 0 ? lines : f.location?.snippet !== undefined ? [readSnippet(f.location.snippet)] : [];
      for (const old of olds) wanted.push({ f, path, old, files: [], now: 0, before: Math.max(1, text === null ? 0 : standing(text, old)) });
    }
  }
  // One file in memory at a time: a change can touch thousands.
  for (const path of new Set([...(always || changed === null ? byPath.keys() : []), ...(changed ?? [])])) {
    const text = now(path);
    if (text === null) continue;
    let earlier: Text | null | undefined;
    for (const w of wanted) {
      if (w.path !== path && !changed?.has(path)) continue;
      const n = standing(text, w.old);
      if (n === 0) continue;
      w.now += n;
      w.files.push(path);
      // The same line can have stood in another file all along, for reasons of its own.
      if (w.path !== path && (earlier ??= was(path)) !== null) w.before += standing(earlier, w.old);
    }
  }
  return new Map(wanted.filter((w) => w.now >= w.before).map((w) => [w.f.fingerprint, w.files.includes(w.path) ? w.path : w.files[0]!]));
}
