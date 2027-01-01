// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Whether the line an earlier scan reported still stands. The scanners match
// lines, so a formatter, or a comment above the line, can end a report while
// the code stays. The earlier line is read from a commit where a scan of the
// file gives the same finding, and otherwise from the snippet of the finding.
//
// Lines are compared by their words and signs; see words.ts. Where that cannot
// be done, because a changed file is too large or not text, nothing is known
// about the line, and that is said.

import { lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { checkConfigFile } from "../config/index.js";
import { MAX_FILE_BYTES, MAX_LOCKFILE_BYTES, readTextFile } from "../discover.js";
import type { Finding, Location } from "../model.js";
import { places, readSnippet, readText, standing, tokensOf, withWords, wordsOf, type Old, type Text } from "../rules/words.js";
import { assertNoSymlinkBelow, UnsafePathError } from "../safefs.js";
import { scanCode } from "../sast/index.js";
import { scanSecrets } from "../secrets/index.js";
import { findingPath, git } from "./util.js";

/** A finding can cover many lines. This many of them are looked for. */
const MAX_PLACES = 20;
/** How far below a call its closing bracket is looked for. */
const MAX_CALL_LINES = 20;
/** Steps through tokens that all the searching together may take: a few seconds. */
const MAX_STEPS = 5e8;

/** A line, and the further lines it takes to report it. All of them have to stand. */
type Place = Old[];

const SCANNERS: Record<string, (path: string, text: string) => Finding[]> = { code: scanCode, config: checkConfigFile, secret: scanSecrets };

const locationsOf = (f: Finding): Location[] => [...(f.location ? [f.location] : []), ...(f.otherLocations ?? [])];

/** Whether a finding is about a line that can be looked for, and not only at a place where something is missing. */
export function hasLine(f: Finding): boolean {
  return findingPath(f) !== undefined && SCANNERS[f.kind] !== undefined && !f.location?.anchor;
}

/** The lines of a finding as `text`, its file at the base commit, has them. `found` is what a scan of that text gives for it. */
function linesAt(text: Text, f: Finding, found: readonly Finding[]): Place[] {
  const out = new Map<string, Place>();
  const seen = new Set<string>();
  const again = (what: unknown[]): boolean => seen.size === seen.add(JSON.stringify(what)).size;
  let searches = 0;
  for (const l of found.flatMap(locationsOf)) {
    const from = (l.startLine ?? 1) - 1;
    // Many findings on one line, and one line many times, take one search.
    if (again([from, l.snippet])) continue;
    const lines = codeLines(text.raw, from, l);
    if (again([l.snippet, l.restsOn, lines])) continue;
    if (++searches > MAX_PLACES) break;
    // What a configuration check quotes can be a part of its line, or span several.
    const quoted: Old = f.kind === "config" && l.snippet !== undefined ? { ...readSnippet(l.snippet), cutBefore: false, cut: false } : { tokens: [] };
    const old: Old = places(text, quoted).length > 0 ? quoted : lines;
    const at = places(text, old).find((i) => text.line[i]! >= from);
    if (at === undefined) continue;
    const place = [withWords(text, old, at)];
    for (const further of l.restsOn ?? []) {
      const line = readSnippet(further);
      const [i] = places(text, line);
      place.push(i === undefined ? line : withWords(text, line, i));
    }
    out.set(place.map((o) => o.tokens.join("\n")).join("\n\n"), place);
  }
  return [...out.values()];
}

function byFingerprint(findings: readonly Finding[]): Map<string, Finding[]> {
  const out = new Map<string, Finding[]>();
  for (const f of findings) out.set(f.fingerprint, [...(out.get(f.fingerprint) ?? []), f]);
  return out;
}

/** The lines `from` to `l.endLine`, and those down to where a bracket closes that the reported code opens. */
function codeLines(raw: readonly string[], from: number, l: Location): Old {
  let end = l.endLine ?? from + 1;
  let depth = 0;
  for (let n = from; n < raw.length && n < end + MAX_CALL_LINES; n++) {
    const code = n === from ? raw[n]!.slice((l.startColumn ?? 1) - 1) : raw[n]!;
    for (const c of code) {
      if (c === "(" || c === "[" || c === "{") depth++;
      else if ((c === ")" || c === "]" || c === "}") && --depth === 0 && n >= end) break;
    }
    if (n >= end - 1 && depth <= 0) {
      end = n + 1;
      break;
    }
  }
  return { tokens: tokensOf(raw.slice(from, end).join("\n")), ...(depth > 0 ? { open: true } : {}) };
}

/**
 * Of `findings`, those about which a change says nothing, and why: a line
 * still stands, or was not looked for everywhere. Looked at are the files that
 * changed since the commit `base`, and the file of the finding when `always`
 * is set or the base is not known (null).
 */
export function standingLines(root: string, base: string | null, findings: readonly Finding[], always: boolean): Map<string, string> {
  const byPath = new Map<string, Finding[]>();
  for (const f of findings) {
    if (!hasLine(f)) continue;
    const path = findingPath(f)!;
    if (byPath.has(path)) byPath.get(path)!.push(f);
    else byPath.set(path, [f]);
  }
  if (byPath.size === 0) return new Map();

  const list = (args: string[]): string[] | null => git(root, args)?.split("\0").filter((p) => p !== "" && !OWN_FILES.test(p)) ?? null;
  const diff = base === null ? null : list(["diff", "--name-only", "-z", "--no-renames", "--relative", base, "--"]);
  const changed = diff === null ? null : new Set([...diff, ...(list(["ls-files", "--others", "--exclude-standard", "-z"]) ?? [])]);
  const was = (path: string): Text | null => {
    const raw = changed === null ? null : git(root, ["show", `${base}:./${path}`]);
    return raw === null ? null : readText(raw);
  };

  /** Each line of a place stands `now` times in the files looked at, and stood `before` times in them and in its own file. */
  const why = new Map<string, string>();
  let steps = 0;
  /** Counts the work of searching a text, and gives up on a finding when it gets too much. */
  const affordable = (f: Finding, text: Text, times = 1): boolean => {
    steps += text.tokens.length * times;
    if (steps > MAX_STEPS) why.set(f.fingerprint, "the change is too large to look for the reported line");
    return steps <= MAX_STEPS;
  };
  const wanted: { f: Finding; path: string; lines: { old: Old; files: string[]; now: number; before: number }[] }[] = [];
  for (const [path, list] of byPath) {
    const text = was(path);
    const scans = new Map<string, Map<string, Finding[]>>();
    for (const f of list) {
      if (text !== null && !affordable(f, text, 3 * Math.min(MAX_PLACES, locationsOf(f).length))) continue;
      if (text !== null && !scans.has(f.kind)) scans.set(f.kind, byFingerprint(SCANNERS[f.kind]!(path, text.raw.join("\n"))));
      const lines = text === null ? [] : linesAt(text, f, scans.get(f.kind)!.get(f.fingerprint) ?? []);
      const olds = lines.length > 0 ? lines : f.location?.snippet !== undefined ? [[f.location.snippet, ...(f.location.restsOn ?? [])].map(readSnippet)] : [];
      for (const place of olds) wanted.push({ f, path, lines: place.map((old) => ({ old, files: [], now: 0, before: Math.max(1, text === null ? 0 : standing(text, old)) })) });
    }
  }
  // One file in memory at a time: a change can touch thousands.
  for (const path of new Set([...(always || changed === null ? byPath.keys() : []), ...(changed ?? [])])) {
    const here = wanted.filter((w) => w.path === path || changed?.has(path));
    const { text, unread } = readChanged(root, path);
    if (unread !== undefined) for (const w of here) if (w.lines.every((l) => unread.mayHave(l.old))) why.set(w.f.fingerprint, `${path} changed and ${unread.why} to look for the reported line`);
    if (text === undefined) continue;
    let earlier: Text | null | undefined;
    for (const w of here) {
      for (const l of w.lines) {
        if (!l.old.tokens.every((t) => text.all.has(t)) || !affordable(w.f, text)) continue;
        const n = standing(text, l.old);
        if (n === 0) continue;
        l.now += n;
        l.files.push(path);
        // The same line can have stood in another file all along, for reasons of its own.
        if (w.path !== path && (earlier ??= was(path)) !== null) l.before += standing(earlier, l.old);
      }
    }
  }
  for (const w of wanted) {
    if (!w.lines.every((l) => l.now >= l.before)) continue;
    const { files } = w.lines[0]!;
    why.set(w.f.fingerprint, `the reported line still stands in ${files.includes(w.path) ? w.path : files[0]!}`);
  }
  return why;
}

/** What bf itself writes. Anything else below .blackfortress is a file like others. */
const OWN_FILES = /^\.blackfortress\/(?:(?:last-scan|baseline)\.json|routine\.md|(?:history|evidence|fixes)\/[^/]+\.(?:json|md|patch))$/;

/** A changed file: its text, or why there is none and whether a line can be in it. */
function readChanged(root: string, path: string): { text?: Text; unread?: { why: string; mayHave: (old: Old) => boolean } } {
  const abs = join(root, path);
  try {
    const s = lstatSync(abs);
    // A link holds no text. What it leads to in the repository is looked at itself, and a finding whose file became one is hidden.
    if (!s.isFile()) return {};
    assertNoSymlinkBelow(root, abs);
    if (s.size > MAX_LOCKFILE_BYTES) return { unread: { why: "was too large", mayHave: () => true } };
    const large = s.size > MAX_FILE_BYTES;
    if (!large) {
      const text = readTextFile(abs);
      if (!text.includes("\0")) return { text: readText(text) };
    }
    const bytes = readFileSync(abs);
    const has = (word: string): boolean => {
      const wide = Buffer.from(word, "utf16le");
      return bytes.includes(word) || bytes.includes(wide) || bytes.includes(wide.swap16());
    };
    return { unread: { why: large ? "was too large" : "is no text", mayHave: (old) => wordsOf(old).every(has) } };
  } catch (e) {
    if (e instanceof UnsafePathError || ["ENOENT", "ENOTDIR"].includes((e as NodeJS.ErrnoException).code ?? "")) return {};
    return { unread: { why: "could not be read", mayHave: () => true } };
  }
}
