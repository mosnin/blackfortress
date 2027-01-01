// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Runs code rules over one file's text. Pure: no file system access.

import { SEVERITY_ORDER, type Finding } from "../model.js";
import { fingerprint } from "../fingerprint.js";
import { sha256 } from "../hash.js";
import { lexLines, type LexedLine } from "../rules/lexer.js";
import { pathConfidenceFactor, roundConfidence } from "../rules/paths.js";
import { inlineSuppression } from "../rules/suppress.js";
import { detectLanguage, type SastLanguage } from "./language.js";
import type { Adjustment, CodeRule, MatchContext } from "./rule.js";
import { CODE_RULES } from "./rules.js";

export const SAST_SOURCE = "bf-sast";
/** Lines longer than this are treated as minified or generated and skipped. */
export const MAX_LINE_LENGTH = 1000;
const SNIPPET_MAX = 200;

/** Scans one file. Returns [] for files in languages without rules. */
export function scanCode(path: string, text: string, rules: readonly CodeRule[] = CODE_RULES): Finding[] {
  const firstLine = text.slice(0, 200).split("\n", 1)[0];
  const lang = detectLanguage(path, firstLine);
  if (!lang) return [];
  return scanCodeAs(path, text, lang, rules);
}

/** Long enough for what the rules look for, so that no match falls between two windows. */
const WINDOW_OVERLAP = 300;

/**
 * Stands for the lines scanCode skips for their length and in which a rule
 * could have found something. Null when there are none. The lines are read in
 * windows, which keeps the work linear for minified files.
 */
export function skippedLines(path: string, text: string, rules: readonly CodeRule[] = CODE_RULES): string | null {
  if (!text.split("\n").some((l) => l.length > MAX_LINE_LENGTH)) return null;
  const lang = detectLanguage(path, text.slice(0, 200).split("\n", 1)[0]);
  const applicable = lang ? rules.filter((r) => r.languages.includes(lang) && (!r.fileRequires || r.fileRequires.test(text))) : [];
  if (!lang || applicable.length === 0) return null;
  const risky = lexFile(path, text, lang).filter((l) => l.raw.length > MAX_LINE_LENGTH && applicable.some((r) => hits(r, l)));
  return risky.length > 0 ? sha256(risky.map((l) => l.raw).join("\n")) : null;
}

function hits(rule: CodeRule, line: LexedLine): boolean {
  for (let at = 0; at < line.code.length; at += MAX_LINE_LENGTH - WINDOW_OVERLAP) {
    for (const m of line.code.slice(at, at + MAX_LINE_LENGTH).matchAll(rule.trigger)) if (line.inString[at + m.index] !== 1) return true;
  }
  return false;
}

/** TypeScript has no JSX in a .ts file: `<T>x` is a cast there. */
const lexFile = (path: string, text: string, lang: SastLanguage): LexedLine[] => lexLines(text, lang, !/\.[cm]?ts$/i.test(path));

/** Scans text as the given language. */
export function scanCodeAs(path: string, text: string, lang: SastLanguage, rules: readonly CodeRule[] = CODE_RULES): Finding[] {
  const applicable = rules.filter((r) => r.languages.includes(lang) && (!r.fileRequires || r.fileRequires.test(text)));
  if (applicable.length === 0) return [];
  const lines = lexFile(path, text, lang);
  const rawLines = lines.map((l) => l.raw);
  const factor = pathConfidenceFactor(path);
  const required = new Map(applicable.filter((r) => r.restsOn === "fileRequires").map((r) => [r, lineOf(r.fileRequires!, text)]));
  const findings: Finding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.code.trim() === "" || line.raw.length > MAX_LINE_LENGTH) continue;
    for (const rule of applicable) {
      const m = evaluate(rule, lines, i, path, text);
      if (!m) continue;
      const f = toFinding(rule, path, line, i, m, factor, inlineSuppression(rawLines, i, rule.id));
      const further = required.get(rule) ?? nearLine(rule, lines, i);
      if (further !== undefined && further.trim() !== line.raw.trim()) f.location!.restsOn = [cutLong(further.trim())];
      findings.push(f);
    }
  }
  return findings;
}

function cutLong(s: string): string {
  return s.length > SNIPPET_MAX ? s.slice(0, SNIPPET_MAX) + "..." : s;
}

/** The line that meets the further condition of a rule; see CodeRule.restsOn. */
function nearLine(rule: CodeRule, lines: readonly LexedLine[], i: number): string | undefined {
  if (rule.restsOn !== "near") return undefined;
  return lines.slice(Math.max(0, i - rule.near!.before), i + rule.near!.after + 1).find((l) => rule.near!.pattern.test(l.code))?.raw;
}

function lineOf(pattern: RegExp, text: string): string | undefined {
  const at = pattern.exec(text);
  return at === null ? undefined : text.slice(text.lastIndexOf("\n", at.index) + 1).split(/\r|\n/, 1)[0];
}

interface RuleMatch {
  index: number;
  /** How many of the following lines it takes to report it. */
  more: number;
  adjustment: Adjustment;
}

/** The most serious match of a rule on one line, so a safe call never hides a risky one after it. */
function evaluate(rule: CodeRule, lines: readonly LexedLine[], i: number, path: string, text: string): RuleMatch | null {
  const line = lines[i]!;
  if (rule.lineRequires && !rule.lineRequires.test(line.code)) return null;
  if (rule.near) {
    const from = Math.max(0, i - rule.near.before);
    const to = Math.min(lines.length - 1, i + rule.near.after);
    const window = lines.slice(from, to + 1).map((l) => l.code).join("\n");
    if (!rule.near.pattern.test(window)) return null;
  }
  const rank = (a: Adjustment): number => SEVERITY_ORDER[a.severity ?? rule.severity];
  let best: RuleMatch | null = null;
  /** What the rule sees of a match with `more` of the following lines, or null when it does not report that. */
  const seen = (index: number, more: number): MatchContext | null => {
    const tail = tailFrom(lines, i, index, more);
    if (rule.requires && !rule.requires.every((re) => re.test(tail))) return null;
    if (rule.excludes && rule.excludes.some((re) => re.test(tail))) return null;
    const ctx = { tail, text, path, around: rule.adjust ? aroundLine(lines, i) : "" };
    return rule.excludeWhen?.(ctx) ? null : ctx;
  };
  for (const m of line.code.matchAll(rule.trigger)) {
    if (line.inString[m.index] === 1) continue;
    const ctx = seen(m.index, rule.continuation ?? 0);
    if (ctx === null) continue;
    const adjustment = rule.adjust?.(ctx) ?? {};
    if (best === null || rank(adjustment) > rank(best.adjustment)) best = { index: m.index, more: 0, adjustment };
  }
  if (best !== null) while (best.more < (rule.continuation ?? 0) && seen(best.index, best.more) === null) best.more++;
  return best;
}

function aroundLine(lines: readonly LexedLine[], i: number): string {
  return lines
    .slice(Math.max(0, i - 10), i + 11)
    .map((l) => l.code.slice(0, MAX_LINE_LENGTH))
    .join("\n");
}

function tailFrom(lines: readonly LexedLine[], i: number, col: number, continuation: number): string {
  const parts = [lines[i]!.code.slice(col)];
  for (let k = 1; k <= continuation && i + k < lines.length; k++) parts.push(lines[i + k]!.code.trim());
  return parts.join(" ");
}

function toFinding(rule: CodeRule, path: string, line: LexedLine, index: number, m: RuleMatch, factor: number, suppressedReason: string | null): Finding {
  const matched = line.raw.trim();
  const f: Finding = {
    fingerprint: fingerprint({ kind: "code", ruleId: rule.id, path, matched }),
    kind: "code",
    ruleId: rule.id,
    title: rule.title,
    description: m.adjustment.note ? `${rule.description} ${m.adjustment.note}` : rule.description,
    severity: m.adjustment.severity ?? rule.severity,
    confidence: roundConfidence((m.adjustment.confidence ?? rule.confidence) * factor),
    location: {
      path,
      startLine: index + 1,
      endLine: index + 1 + m.more,
      startColumn: m.index + 1,
      snippet: cutLong(matched),
    },
    cwe: [...rule.cwe],
    references: [...rule.cwe],
    fix: { type: "edit", summary: rule.remediation, automatable: false },
    source: SAST_SOURCE,
  };
  if (suppressedReason !== null) f.suppressed = { by: "inline", reason: suppressedReason };
  return f;
}
