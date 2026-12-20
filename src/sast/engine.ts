// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Runs code rules over one file's text. Pure: no file system access.

import type { Finding } from "../model.js";
import { fingerprint } from "../fingerprint.js";
import { lexLines, matchInCode, type LexedLine } from "../rules/lexer.js";
import { pathConfidenceFactor, roundConfidence } from "../rules/paths.js";
import { inlineSuppression } from "../rules/suppress.js";
import { detectLanguage, type SastLanguage } from "./language.js";
import type { CodeRule } from "./rule.js";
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

/** Scans text as the given language. */
export function scanCodeAs(path: string, text: string, lang: SastLanguage, rules: readonly CodeRule[] = CODE_RULES): Finding[] {
  const applicable = rules.filter((r) => r.languages.includes(lang) && (!r.fileRequires || r.fileRequires.test(text)));
  if (applicable.length === 0) return [];
  const lines = lexLines(text, lang);
  const rawLines = lines.map((l) => l.raw);
  const factor = pathConfidenceFactor(path);
  const findings: Finding[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.code.trim() === "" || line.raw.length > MAX_LINE_LENGTH) continue;
    for (const rule of applicable) {
      const m = evaluate(rule, lines, i);
      if (!m) continue;
      findings.push(toFinding(rule, path, line, i, m.index, factor, inlineSuppression(rawLines, i, rule.id)));
    }
  }
  return findings;
}

function evaluate(rule: CodeRule, lines: readonly LexedLine[], i: number): RegExpExecArray | null {
  const line = lines[i]!;
  if (rule.lineRequires && !rule.lineRequires.test(line.code)) return null;
  const m = matchInCode(rule.trigger, line);
  if (!m) return null;
  if (rule.requires || rule.excludes) {
    const tail = tailFrom(lines, i, m.index, rule.continuation ?? 0);
    if (rule.requires && !rule.requires.every((re) => re.test(tail))) return null;
    if (rule.excludes && rule.excludes.some((re) => re.test(tail))) return null;
  }
  if (rule.near) {
    const from = Math.max(0, i - rule.near.before);
    const to = Math.min(lines.length - 1, i + rule.near.after);
    const window = lines.slice(from, to + 1).map((l) => l.code).join("\n");
    if (!rule.near.pattern.test(window)) return null;
  }
  return m;
}

function tailFrom(lines: readonly LexedLine[], i: number, col: number, continuation: number): string {
  const parts = [lines[i]!.code.slice(col)];
  for (let k = 1; k <= continuation && i + k < lines.length; k++) parts.push(lines[i + k]!.code.trim());
  return parts.join(" ");
}

function toFinding(rule: CodeRule, path: string, line: LexedLine, index: number, col: number, factor: number, suppressedReason: string | null): Finding {
  const matched = line.raw.trim();
  const f: Finding = {
    fingerprint: fingerprint({ kind: "code", ruleId: rule.id, path, matched }),
    kind: "code",
    ruleId: rule.id,
    title: rule.title,
    description: rule.description,
    severity: rule.severity,
    confidence: roundConfidence(rule.confidence * factor),
    location: {
      path,
      startLine: index + 1,
      endLine: index + 1,
      startColumn: col + 1,
      snippet: matched.length > SNIPPET_MAX ? matched.slice(0, SNIPPET_MAX) + "..." : matched,
    },
    cwe: [...rule.cwe],
    references: [...rule.cwe],
    fix: { type: "edit", summary: rule.remediation, automatable: false },
    source: SAST_SOURCE,
  };
  if (suppressedReason !== null) f.suppressed = { by: "inline", reason: suppressedReason };
  return f;
}
