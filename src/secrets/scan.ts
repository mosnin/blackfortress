// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// Runs secret rules over one file's text. Pure: no file system access. The
// secret value is used only to compute the fingerprint and is redacted
// everywhere else.

import type { Finding } from "../model.js";
import { fingerprint } from "../fingerprint.js";
import { sha256 } from "../hash.js";
import { isLockfile, isMinifiedName, pathConfidenceFactor, roundConfidence } from "../rules/paths.js";
import { inlineSuppression } from "../rules/suppress.js";
import { redactSpans, type Span } from "./redact.js";
import { SECRET_RULES, assessVendorValue, vendorValueLooksReal, type Assessment, type RuleContext, type SecretRule } from "./rules.js";
import { pemKeyBody } from "./shape.js";

export const SECRETS_SOURCE = "bf-secrets";
/** Generic rules skip lines longer than this (minified or generated content). */
export const GENERIC_MAX_LINE = 500;
const SNIPPET_MAX = 200;
const PEM_MAX_LINES = 200;

interface Hit {
  rule: SecretRule;
  value: string;
  span: Span;
  endLine: number;
  assessment: Assessment;
}

/** Scans one file's text for secrets. */
export function scanSecrets(path: string, text: string, rules: readonly SecretRule[] = SECRET_RULES): Finding[] {
  const lines = text.split(/\r?\n/);
  const genericAllowed = !isLockfile(path) && !isMinifiedName(path);
  const pathFactor = pathConfidenceFactor(path);
  const consumed = new Set<number>();
  const redactedLines = new Map<number, string>();
  const findings: Finding[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (consumed.has(i)) continue;
    const line = lines[i]!;
    if (line.length < 8) continue;
    const hits = scanLine(lines, i, rules, path, genericAllowed, consumed);
    if (hits.length === 0) continue;
    // Mask every secret on the line, not only the matches that became findings.
    const redacted = redactSpans(line, [...hits.map((h) => h.span), ...secretSpans(line, rules, false)]);
    redactedLines.set(i, redacted);
    const context = [redactedLines.get(i - 1) ?? lines[i - 1] ?? "", redacted];
    for (const h of hits) {
      findings.push(toFinding(h, path, i, redacted, confidenceFor(h, text, pathFactor), inlineSuppression(context, 1, h.rule.id)));
    }
  }
  return findings;
}

/** Name, operator and the start of the value fit into it, so no match falls between two windows. */
const WINDOW_OVERLAP = 200;

/**
 * Stands for the lines the generic rules skip for their length and in which
 * they would have found something. Null when there are none.
 */
export function skippedLines(path: string, text: string, rules: readonly SecretRule[] = SECRET_RULES): string | null {
  if (isLockfile(path) || isMinifiedName(path)) return null;
  const long = text.split(/\r?\n/).filter((l) => l.length > GENERIC_MAX_LINE);
  const generic = rules.filter((r) => r.generic);
  const hidden = (line: string): boolean => {
    for (let at = 0; at < line.length; at += GENERIC_MAX_LINE - WINDOW_OVERLAP) {
      if (scanLine([line.slice(at, at + GENERIC_MAX_LINE)], 0, generic, path, true, new Set()).length > 0) return true;
    }
    return false;
  };
  const risky = long.filter(hidden);
  return risky.length > 0 ? sha256(risky.join("\n")) : null;
}

function scanLine(lines: readonly string[], i: number, rules: readonly SecretRule[], path: string, genericAllowed: boolean, consumed: Set<number>): Hit[] {
  const line = lines[i]!;
  const lower = line.toLowerCase();
  const hits: Hit[] = [];
  for (const rule of rules) {
    if (rule.generic && (!genericAllowed || line.length > GENERIC_MAX_LINE)) continue;
    if (rule.keywords && !rule.keywords.some((k) => lower.includes(k))) continue;
    rule.pattern.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rule.pattern.exec(line)) !== null) {
      if (m[0].length === 0) {
        rule.pattern.lastIndex++;
        continue;
      }
      const overlaps = (span: Span): boolean => hits.some((h) => h.span.start < span.end && span.start < h.span.end);
      const hit = extract(rule, m, lines, i, path, consumed, overlaps);
      if (hit) hits.push(hit);
    }
  }
  return hits;
}

function extract(
  rule: SecretRule,
  m: RegExpExecArray,
  lines: readonly string[],
  i: number,
  path: string,
  consumed: Set<number>,
  overlaps: (span: Span) => boolean,
): Hit | null {
  const indices = m.indices;
  if (!indices) return null;
  let group = rule.valueGroup;
  let quoted = true;
  if (group === -1) {
    group = m[2] !== undefined ? 2 : 3;
    quoted = m[2] !== undefined;
  }
  const value = m[group];
  const range = indices[group];
  if (value === undefined || !range) return null;
  const span = { start: range[0], end: range[1] };
  if (overlaps(span)) return null;
  const ctx: RuleContext = { path, line: lines[i]!, match: m[0], quoted, after: lines[i]!.slice(span.end) };
  if (!valueAccepted(rule, value, ctx)) return null;
  const assessment = rule.assess ? rule.assess(value, ctx) : rule.generic || rule.pem ? {} : assessVendorValue(value);
  if (assessment === null) return null;
  if (!rule.pem) return { rule, value, span, endLine: i, assessment };
  const block = readPemBlock(lines, i, m.index);
  if (!block) return null;
  const pemSpan = { start: m.index, end: block.endLine === i ? block.endCol : lines[i]!.length };
  if (overlaps(pemSpan)) return null;
  for (let k = i + 1; k <= block.endLine; k++) consumed.add(k);
  return { rule, value: block.body, span: pemSpan, endLine: block.endLine, assessment };
}

/** The rule's own check, or for vendor-format rules without one, the placeholder and entropy gate. */
function valueAccepted(rule: SecretRule, value: string, ctx: RuleContext): boolean {
  if (rule.validate) return rule.validate(value, ctx);
  if (rule.generic || rule.pem) return true;
  return vendorValueLooksReal(value);
}

/** Collects a PEM body that starts at (line, col). Returns null when there is no real body. */
function readPemBlock(lines: readonly string[], start: number, col: number): { body: string; endLine: number; endCol: number } | null {
  const first = lines[start]!.slice(col);
  const sameLineEnd = first.indexOf("-----END");
  if (sameLineEnd !== -1) {
    const body = pemKeyBody(first.slice(first.indexOf("-----", 11) + 5, sameLineEnd));
    if (body === null) return null;
    const close = first.indexOf("-----", sameLineEnd + 8);
    return { body, endLine: start, endCol: col + (close === -1 ? first.length : close + 5) };
  }
  const parts: string[] = [first.slice(first.indexOf("-----", 11) + 5)];
  for (let k = start + 1; k < lines.length && k <= start + PEM_MAX_LINES; k++) {
    const l = lines[k]!;
    const end = l.indexOf("-----END");
    if (end !== -1) {
      parts.push(l.slice(0, end));
      const body = pemKeyBody(parts.join("\n"));
      return body === null ? null : { body, endLine: k, endCol: l.length };
    }
    parts.push(l);
  }
  return null;
}

function confidenceFor(h: Hit, text: string, pathFactor: number): number {
  let c = h.assessment.confidence ?? h.rule.confidence;
  if (h.rule.contextBoost && h.rule.contextBoost.pattern.test(text)) c = Math.max(c, h.rule.contextBoost.confidence);
  if (/example|dummy|fake|sample/i.test(h.value)) c *= 0.5;
  return roundConfidence(c * pathFactor);
}

function toFinding(h: Hit, path: string, index: number, redactedLine: string, confidence: number, suppressedReason: string | null): Finding {
  const snippet = redactedLine.trim();
  const f: Finding = {
    fingerprint: fingerprint({ kind: "secret", ruleId: h.rule.id, path, matched: h.value }),
    kind: "secret",
    ruleId: h.rule.id,
    title: h.rule.title,
    description: h.assessment.note ? `${h.rule.description} ${h.assessment.note}` : h.rule.description,
    severity: h.assessment.severity ?? h.rule.severity,
    confidence,
    location: {
      path,
      startLine: index + 1,
      endLine: h.endLine + 1,
      startColumn: h.span.start + 1,
      snippet: snippet.length > SNIPPET_MAX ? snippet.slice(0, SNIPPET_MAX) + "..." : snippet,
    },
    cwe: ["CWE-798"],
    references: ["CWE-798"],
    fix: {
      type: "rotate",
      summary: "Revoke and rotate this credential, remove it from the code and git history, and load it from a secret manager or environment variable.",
      automatable: false,
    },
    source: SECRETS_SOURCE,
  };
  if (suppressedReason !== null) f.suppressed = { by: "inline", reason: suppressedReason };
  return f;
}

// ---------------------------------------------------------------------------
// Redaction of arbitrary text

/** Pretend path for redaction: a config file, so unquoted generic values count too. */
const REDACT_PATH = "redaction.env";
const PEM_HEADER = /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/;
const SENSITIVE_NAME = /(?<![A-Za-z0-9])([A-Za-z0-9_.-]*?(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|apikey|access[_-]?key|auth|private[_-]?key|credentials?|signing[_-]?key|encryption[_-]?key|session|cookie|dsn)[A-Za-z0-9_.-]*)["']?\s*(?:=|:)\s*(["']?)([^\s"']{4,})\2/dgi;

/** Spans of every secret-rule match on one line, before any finding logic. */
function secretSpans(line: string, rules: readonly SecretRule[], aggressive: boolean): Span[] {
  const spans: Span[] = [];
  const lower = line.toLowerCase();
  for (const rule of rules) {
    if (rule.pem) continue;
    if (rule.generic && line.length > GENERIC_MAX_LINE * 4) continue;
    if (rule.keywords && !rule.keywords.some((k) => lower.includes(k))) continue;
    rule.pattern.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rule.pattern.exec(line)) !== null) {
      if (m[0].length === 0) {
        rule.pattern.lastIndex++;
        continue;
      }
      let group = rule.valueGroup;
      let quoted = true;
      if (group === -1) {
        group = m[2] !== undefined ? 2 : 3;
        quoted = m[2] !== undefined;
      }
      const value = m[group];
      const range = m.indices?.[group];
      if (value === undefined || !range) continue;
      if (value.includes("****")) continue;
      if (!valueAccepted(rule, value, { path: REDACT_PATH, line, match: m[0], quoted })) continue;
      spans.push({ start: range[0], end: range[1] });
    }
  }
  const pem = PEM_HEADER.exec(line);
  if (pem) spans.push({ start: pem.index + pem[0].length, end: line.length });
  if (aggressive) {
    SENSITIVE_NAME.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = SENSITIVE_NAME.exec(line)) !== null) {
      const range = m.indices?.[3];
      const value = m[3];
      if (!range || value === undefined || value.includes("****")) continue;
      spans.push({ start: range[0], end: range[1] });
    }
  }
  return spans;
}

/**
 * Masks every secret on every line of `text`: each secret-rule match (not
 * only the one that produced a finding), unquoted generic assignments, and
 * the rest of a line after a private key header. With `aggressive`, the value
 * of any NAME=value or NAME: value pair whose name suggests a credential is
 * masked whatever its length or entropy (for command output and logs).
 */
export function redactSecretsInText(text: string, opts: { aggressive?: boolean; rules?: readonly SecretRule[] } = {}): string {
  if (typeof text !== "string" || text.length < 8) return text;
  const rules = opts.rules ?? SECRET_RULES;
  const aggressive = opts.aggressive ?? false;
  return text
    .split("\n")
    .map((line) => {
      if (line.length < 8) return line;
      const spans = secretSpans(line, rules, aggressive);
      return spans.length === 0 ? line : redactSpans(line, spans);
    })
    .join("\n");
}
